//! Only the fixed, administrator-installed launcher chooses a worker executable.
use crate::{config::Config, identity};
use anyhow::{Context, Result, ensure};
use proxy_protocol::{
    Control, LEGACY_RELAY_PROGRAM, RELAY_PROGRAM, ReleaseManifest, UpgradeOutcome, write_frame,
};
use quinn::{RecvStream, SendStream};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
use tempfile::NamedTempFile;
use tokio::{
    io::AsyncWriteExt,
    process::{Child, Command},
    sync::watch,
    time::{Instant, timeout},
};
use uuid::Uuid;

#[derive(Clone, Deserialize, Serialize)]
struct Signed {
    manifest: ReleaseManifest,
    signature: String,
}
#[derive(Clone, Deserialize, Serialize)]
struct Pending {
    job_id: Uuid,
    release: Signed,
    testing: bool,
}
#[derive(Clone, Deserialize, Serialize)]
struct Report {
    job_id: Uuid,
    success: bool,
    reason: String,
}
#[derive(Default, Deserialize, Serialize)]
struct Journal {
    active: Option<Signed>,
    previous: Option<Signed>,
    pending: Option<Pending>,
    report: Option<Report>,
}

fn protected_path(path: &Path) -> Result<PathBuf> {
    let absolute = std::path::absolute(path)?;
    ensure!(
        absolute
            .components()
            .all(|c| !matches!(c, std::path::Component::ParentDir)),
        "invalid protected path"
    );
    for p in absolute.ancestors() {
        let meta = fs::symlink_metadata(p)?;
        ensure!(
            !meta.is_symlink() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "launcher, config and upgrade key require root-owned paths without group or other write access"
        );
    }
    ensure!(
        fs::metadata(&absolute)?.is_file(),
        "expected protected regular file"
    );
    Ok(absolute)
}
pub fn public_key(cfg: &Config) -> Result<[u8; 32]> {
    let path = cfg
        .upgrade
        .public_key_file
        .as_deref()
        .context("upgrades disabled")?;
    let mut key = [0u8; 32];
    let mut file = File::open(protected_path(path)?)?;
    ensure!(
        file.metadata()?.len() == 32,
        "expected raw 32-byte Ed25519 public key"
    );
    file.read_exact(&mut key)?;
    ed25519_dalek::VerifyingKey::from_bytes(&key)?;
    Ok(key)
}
fn releases(cfg: &Config) -> PathBuf {
    cfg.device.data_dir.join("releases")
}
fn release_digest(signed: &Signed) -> Result<String> {
    signed.manifest.validate()?;
    Ok(signed.manifest.sha256.to_ascii_lowercase())
}

fn legacy_image(dir: &Path, digest: &str) -> PathBuf {
    dir.join(format!("{LEGACY_RELAY_PROGRAM}-{digest}"))
}
fn read(dir: &Path) -> Result<Journal> {
    match fs::symlink_metadata(dir.join("state.json")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Journal::default()),
        Err(e) => Err(e.into()),
        Ok(_) => Ok(serde_json::from_str(&identity::private_file(
            &dir.join("state.json"),
            16384,
        )?)?),
    }
}
fn update(dir: &Path, change: impl FnOnce(&mut Journal) -> Result<()>) -> Result<()> {
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("state.lock"))?;
    lock.lock()?;
    let mut j = read(dir)?;
    change(&mut j)?;
    let mut staged = NamedTempFile::new_in(dir)?;
    serde_json::to_writer(staged.as_file_mut(), &j)?;
    staged.as_file().sync_all()?;
    staged.persist(dir.join("state.json"))?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn verify_image(path: &Path, signed: &Signed, key: &[u8; 32]) -> Result<()> {
    signed.manifest.verify_signature(&signed.signature, key)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    ensure!(
        meta.is_file() && meta.len() == signed.manifest.size && meta.len() >= 64,
        "release image size mismatch"
    );
    let mut head = [0u8; 64];
    file.read_exact(&mut head)?;
    ensure!(
        &head[..7] == b"\x7fELF\x02\x01\x01"
            && matches!(u16::from_le_bytes([head[16], head[17]]), 2 | 3)
            && head[18..20] == [62, 0],
        "expected an x86_64 ELF executable"
    );
    let mut digest = Sha256::new();
    digest.update(head);
    let mut buf = [0u8; 32768];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        digest.update(&buf[..n]);
    }
    signed.manifest.verify_sha256(&digest.finalize().into())
}

fn verified_worker(dir: &Path, signed: &Signed, key: &[u8; 32]) -> Result<PathBuf> {
    let digest = release_digest(signed)?;
    let release_dir = dir.join(&digest);
    let executable = release_dir.join(RELAY_PROGRAM);
    let missing = match fs::symlink_metadata(&executable) {
        Ok(_) => false,
        Err(err) if err.kind() == ErrorKind::NotFound => true,
        Err(err) => return Err(err.into()),
    };
    if missing && signed.manifest.program == LEGACY_RELAY_PROGRAM {
        // A prior launcher may still need the flat file. Link its verified bytes
        // under the current executable name without changing the signed journal.
        let legacy = legacy_image(dir, &digest);
        verify_image(&legacy, signed, key)?;
        identity::ensure_directory(&release_dir)?;
        fs::hard_link(legacy, &executable)?;
        File::open(&release_dir)?.sync_all()?;
        File::open(dir)?.sync_all()?;
    } else {
        identity::ensure_directory(&release_dir)?;
    }
    verify_image(&executable, signed, key)?;
    Ok(executable)
}

async fn stage(cfg: &Config, job_id: Uuid, signed: Signed, recv: &mut RecvStream) -> Result<()> {
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "upgrades require Linux x86_64"
    );
    ensure!(!job_id.is_nil(), "invalid upgrade job");
    let key = public_key(cfg)?;
    signed.manifest.verify_signature(&signed.signature, &key)?;
    let dir = releases(cfg);
    let journal = read(&dir)?;
    ensure!(journal.pending.is_none(), "another upgrade is pending");
    ensure!(
        journal.report.as_ref().is_none_or(|r| r.job_id != job_id),
        "upgrade job already processed"
    );
    let staged = NamedTempFile::new_in(&dir)?;
    let mut dest = tokio::fs::File::from_std(staged.reopen()?);
    let mut remaining = signed.manifest.size;
    let mut buf = vec![0u8; 32768];
    while remaining != 0 {
        let max = (remaining as usize).min(buf.len());
        let n = recv
            .read(&mut buf[..max])
            .await?
            .context("truncated release image")?;
        ensure!(n > 0, "truncated release image");
        dest.write_all(&buf[..n]).await?;
        remaining -= n as u64;
    }
    ensure!(
        recv.read(&mut buf[..1]).await?.is_none(),
        "oversized release image"
    );
    dest.flush().await?;
    dest.sync_all().await?;
    drop(dest);
    // A cancelled verification task may finish in the blocking pool. Only the live request publishes.
    let (staged, signed) = tokio::task::spawn_blocking(move || -> Result<_> {
        verify_image(staged.path(), &signed, &key)?;
        staged
            .as_file()
            .set_permissions(fs::Permissions::from_mode(0o500))?;
        staged.as_file().sync_all()?;
        Ok((staged, signed))
    })
    .await??;
    let digest = release_digest(&signed)?;
    if signed.manifest.program == LEGACY_RELAY_PROGRAM {
        // Bridge jobs still work with the previous administrator-installed launcher.
        staged.persist(legacy_image(&dir, &digest))?;
    } else {
        let release_dir = dir.join(digest);
        identity::ensure_directory(&release_dir)?;
        staged.persist(release_dir.join(RELAY_PROGRAM))?;
        File::open(&release_dir)?.sync_all()?;
    }
    update(&dir, |j| {
        ensure!(j.pending.is_none(), "another upgrade is pending");
        j.pending = Some(Pending {
            job_id,
            release: signed,
            testing: false,
        });
        Ok(())
    })?;
    Ok(())
}

struct RestartAfterStaging<'a>(&'a watch::Sender<bool>);
impl Drop for RestartAfterStaging<'_> {
    fn drop(&mut self) {
        self.0.send_replace(true);
    }
}

pub async fn receive(
    cfg: &Config,
    job_id: Uuid,
    manifest: ReleaseManifest,
    signature: String,
    mut recv: RecvStream,
    mut send: SendStream,
    restart: &watch::Sender<bool>,
) -> Result<()> {
    let res = timeout(
        Duration::from_secs(240),
        stage(
            cfg,
            job_id,
            Signed {
                manifest,
                signature,
            },
            &mut recv,
        ),
    )
    .await;
    let accepted = matches!(res, Ok(Ok(())));
    let _restart = accepted.then(|| RestartAfterStaging(restart));
    let message = if accepted {
        "verified and staged"
    } else {
        "upgrade rejected"
    };
    if !accepted {
        let _ = recv.stop(1u32.into());
    }
    let outcome = UpgradeOutcome {
        accepted,
        message: message.into(),
    };
    let result = timeout(Duration::from_secs(4), write_frame(&mut send, &outcome)).await;
    let _ = send.finish();
    if accepted {
        let _ = timeout(Duration::from_secs(2), send.stopped()).await;
    }
    result??;
    Ok(())
}
pub fn report(cfg: &Config) -> Result<Option<Control>> {
    if cfg.upgrade.public_key_file.is_none() {
        return Ok(None);
    }
    Ok(read(&releases(cfg))?
        .report
        .map(|r| Control::UpgradeStatus {
            job_id: r.job_id,
            success: r.success,
            reason: r.reason,
        }))
}

fn settle(dir: &Path, success: bool, reason: &str) -> Result<()> {
    update(dir, |j| {
        let candidate = j.pending.take().context("no pending release")?;
        if success {
            j.previous = j.active.take();
            j.active = Some(candidate.release);
        }
        j.report = Some(Report {
            job_id: candidate.job_id,
            success,
            reason: reason.into(),
        });
        Ok(())
    })
}
fn cleanup(dir: &Path) -> Result<()> {
    let journal = read(dir)?;
    let protected = [
        journal.active.as_ref(),
        journal.previous.as_ref(),
        journal.pending.as_ref().map(|p| &p.release),
    ]
    .into_iter()
    .flatten()
    .map(release_digest)
    .collect::<Result<Vec<_>>>()?;
    let mut files = Vec::new();
    let legacy_prefix = format!("{LEGACY_RELAY_PROGRAM}-");
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let kind = entry.file_type()?;
        let (digest, path) = if kind.is_dir() {
            (name, entry.path().join(RELAY_PROGRAM))
        } else if kind.is_file()
            && let Some(digest) = name.strip_prefix(&legacy_prefix)
        {
            (digest, entry.path())
        } else {
            continue;
        };
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        match fs::symlink_metadata(&path) {
            Ok(meta) if meta.is_file() => {
                files.push((meta.modified()?, digest.to_ascii_lowercase(), path));
            }
            Ok(_) => (),
            Err(err) if err.kind() == ErrorKind::NotFound => (),
            Err(err) => return Err(err.into()),
        }
    }
    files.sort_by(|a, b| b.cmp(a));
    let mut newest = HashSet::new();
    for (_, digest, path) in files {
        if newest.len() < 5 {
            newest.insert(digest);
        } else if !newest.contains(&digest) && !protected.contains(&digest) {
            fs::remove_file(&path)?;
            if let Some(parent) = path.parent()
                && parent != dir
                && let Err(err) = fs::remove_dir(parent)
                && err.kind() != ErrorKind::DirectoryNotEmpty
            {
                return Err(err.into());
            }
        }
    }
    Ok(())
}
async fn terminate(child: &mut Child) {
    if let Some(pid) = child.id() {
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    }
    if timeout(Duration::from_secs(4), child.wait()).await.is_err() {
        let _ = child.kill().await;
    }
}
pub async fn supervise(cfg: Config, path: PathBuf) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "run the relay as a non-root user"
    );
    ensure!(
        cfg!(all(target_os = "linux", target_arch = "x86_64")),
        "upgrade launcher requires x86_64 Linux"
    );
    let path = protected_path(&path)?;
    let base = protected_path(&std::env::current_exe()?)?;
    let key = public_key(&cfg)?;
    identity::ensure_directory(&cfg.device.data_dir)?;
    let dir = releases(&cfg);
    identity::ensure_directory(&dir)?;
    let lock = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("launcher.lock"))?;
    lock.try_lock().context("another launcher is active")?;
    if read(&dir)?.pending.is_some_and(|p| p.testing) {
        settle(&dir, false, "interrupted startup; rolled back")?;
    }
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    loop {
        cleanup(&dir)?;
        let journal = read(&dir)?;
        let candidate = journal.pending.as_ref();
        let selected = candidate.map(|p| &p.release).or(journal.active.as_ref());
        let executable = if let Some(signed) = selected {
            match verified_worker(&dir, signed, &key) {
                Ok(exe) => exe,
                Err(_) if candidate.is_some() => {
                    settle(&dir, false, "candidate verification failed; rolled back")?;
                    continue;
                }
                Err(err) => return Err(err.context("active release verification failed")),
            }
        } else {
            base.clone()
        };
        if candidate.is_some() {
            update(&dir, |j| {
                j.pending.as_mut().context("missing candidate")?.testing = true;
                Ok(())
            })?;
        }
        let mut worker = Command::new(executable);
        worker
            .arg("--config")
            .arg(&path)
            .arg("worker")
            .kill_on_drop(true);
        #[cfg(target_os = "linux")]
        {
            let launcher_pid = unsafe { libc::getpid() };
            // Keep the worker tied to the launcher even outside a systemd service cgroup.
            unsafe {
                worker.pre_exec(move || {
                    if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                    if libc::getppid() != launcher_pid {
                        return Err(std::io::Error::from_raw_os_error(libc::ECHILD));
                    }
                    Ok(())
                });
            }
        }
        let child = worker.spawn();
        let mut child = match child {
            Ok(c) => c,
            Err(_) if candidate.is_some() => {
                settle(&dir, false, "candidate could not start; rolled back")?;
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        let mut testing = candidate.is_some();
        let deadline = Instant::now() + Duration::from_secs(45);
        let mut check = tokio::time::interval(Duration::from_millis(200));
        loop {
            tokio::select! {
                _ = term.recv() => {terminate(&mut child).await;return Ok(());}
                _ = interrupt.recv() => {terminate(&mut child).await;return Ok(());}
                status = child.wait() => {
                    let status=status?;
                    if testing {settle(&dir,false,"candidate exited before registering; rolled back")?;break;}
                    if read(&dir)?.pending.is_some() {break;}
                    ensure!(status.success(),"relay worker exited unsuccessfully");
                    return Ok(());
                }
                _ = tokio::time::sleep_until(deadline), if testing => {
                    terminate(&mut child).await;
                    settle(&dir,false,"candidate registration timed out; rolled back")?;
                    break;
                }
                _ = check.tick(), if testing => {
                    if let Ok(Ok(status)) = timeout(Duration::from_millis(150),crate::control_request(&cfg,"status")).await {
                        let pid=child.id().map(u64::from);
                        let expected_version=candidate.map(|p|p.release.manifest.version.as_str());
                        if status["pid"].as_u64()==pid && status["agent_version"].as_str()==expected_version && status["tunnel"]["online"]==true {
                            settle(&dir,true,"candidate registered under the signed version")?;
                            testing=false;
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn release(data: &[u8], key: &SigningKey) -> Signed {
        let manifest = ReleaseManifest {
            program: RELAY_PROGRAM.into(),
            platform: "x86_64-linux".into(),
            version: "1.2.3".into(),
            size: data.len() as u64,
            sha256: hex::encode(Sha256::digest(data)),
            protocol_version: 1,
        };
        let signature = hex::encode(key.sign(&manifest.canonical_bytes().unwrap()).to_bytes());
        Signed {
            manifest,
            signature,
        }
    }

    #[test]
    fn rejects_tampered_bytes_wrong_architecture_and_invalid_signature() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("image");
        let mut bytes = vec![0u8; 128];
        bytes[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        bytes[16] = 3;
        bytes[18] = 62;
        let key = SigningKey::from_bytes(&[17; 32]);
        let signed = release(&bytes, &key);
        let root = key.verifying_key().to_bytes();
        fs::write(&path, &bytes).unwrap();
        assert!(verify_image(&path, &signed, &root).is_ok());
        let mut tampered = signed.clone();
        tampered.manifest.version = "4.4.4".into();
        assert!(verify_image(&path, &tampered, &root).is_err());
        bytes[100] = 40;
        fs::write(&path, &bytes).unwrap();
        assert!(verify_image(&path, &signed, &root).is_err());
        bytes[18] = 183;
        let signed_wrong_arch = release(&bytes, &key);
        fs::write(&path, &bytes).unwrap();
        assert!(verify_image(&path, &signed_wrong_arch, &root).is_err());
    }

    #[test]
    fn promotion_and_rollback_keep_the_known_good_image_and_job_status() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path();
        let first = release(b"first", &SigningKey::from_bytes(&[11; 32]));
        let second = release(b"second", &SigningKey::from_bytes(&[11; 32]));
        let first_id = Uuid::new_v4();
        update(dir, |j| {
            j.pending = Some(Pending {
                job_id: first_id,
                release: first.clone(),
                testing: true,
            });
            Ok(())
        })
        .unwrap();
        settle(dir, true, "registered").unwrap();
        assert_eq!(read(dir).unwrap().report.unwrap().job_id, first_id);
        let second_id = Uuid::new_v4();
        update(dir, |j| {
            j.pending = Some(Pending {
                job_id: second_id,
                release: second,
                testing: true,
            });
            Ok(())
        })
        .unwrap();
        settle(dir, false, "candidate rejected").unwrap();
        let journal = read(dir).unwrap();
        assert!(journal.pending.is_none());
        assert_eq!(journal.active.unwrap().manifest, first.manifest);
        let outcome = journal.report.unwrap();
        assert_eq!(outcome.job_id, second_id);
        assert!(!outcome.success);
    }
}
