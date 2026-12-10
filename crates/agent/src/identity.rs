use anyhow::{Context, Result, bail, ensure};
use rand::{RngCore, rngs::OsRng};
use std::{
    fs::{self, File, OpenOptions},
    io::{ErrorKind, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Path,
};
use uuid::Uuid;

pub fn private_file(path: &Path, max_len: usize) -> Result<String> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .context("open protected file")?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.mode() & 0o077 != 0 || metadata.len() > max_len as u64 {
        bail!("protected file must be regular, private and within its size limit");
    }
    let mut value = String::new();
    (&mut file)
        .take((max_len + 1) as u64)
        .read_to_string(&mut value)?;
    if value.len() > max_len {
        bail!("protected file exceeds size limit");
    }
    Ok(value)
}

pub fn ensure_directory(path: &Path) -> Result<()> {
    match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => (),
        Err(err) if err.kind() == ErrorKind::AlreadyExists => (),
        Err(err) => return Err(err.into()),
    }
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        bail!("state directory must be owned by the service user and have mode 0700");
    }
    Ok(())
}

pub fn device_id(dir: &Path) -> Result<Uuid> {
    ensure_directory(dir)?;
    let path = dir.join("device-id");
    let load = || -> Result<Uuid> {
        let id = Uuid::parse_str(private_file(&path, 64)?.trim())?;
        if id.is_nil() {
            bail!("invalid nil device identity");
        }
        Ok(id)
    };
    match fs::symlink_metadata(&path) {
        Ok(_) => return load(),
        Err(err) if err.kind() == ErrorKind::NotFound => (),
        Err(err) => return Err(err.into()),
    }
    let id = Uuid::new_v4();
    let stage = dir.join(format!(".identity-{}", Uuid::new_v4()));
    let publish = || -> Result<Uuid> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&stage)?;
        writeln!(file, "{id}")?;
        file.sync_all()?;
        match fs::hard_link(&stage, &path) {
            Ok(()) => {
                File::open(dir)?.sync_all()?;
                Ok(id)
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => load(),
            Err(err) => Err(err.into()),
        }
    };
    let result = publish();
    let _ = fs::remove_file(stage);
    result
}

pub fn open_registration_key(dir: &Path) -> Result<String> {
    const PREFIX: &str = "open-v1:";
    ensure_directory(dir)?;
    let path = dir.join("open-registration.secret");
    match fs::symlink_metadata(&path) {
        Ok(_) => (),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let mut bytes = [0u8; 32];
            OsRng
                .try_fill_bytes(&mut bytes)
                .map_err(|_| anyhow::anyhow!("read operating system randomness"))?;
            let secret = format!("{PREFIX}{}", hex::encode(bytes));
            match proxy_protocol::publish_secret(&path, secret.as_bytes()) {
                Ok(()) => File::open(dir)?.sync_all()?,
                Err(err)
                    if err
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|cause| cause.kind() == ErrorKind::AlreadyExists) => {}
                Err(err) => return Err(err),
            }
        }
        Err(err) => return Err(err.into()),
    }
    let secret = private_file(&path, PREFIX.len() + 64)?;
    ensure!(
        secret
            .strip_prefix(PREFIX)
            .is_some_and(|value| value.len() == 64
                && value
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())),
        "invalid open enrollment secret"
    );
    Ok(secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, thread};

    #[test]
    fn simultaneous_first_runs_share_one_durable_id() {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        thread::scope(|s| {
            let jobs: Vec<_> = (0..8)
                .map(|_| s.spawn(|| device_id(&dir).unwrap()))
                .collect();
            let ids: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
            assert!(ids.iter().all(|id| id == &device_id(&dir).unwrap()));
        });
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_or_public_identity_is_rejected_and_preserved() {
        let dir = std::env::temp_dir().join(Uuid::new_v4().to_string());
        device_id(&dir).unwrap();
        let path = dir.join("device-id");
        fs::write(&path, "bad").unwrap();
        assert!(device_id(&dir).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "bad");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(private_file(&path, 64).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn open_registration_secret_stays_private_and_stable() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("state");
        thread::scope(|s| {
            let jobs: Vec<_> = (0..8)
                .map(|_| s.spawn(|| open_registration_key(&dir).unwrap()))
                .collect();
            let secrets: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
            let secret = open_registration_key(&dir).unwrap();
            assert_eq!(secret.len(), "open-v1:".len() + 64);
            assert!(secret.starts_with("open-v1:"));
            assert!(secrets.iter().all(|value| value == &secret));
        });
        let path = dir.join("open-registration.secret");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::write(&path, "corrupt").unwrap();
        assert!(open_registration_key(&dir).is_err());
        assert_eq!(fs::read_to_string(path).unwrap(), "corrupt");
    }
}
