//! Run explicitly as root on an isolated x86_64 Linux test host. The supervisor and
//! workers run under UID/GID 65534 and connect only to the loopback WSS endpoint.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{Signer, SigningKey};
use proxy_protocol::{
    Control, LEGACY_RELAY_PROGRAM, RELAY_PROGRAM, ReleaseManifest, SessionRequest, UpgradeOutcome,
    read_frame, server_tls, tunnel::Connection, write_frame,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::Path,
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::AsyncWriteExt,
    net::{TcpListener, UnixStream},
    process::Command,
    sync::mpsc,
    time::timeout,
};
use uuid::Uuid;

enum Event {
    Registered(Connection, Uuid, String),
    Status(Uuid, bool),
}

fn own(path: &Path, mode: u32) -> Result<()> {
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())?;
    ensure!(
        unsafe { libc::chown(c_path.as_ptr(), 65534, 65534) } == 0,
        "cannot assign test account ownership"
    );
    fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
    Ok(())
}
fn public_file(path: &Path, bytes: impl AsRef<[u8]>) -> Result<()> {
    fs::write(path, bytes)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o644))?;
    Ok(())
}
async fn node_session(conn: Connection, events: mpsc::Sender<Event>) -> Result<()> {
    let (mut tx, mut rx) = conn.accept_bi().await?;
    let Control::Register(reg) = read_frame(&mut rx).await? else {
        bail!("missing registration")
    };
    ensure!(
        reg.registration_key == "test-only-key-for-local-registration",
        "unexpected registration key"
    );
    write_frame(
        &mut tx,
        &Control::Registered {
            node_id: Uuid::from_u128(1),
            generation: 1,
            probe_challenge: "ab".repeat(16),
        },
    )
    .await?;
    events
        .send(Event::Registered(
            conn.clone(),
            reg.device_id,
            reg.agent_version,
        ))
        .await?;
    loop {
        match read_frame(&mut rx).await? {
            Control::Heartbeat => write_frame(&mut tx, &Control::HeartbeatAck).await?,
            Control::UpgradeStatus {
                job_id, success, ..
            } => events.send(Event::Status(job_id, success)).await?,
            Control::DeviceInfo { .. } => (),
            _ => bail!("unexpected control message"),
        }
    }
}
async fn send_image(
    conn: &Connection,
    bytes: &[u8],
    version: &str,
    program: &str,
    signer: &SigningKey,
) -> Result<Uuid> {
    let job_id = Uuid::new_v4();
    let manifest = ReleaseManifest {
        program: program.into(),
        platform: "x86_64-linux".into(),
        version: version.into(),
        size: bytes.len() as u64,
        sha256: hex::encode(Sha256::digest(bytes)),
        protocol_version: 1,
    };
    let signature = hex::encode(signer.sign(&manifest.canonical_bytes()?).to_bytes());
    let (mut tx, mut rx) = conn.open_bi().await?;
    write_frame(
        &mut tx,
        &SessionRequest::Upgrade {
            job_id,
            manifest,
            signature,
        },
    )
    .await?;
    tx.write_all(bytes).await?;
    tx.shutdown().await?;
    let outcome: UpgradeOutcome = read_frame(&mut rx).await?;
    ensure!(outcome.accepted, "staging failed: {}", outcome.message);
    Ok(job_id)
}
async fn finish_job(
    events: &mut mpsc::Receiver<Event>,
    job: Uuid,
    device: Uuid,
    version: &str,
    expected: bool,
) -> Result<Connection> {
    let mut last = None;
    let mut count = 0;
    loop {
        match events.recv().await.context("test node stopped")? {
            Event::Registered(c, id, observed) => {
                ensure!(
                    id == device && observed == version,
                    "identity or binary version changed unexpectedly"
                );
                count += 1;
                last = Some(c);
            }
            Event::Status(id, success) if id == job => {
                ensure!(success == expected, "unexpected final job result");
                ensure!(
                    count >= if expected { 1 } else { 2 },
                    "expected updated worker or rollback worker"
                );
                return last.context("missing fresh registration");
            }
            Event::Status(..) => (),
        }
    }
}

async fn check_worker(data: &Path, executable: &Path) -> Result<()> {
    let mut socket = UnixStream::connect(data.join("control.sock")).await?;
    write_frame(&mut socket, &"status").await?;
    let status: Value = read_frame(&mut socket).await?;
    let pid = status["data"]["pid"]
        .as_u64()
        .context("missing worker PID")?;
    let proc_path = Path::new("/proc").join(pid.to_string());
    ensure!(
        fs::read_to_string(proc_path.join("comm"))?.trim_end() == "top-relay",
        "worker process name does not match the installed product"
    );
    ensure!(
        fs::read_link(proc_path.join("exe"))? == executable,
        "worker executable does not match the selected release"
    );
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires explicit isolated Linux root execution and a compiled top-relay"]
async fn live_signed_replacement_and_failed_health_rollback() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "test requires root to provision disposable protected files"
    );
    timeout(Duration::from_secs(110), async {
        let temp = tempfile::Builder::new()
            .prefix("top-relay-upgrade-test-")
            .tempdir_in("/opt")?;
        let root = temp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        let source = std::env::var_os("TOP_RELAY_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_top-relay").into());
        let bytes = fs::read(source)?;
        let installed = root.join(RELAY_PROGRAM);
        fs::write(&installed, &bytes)?;
        fs::set_permissions(&installed, fs::Permissions::from_mode(0o755))?;
        let data = root.join("data");
        fs::create_dir(&data)?;
        own(&data, 0o700)?;
        fs::write(
            data.join("registration.secret"),
            b"test-only-key-for-local-registration",
        )?;
        own(&data.join("registration.secret"), 0o600)?;
        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
        public_file(&root.join("ca.pem"), cert.cert.pem())?;
        fs::write(root.join("server.key"), cert.signing_key.serialize_pem())?;
        fs::set_permissions(root.join("server.key"), fs::Permissions::from_mode(0o600))?;
        let signer = SigningKey::generate(&mut rand::rngs::OsRng);
        public_file(&root.join("release.pub"), signer.verifying_key().to_bytes())?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = listener.local_addr()?.port();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(server_tls(
            &root.join("ca.pem"),
            &root.join("server.key"),
        )?));
        let config = root.join("config.toml");
        public_file(
            &config,
            format!(
                r#"
[node]
address="wss://localhost:{port}/relay"
ca_file="ca.pem"
registration_key_file="data/registration.secret"
[device]
data_dir="data"
[connection]
heartbeat_seconds=1
[upgrade]
public_key_file="release.pub"
"#
            ),
        )?;
        let (events, mut rx) = mpsc::channel(16);
        let node = tokio::spawn(async move {
            while let Ok((socket, peer)) = listener.accept().await {
                let tx = events.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    if let Ok(socket) = tls.accept(socket).await
                        && let Ok(conn) = proxy_protocol::tunnel::accept(socket, peer).await
                    {
                        let _ = node_session(conn, tx).await;
                    }
                });
            }
        });
        let mut child = Command::new(&installed)
            .arg("--config")
            .arg(&config)
            .arg("run")
            .uid(65534)
            .gid(65534)
            .kill_on_drop(true)
            .spawn()?;
        let test = async {
            let Event::Registered(conn, id, version) =
                rx.recv().await.context("test node stopped")?
            else {
                bail!("expected registration")
            };
            check_worker(&data, &installed).await?;
            let legacy = send_image(&conn, &bytes, &version, LEGACY_RELAY_PROGRAM, &signer).await?;
            let migrated = finish_job(&mut rx, legacy, id, &version, true).await?;
            let releases = data.join("releases");
            let legacy_digest = hex::encode(Sha256::digest(&bytes));
            ensure!(
                releases
                    .join(format!("{LEGACY_RELAY_PROGRAM}-{legacy_digest}"))
                    .is_file(),
                "legacy bridge file is unavailable to the old launcher"
            );
            check_worker(&data, &releases.join(legacy_digest).join("top-relay")).await?;

            // ELF allows trailing bytes, so this creates a distinct signed image of the same version.
            let mut next_image = bytes.clone();
            next_image.extend_from_slice(b"top-relay upgrade test");
            let next = send_image(&migrated, &next_image, &version, RELAY_PROGRAM, &signer).await?;
            let promoted = finish_job(&mut rx, next, id, &version, true).await?;
            let next_digest = hex::encode(Sha256::digest(&next_image));
            let promoted_path = releases.join(next_digest).join("top-relay");
            check_worker(&data, &promoted_path).await?;

            let broken = send_image(
                &promoted,
                &bytes,
                "0.0.0-health-mismatch",
                RELAY_PROGRAM,
                &signer,
            )
            .await?;
            finish_job(&mut rx, broken, id, &version, false).await?;
            check_worker(&data, &promoted_path).await?;
            let pid = child.id().context("launcher stopped")?;
            ensure!(
                unsafe { libc::kill(pid as i32, libc::SIGTERM) } == 0,
                "could not stop disposable launcher"
            );
            ensure!(
                timeout(Duration::from_secs(10), child.wait())
                    .await??
                    .success(),
                "unclean service shutdown"
            );
            Ok::<(), anyhow::Error>(())
        }
        .await;
        node.abort();
        test
    })
    .await?
}
