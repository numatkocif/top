//! Run explicitly as root on an isolated x86_64 Linux test host. The supervisor and
//! workers run under UID/GID 65534 and connect only to the loopback QUIC endpoint.
#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

use anyhow::{Context, Result, bail, ensure};
use ed25519_dalek::{Signer, SigningKey};
use proxy_protocol::{
    Control, ReleaseManifest, SessionRequest, UpgradeOutcome, read_frame, server_quic, write_frame,
};
use quinn::{Connection, Endpoint};
use sha2::{Digest, Sha256};
use std::{
    fs,
    os::unix::{ffi::OsStrExt, fs::PermissionsExt},
    path::Path,
    time::Duration,
};
use tokio::{process::Command, sync::mpsc, time::timeout};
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
    signer: &SigningKey,
) -> Result<Uuid> {
    let job_id = Uuid::new_v4();
    let manifest = ReleaseManifest {
        program: "proxy-agent".into(),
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
    tx.finish()?;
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires explicit isolated Linux root execution and a compiled proxy-agent"]
async fn live_signed_replacement_and_failed_health_rollback() -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } == 0,
        "test requires root to provision disposable protected files"
    );
    timeout(Duration::from_secs(110), async {
        let temp = tempfile::Builder::new()
            .prefix("proxy-agent-upgrade-test-")
            .tempdir_in("/opt")?;
        let root = temp.path();
        fs::set_permissions(root, fs::Permissions::from_mode(0o755))?;
        let source = std::env::var_os("PROXY_AGENT_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_proxy-agent").into());
        let bytes = fs::read(source)?;
        let installed = root.join("proxy-agent");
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
        let endpoint = Endpoint::server(
            server_quic(&root.join("ca.pem"), &root.join("server.key"))?,
            "127.0.0.1:0".parse()?,
        )?;
        let config = root.join("config.toml");
        public_file(
            &config,
            format!(
                r#"
[node]
address="{}"
server_name="localhost"
ca_file="ca.pem"
registration_key_file="data/registration.secret"
[device]
data_dir="data"
[connection]
heartbeat_seconds=1
[upgrade]
public_key_file="release.pub"
"#,
                endpoint.local_addr()?
            ),
        )?;
        let (events, mut rx) = mpsc::channel(16);
        let node = tokio::spawn(async move {
            while let Some(incoming) = endpoint.accept().await {
                let tx = events.clone();
                tokio::spawn(async move {
                    if let Ok(conn) = incoming.await {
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
            let first = send_image(&conn, &bytes, &version, &signer).await?;
            let promoted = finish_job(&mut rx, first, id, &version, true).await?;
            let second = send_image(&promoted, &bytes, "0.0.0-health-mismatch", &signer).await?;
            finish_job(&mut rx, second, id, &version, false).await?;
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
