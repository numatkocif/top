mod config;
mod egress;
mod identity;
mod install;
mod probe;
mod transport;
mod upgrade;

use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand};
use config::Config;
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    fs,
    net::SocketAddr,
    os::unix::fs::{FileTypeExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{UnixListener, UnixStream},
    sync::{Semaphore, watch},
    time::timeout,
};
use tokio_util::sync::CancellationToken;
use tracing_subscriber::{Registry, filter::LevelFilter, prelude::*, reload};
use uuid::Uuid;
static LOG_FILTER: std::sync::OnceLock<reload::Handle<LevelFilter, Registry>> =
    std::sync::OnceLock::new();

fn set_log_level(cfg: &Config) -> Result<()> {
    if let Some(handle) = LOG_FILTER.get() {
        handle.reload(cfg.logging.level.parse::<LevelFilter>()?)?;
    }
    Ok(())
}

#[derive(Parser)]
#[command(
    name = proxy_protocol::RELAY_PROGRAM,
    version,
    about = "Authorized device egress relay"
)]
struct Args {
    /// Use an explicit configuration file instead of the managed launch configuration.
    #[arg(long, global = true)]
    config: Option<PathBuf>,
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the relay in the foreground for a WSS node.
    Run {
        /// Node URL such as wss://n.toptwo.online/relay.
        endpoint: Option<String>,
        /// HTTP CONNECT proxy URL for reaching the node.
        #[arg(long, requires = "endpoint")]
        proxy: Option<String>,
    },
    #[command(hide = true)]
    Worker,
    /// Create or read the persistent device identity.
    Init,
    /// Show tunnel registration and current sessions.
    Status,
    /// Show device identity and platform.
    Info,
    /// Show process-lifetime payload and drop counters.
    Traffic,
    /// Disconnect the current tunnel and reconnect.
    Reconnect,
    /// Check or reload the local configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Inspect local prerequisites and live state.
    Doctor,
    /// Print the program and protocol versions.
    Version,
}
#[derive(Subcommand)]
enum ConfigCommand {
    /// Validate configuration, TLS roots and protected registration key.
    Check,
    /// Apply supported changes to the running service.
    Reload,
}

#[derive(Default, Serialize)]
struct LinkState {
    online: bool,
    last_error: Option<String>,
    node: Option<Uuid>,
    generation: Option<u64>,
    peer: Option<SocketAddr>,
}
pub(crate) fn add_counter(counter: &AtomicU64, bytes: u64) {
    let previous = counter
        .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
            Some(n.saturating_add(bytes))
        })
        .expect("counter update always succeeds");
    if previous != u64::MAX && previous.checked_add(bytes).is_none() {
        tracing::error!("relay diagnostic counter saturated");
    }
}

struct State {
    id: Uuid,
    settings: watch::Sender<Arc<Config>>,
    link: Mutex<LinkState>,
    registrations: AtomicU64,
    restart: watch::Sender<bool>,
    upgrade_slot: Arc<Semaphore>,
    tcp: AtomicUsize,
    udp: AtomicUsize,
    up: AtomicU64,
    down: AtomicU64,
    dropped: AtomicU64,
}
impl State {
    fn new(id: Uuid, cfg: Config) -> Self {
        Self {
            id,
            settings: watch::channel(Arc::new(cfg)).0,
            link: Mutex::default(),
            registrations: AtomicU64::default(),
            restart: watch::channel(false).0,
            upgrade_slot: Arc::new(Semaphore::new(1)),
            tcp: AtomicUsize::default(),
            udp: AtomicUsize::default(),
            up: AtomicU64::default(),
            down: AtomicU64::default(),
            dropped: AtomicU64::default(),
        }
    }
    fn status(&self) -> Value {
        json!({"device_id":self.id,"pid":std::process::id(),"uid":unsafe {libc::geteuid()},"fd_limit":fd_limit(),"agent_version":env!("CARGO_PKG_VERSION"),
            "transport": "wss", "node_endpoint": self.settings.borrow().node.address,
            "via_http_connect": self.settings.borrow().node.proxy.is_some(), "tunnel": &*self.link.lock().unwrap(),
            "active_tcp":self.tcp.load(Ordering::Relaxed),"active_udp":self.udp.load(Ordering::Relaxed),
            "registrations":self.registrations.load(Ordering::Relaxed)})
    }
}
fn validate_assets(cfg: &Config) -> Result<()> {
    cfg.registration_key()?;
    if cfg.upgrade.public_key_file.is_some() {
        upgrade::public_key(cfg)?;
    }
    cfg.tls_roots()?;
    probe::Probes::new(&cfg.probe)?;
    Ok(())
}

fn dispatch(
    action: &str,
    state: &State,
    path: &Path,
    reconnect: &watch::Sender<u64>,
) -> Result<Value> {
    match action {
        "status" => Ok(state.status()),
        "info" => Ok(
            json!({"device_id":state.id,"architecture":std::env::consts::ARCH,"os":std::env::consts::OS,
            "agent_version":env!("CARGO_PKG_VERSION"), "protocol_version":proxy_protocol::PROTOCOL_VERSION}),
        ),
        "traffic" => Ok(
            json!({"upload_bytes":state.up.load(Ordering::Relaxed).to_string(),
            "download_bytes":state.down.load(Ordering::Relaxed).to_string(),"udp_drops":state.dropped.load(Ordering::Relaxed).to_string(),"period":"process lifetime"}),
        ),
        "reconnect" => {
            reconnect.send_modify(|v| *v = v.wrapping_add(1));
            Ok(json!({"reconnect_requested":true}))
        }
        "reload" => {
            let next = Config::load(path)?;
            let old = state.settings.borrow().clone();
            ensure!(
                old.device == next.device
                    && old.node == next.node
                    && old.limits.dns == next.limits.dns
                    && old.probe == next.probe
                    && old.upgrade == next.upgrade
                    && old.network == next.network
                    && old.connection.heartbeat_seconds == next.connection.heartbeat_seconds,
                "these configuration changes require a restart"
            );
            validate_assets(&next)?;
            set_log_level(&next)?;
            state.settings.send_replace(Arc::new(next));
            tracing::info!("authorized local configuration reload");
            Ok(json!({"reloaded":true}))
        }
        _ => bail!("unsupported local control request"),
    }
}
async fn local(
    listener: UnixListener,
    path: PathBuf,
    state: Arc<State>,
    reconnect: watch::Sender<u64>,
) -> Result<()> {
    let slots = Arc::new(Semaphore::new(8));
    loop {
        let (socket, _) = listener.accept().await?;
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let (path, state, reconnect) = (path.clone(), state.clone(), reconnect.clone());
        tokio::spawn(async move {
            let _slot = slot;
            let (mut read, mut write) = socket.into_split();
            let _ = timeout(Duration::from_secs(10), async {
                let action: String = proxy_protocol::read_frame(&mut read).await?;
                let response = match tokio::task::spawn_blocking(move || {
                    dispatch(&action, &state, &path, &reconnect)
                })
                .await?
                {
                    Ok(v) => json!({"ok":true,"data":v}),
                    Err(err) => json!({"ok":false,"error":err.to_string()}),
                };
                proxy_protocol::write_frame(&mut write, &response).await?;
                Ok::<(), anyhow::Error>(())
            })
            .await;
        });
    }
}
async fn control_request(cfg: &Config, action: &str) -> Result<Value> {
    timeout(Duration::from_secs(10), async {
        let mut socket = UnixStream::connect(cfg.device.data_dir.join("control.sock"))
            .await
            .context("connect relay local control socket")?;
        proxy_protocol::write_frame(&mut socket, &action).await?;
        let response: Value = proxy_protocol::read_frame(&mut socket).await?;
        ensure!(
            response["ok"] == true,
            "{}",
            response["error"].as_str().unwrap_or("local control failed")
        );
        Ok(response["data"].clone())
    })
    .await?
}

async fn serve(
    config: Config,
    path: PathBuf,
    foreground: Option<install::ForegroundStartup>,
) -> Result<()> {
    ensure!(
        unsafe { libc::geteuid() } != 0,
        "run the relay under a dedicated non-root account"
    );
    validate_assets(&config)?;
    let id = identity::device_id(&config.device.data_dir)?;
    let _lock = if foreground.is_some() {
        None
    } else {
        Some(install::lock_runtime(&config.device.data_dir)?)
    };
    let control_path = config.device.data_dir.join("control.sock");
    match fs::symlink_metadata(&control_path) {
        Ok(meta) if meta.file_type().is_socket() => fs::remove_file(&control_path)?,
        Ok(_) => bail!("local control path exists and is not a socket"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => (),
        Err(err) => return Err(err.into()),
    }
    let listener = UnixListener::bind(&control_path)?;
    let _guard = SocketGuard(control_path.clone());
    fs::set_permissions(&control_path, fs::Permissions::from_mode(0o600))?;
    let state = Arc::new(State::new(id, config));
    let (reconnect, rx) = watch::channel(0);
    let mut restart = state.restart.subscribe();
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let stop = CancellationToken::new();
    let lifetime = async {
        let result = tokio::select! {
            r = local(listener,path,state.clone(),reconnect) => r,
            _ = restart.changed() => Ok(()),
            _ = term.recv() => Ok(()),
            _ = tokio::signal::ctrl_c() => Ok(()),
        };
        stop.cancel();
        result
    };
    let (result, ()) = tokio::join!(lifetime, transport::run(state.clone(), rx, stop.clone()));
    result
}
struct SocketGuard(PathBuf);
impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

fn fd_limit() -> Option<u64> {
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return None;
    }
    Some(unsafe { limit.assume_init() }.rlim_cur)
}

fn disk_available(dir: &Path) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    let path = std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return None;
    }
    let stat = unsafe { stat.assume_init() };
    u64::try_from(u128::from(stat.f_bavail) * u128::from(stat.f_frsize)).ok()
}

async fn doctor(cfg: &Config) -> Value {
    let live = control_request(cfg, "status").await.ok();
    let fd = live
        .as_ref()
        .and_then(|v| v["fd_limit"].as_u64())
        .or_else(fd_limit);
    let uid = live
        .as_ref()
        .and_then(|v| v["uid"].as_u64())
        .unwrap_or_else(|| u64::from(unsafe { libc::geteuid() }));
    let mut checks = Vec::new();
    let mut add = |name: &str, status: &str, detail: Value| {
        checks.push(json!({"check":name,"status":status,"detail":detail}))
    };
    let assets = validate_assets(cfg);
    add(
        "configuration_and_keys",
        if assets.is_ok() { "PASS" } else { "FAIL" },
        json!(assets.err().map(|e| e.to_string())),
    );
    add(
        "non_root",
        if uid == 0 { "FAIL" } else { "PASS" },
        json!(uid),
    );
    add(
        "platform",
        if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            "PASS"
        } else {
            "WARN"
        },
        json!(format!(
            "{}-{}",
            std::env::consts::OS,
            std::env::consts::ARCH
        )),
    );
    add(
        "file_descriptors",
        if fd.is_some_and(|n| n >= (cfg.limits.sessions * 2 + 64) as _) {
            "PASS"
        } else {
            "WARN"
        },
        json!(fd),
    );
    add(
        "registration",
        if live.as_ref().is_some_and(|v| v["tunnel"]["online"] == true) {
            "PASS"
        } else {
            "UNKNOWN"
        },
        json!(live),
    );
    let dial = if let Some(proxy) = &cfg.node.proxy {
        proxy_protocol::tunnel::validate_proxy(proxy)
    } else {
        proxy_protocol::tunnel::validate_endpoint(&cfg.node.address)
    };
    let resolved = timeout(cfg.timeout(), async {
        let dial = dial?;
        let host = dial.host_str().context("missing dial host")?;
        let host = host.trim_matches(['[', ']']);
        let port = dial.port_or_known_default().context("missing dial port")?;
        let mut addresses = tokio::net::lookup_host((host, port)).await?;
        Ok::<bool, anyhow::Error>(addresses.next().is_some())
    })
    .await;
    add(
        "dial_endpoint_resolution",
        if matches!(resolved, Ok(Ok(true))) {
            "PASS"
        } else {
            "FAIL"
        },
        json!({"via_http_connect":cfg.node.proxy.is_some()}),
    );
    let (v4, v6) = config::address_families(&cfg.network);
    add(
        "local_addresses",
        if v4 || v6 { "PASS" } else { "WARN" },
        json!({"ipv4":v4,"ipv6":v6}),
    );
    let disk = disk_available(&cfg.device.data_dir);
    add(
        "available_storage",
        if disk.is_none() {
            "UNKNOWN"
        } else if disk.is_some_and(|n| n < 64 * 1024 * 1024) {
            "WARN"
        } else {
            "PASS"
        },
        json!({"bytes":disk}),
    );
    let memory = std::fs::read_to_string("/proc/meminfo").ok().and_then(|s| {
        s.lines().find_map(|l| {
            l.strip_prefix("MemAvailable:")?
                .split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
        })
    });
    add(
        "system_memory",
        if memory.is_some_and(|n| n > 0) {
            "PASS"
        } else {
            "UNKNOWN"
        },
        json!({"available_kib":memory}),
    );
    let socket = fs::symlink_metadata(cfg.device.data_dir.join("control.sock")).ok();
    add(
        "control_socket",
        match &socket {
            None => "UNKNOWN",
            Some(m) if m.file_type().is_socket() && m.permissions().mode() & 0o077 == 0 => "PASS",
            _ => "FAIL",
        },
        json!(socket.map(|m| format!("{:o}", m.permissions().mode() & 0o777))),
    );
    let verified = live.as_ref().is_some_and(|v| v["tunnel"]["online"] == true);
    add(
        "node_tls_and_wss",
        if verified { "PASS" } else { "UNKNOWN" },
        json!({"authenticated_tunnel":verified}),
    );
    add(
        "public_firewall",
        "UNKNOWN",
        json!("requires external observation"),
    );
    json!({"checks":checks})
}

fn print_value(value: &Value, as_json: bool) {
    if as_json {
        println!(
            "{}",
            serde_json::to_string_pretty(value).expect("serializable")
        );
        return;
    }
    fn field(prefix: &str, v: &Value) {
        match v {
            Value::Object(map) => {
                for (k, v) in map {
                    let key = if prefix.is_empty() {
                        k.clone()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    field(&key, v);
                }
            }
            Value::Array(list) => {
                for (i, v) in list.iter().enumerate() {
                    field(&format!("{prefix}[{i}]"), v);
                }
            }
            Value::String(s) => println!("{prefix:<26} {s}"),
            _ => println!("{prefix:<26} {v}"),
        }
    }
    field("", value);
}

fn main() -> Result<()> {
    let mut args = Args::parse();
    let foreground = if let Commands::Run {
        endpoint: Some(endpoint),
        proxy,
    } = &args.command
    {
        ensure!(
            args.config.is_none(),
            "use either a positional node endpoint or --config"
        );
        let prepared = install::prepare_foreground(endpoint, proxy.as_deref())?;
        args.config = Some(prepared.config.clone());
        Some(prepared)
    } else {
        None
    };
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()?;
    let result = runtime.block_on(command(args, foreground));
    // The system resolver may still have an OS lookup in flight after tunnel cancellation.
    runtime.shutdown_timeout(Duration::from_secs(3));
    result
}

async fn command(args: Args, foreground: Option<install::ForegroundStartup>) -> Result<()> {
    let (level, handle) = reload::Layer::new(LevelFilter::INFO);
    tracing_subscriber::registry()
        .with(level)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stderr)
                .with_target(false)
                .with_ansi(false),
        )
        .init();
    let _ = LOG_FILTER.set(handle);
    if matches!(args.command, Commands::Version) {
        print_value(
            &json!({"version":env!("CARGO_PKG_VERSION"),"protocol_version":proxy_protocol::PROTOCOL_VERSION}),
            args.json,
        );
        return Ok(());
    }
    let path = args.config.unwrap_or_else(config::default_config_path);
    let cfg = Config::load(&path)?;
    set_log_level(&cfg)?;
    let value = match args.command {
        Commands::Run { .. } if cfg.upgrade.public_key_file.is_some() => {
            return upgrade::supervise(cfg, path).await;
        }
        Commands::Run { .. } | Commands::Worker => return serve(cfg, path, foreground).await,
        Commands::Init => json!({"device_id":identity::device_id(&cfg.device.data_dir)?}),
        Commands::Status => control_request(&cfg, "status").await?,
        Commands::Info => control_request(&cfg, "info").await?,
        Commands::Traffic => control_request(&cfg, "traffic").await?,
        Commands::Reconnect => control_request(&cfg, "reconnect").await?,
        Commands::Config {
            command: ConfigCommand::Check,
        } => {
            validate_assets(&cfg)?;
            json!({"configuration":"valid"})
        }
        Commands::Config {
            command: ConfigCommand::Reload,
        } => control_request(&cfg, "reload").await?,
        Commands::Doctor => doctor(&cfg).await,
        Commands::Version => unreachable!(),
    };
    print_value(&value, args.json);
    if value["checks"]
        .as_array()
        .is_some_and(|arr| arr.iter().any(|c| c["status"] == "FAIL"))
    {
        bail!("one or more doctor checks failed");
    }
    Ok(())
}
