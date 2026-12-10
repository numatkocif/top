use anyhow::{Context, Result, bail, ensure};
use proxy_protocol::Policy;
use serde::Deserialize;
use std::{
    fs,
    net::{IpAddr, Ipv6Addr},
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub node: Node,
    pub device: Device,
    #[serde(default)]
    pub network: Network,
    #[serde(default)]
    pub connection: Connection,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub policy: Policy,
    #[serde(default)]
    pub probe: Probe,
    #[serde(default)]
    pub upgrade: Upgrade,
    #[serde(default)]
    pub logging: Logging,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Logging {
    pub level: String,
}
impl Default for Logging {
    fn default() -> Self {
        Self {
            level: "info".into(),
        }
    }
}

#[derive(Clone, PartialEq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Upgrade {
    pub public_key_file: Option<PathBuf>,
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Node {
    pub address: String,
    pub server_name: String,
    pub ca_file: Option<PathBuf>,
    pub registration_key_file: Option<PathBuf>,
    #[serde(default)]
    pub open_enrollment: bool,
}

pub const INSTALL_DIR: &str = "/opt/top-relay";
pub const MANAGED_CONFIG: &str = "/opt/top-relay/managed.toml";
pub const LEGACY_CONFIG: &str = "/opt/top-relay/config.toml";
pub const MANAGED_DATA: &str = "/opt/top-relay/data";
pub const LOCAL_CONFIG: &str = "managed.toml";

pub fn local_state_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .map(|home| home.join(".top-relay"))
}

fn enrollment_endpoint(endpoint: &str) -> Result<(String, String)> {
    let (host, port) = endpoint
        .rsplit_once(':')
        .context("expected host:port or [IPv6]:port for node endpoint")?;
    let port: u16 = port.parse().context("invalid node port")?;
    ensure!(port != 0, "invalid node port");
    if let Some(host) = host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
    {
        let ip: Ipv6Addr = host.parse().context("invalid node IPv6 address")?;
        ensure!(!ip.is_unspecified(), "unspecified node IPv6 address");
        return Ok((format!("[{ip}]:{port}"), ip.to_string()));
    }
    ensure!(
        !host.contains(':'),
        "IPv6 node addresses must be in brackets"
    );
    let name = rustls::pki_types::ServerName::try_from(host).context("invalid node host")?;
    ensure!(
        !matches!(name, rustls::pki_types::ServerName::IpAddress(ip)
            if IpAddr::from(ip).is_unspecified()),
        "unspecified node IP address"
    );
    let host = host.to_ascii_lowercase();
    Ok((format!("{host}:{port}"), host))
}

pub fn managed_config(endpoint: &str) -> Result<String> {
    endpoint_config(endpoint, MANAGED_DATA)
}

pub fn endpoint_config(endpoint: &str, data_dir: &str) -> Result<String> {
    let (address, server_name) = enrollment_endpoint(endpoint)?;
    Ok(format!(
        "[node]\naddress = {address:?}\nserver_name = {server_name:?}\nopen_enrollment = true\n\n[device]\ndata_dir = {data_dir:?}\n"
    ))
}

pub fn default_config_path() -> PathBuf {
    if unsafe { libc::geteuid() } != 0
        && !crate::install::uses_systemd()
        && let Some(path) = local_state_path().map(|dir| dir.join(LOCAL_CONFIG))
        && path.symlink_metadata().is_ok()
    {
        return path;
    }
    if fs::symlink_metadata(MANAGED_CONFIG).is_ok() {
        MANAGED_CONFIG.into()
    } else {
        LEGACY_CONFIG.into()
    }
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Device {
    pub data_dir: PathBuf,
}

#[derive(Clone, PartialEq, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Network {
    pub ipv4: Option<bool>,
    pub ipv6: Option<bool>,
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Connection {
    pub handshake_seconds: u64,
    pub target_seconds: u64,
    pub tcp_idle_seconds: u64,
    pub udp_idle_seconds: u64,
    pub heartbeat_seconds: u64,
}
impl Default for Connection {
    fn default() -> Self {
        Self {
            handshake_seconds: 10,
            target_seconds: 10,
            tcp_idle_seconds: 300,
            udp_idle_seconds: 60,
            heartbeat_seconds: 10,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    pub sessions: usize,
    pub dns: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            sessions: 1000,
            dns: 32,
        }
    }
}

#[derive(Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Probe {
    pub ipv4_url: Option<String>,
    pub ipv6_url: Option<String>,
    pub ca_file: Option<PathBuf>,
    pub interval_seconds: u64,
}
impl Default for Probe {
    fn default() -> Self {
        Self {
            ipv4_url: None,
            ipv6_url: None,
            ca_file: None,
            interval_seconds: 60,
        }
    }
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).context("read relay configuration")?;
        // A TOML decoder error can include raw input lines. Never log the input.
        let mut cfg: Self =
            toml::from_str(&raw).map_err(|_| anyhow::anyhow!("invalid relay configuration"))?;
        let parent = path.parent().unwrap_or(Path::new("."));
        cfg.node.ca_file = cfg.node.ca_file.map(|path| parent.join(path));
        cfg.node.registration_key_file =
            cfg.node.registration_key_file.map(|path| parent.join(path));
        cfg.device.data_dir = parent.join(&cfg.device.data_dir);
        cfg.probe.ca_file = cfg.probe.ca_file.as_ref().map(|p| parent.join(p));
        cfg.upgrade.public_key_file = cfg.upgrade.public_key_file.as_ref().map(|p| parent.join(p));
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        self.logging
            .level
            .parse::<tracing_subscriber::filter::LevelFilter>()
            .context("invalid log level")?;
        let node = &self.node;
        ensure!(node.address.len() <= 320, "invalid node endpoint");
        let (host, port) = node
            .address
            .rsplit_once(':')
            .context("expected host:port for node address")?;
        ensure!(
            !host.is_empty() && port.parse::<u16>().is_ok_and(|p| p > 0),
            "invalid node endpoint"
        );
        rustls::pki_types::ServerName::try_from(node.server_name.as_str())
            .context("invalid TLS server name")?;
        if node.open_enrollment {
            let (_, server_name) = enrollment_endpoint(&node.address)?;
            ensure!(
                node.ca_file.is_none()
                    && node.registration_key_file.is_none()
                    && node.server_name == server_name,
                "open enrollment requires public TLS for the exact node endpoint"
            );
        } else {
            ensure!(
                node.ca_file.is_some() && node.registration_key_file.is_some(),
                "configured enrollment requires a CA and registration key file"
            );
        }
        ensure!(
            (1..=10_000).contains(&self.limits.sessions) && (1..=256).contains(&self.limits.dns),
            "invalid resource limits"
        );
        let c = &self.connection;
        ensure!(
            (1..=300).contains(&c.handshake_seconds) && (1..=300).contains(&c.target_seconds),
            "invalid connection deadline"
        );
        ensure!(
            (1..=86_400).contains(&c.tcp_idle_seconds)
                && (1..=86_400).contains(&c.udp_idle_seconds),
            "invalid idle timeout"
        );
        ensure!(
            (1..=10).contains(&c.heartbeat_seconds),
            "heartbeat must be within 1 to 10 seconds"
        );
        ensure!(
            (5..=3600).contains(&self.probe.interval_seconds),
            "invalid probe interval"
        );
        ensure!(
            self.network.ipv4 != Some(false) || self.network.ipv6 != Some(false),
            "at least one address family is required"
        );
        ensure!(
            !self.policy.blocked_ports.contains(&0)
                && self.policy.allowed_targets.iter().all(|a| a.port() != 0),
            "invalid target policy"
        );
        for endpoint in [&self.probe.ipv4_url, &self.probe.ipv6_url]
            .into_iter()
            .flatten()
        {
            let url =
                reqwest::Url::parse(endpoint).map_err(|_| anyhow::anyhow!("invalid probe URL"))?;
            if url.scheme() != "https"
                || url.host().is_none()
                || !url.username().is_empty()
                || url.password().is_some()
                || url.fragment().is_some()
            {
                bail!("probe endpoint must be an HTTPS URL without credentials or fragment");
            }
        }
        Ok(())
    }
    pub fn timeout(&self) -> Duration {
        Duration::from_secs(self.connection.handshake_seconds)
    }

    pub fn registration_key(&self) -> Result<String> {
        let Some(registration_key_file) = &self.node.registration_key_file else {
            return crate::identity::open_registration_key(&self.device.data_dir);
        };
        let raw = crate::identity::private_file(registration_key_file, 1024)?;
        let key = raw.trim_end_matches(['\r', '\n']);
        ensure!(
            (32..=512).contains(&key.len()) && key.bytes().all(|b| b.is_ascii_graphic()),
            "invalid registration key file"
        );
        Ok(key.to_owned())
    }

    pub fn client_quic(&self) -> Result<quinn::ClientConfig> {
        if let Some(ca_file) = &self.node.ca_file {
            return proxy_protocol::client_quic(ca_file);
        }
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        proxy_protocol::client_quic_with_roots(roots)
    }
}

pub fn address_families(cfg: &Network) -> (bool, bool) {
    let detected = local_ips().unwrap_or_default();
    (cfg.ipv4.unwrap_or_else(|| detected.iter().any(|ip| ip.is_ipv4() && !ip.is_loopback())),
     cfg.ipv6.unwrap_or_else(|| detected.iter().any(|ip| matches!(ip, IpAddr::V6(v6) if !v6.is_loopback() && !v6.is_unicast_link_local()))))
}

pub fn local_ips() -> std::io::Result<Vec<IpAddr>> {
    let mut head = std::ptr::null_mut();
    // The OS owns the linked list until freeifaddrs; address types follow sa_family.
    unsafe {
        if libc::getifaddrs(&mut head) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut out = Vec::new();
        let mut current = head;
        while !current.is_null() {
            let entry = &*current;
            if !entry.ifa_addr.is_null() && entry.ifa_flags & libc::IFF_UP as libc::c_uint != 0 {
                match (*entry.ifa_addr).sa_family as i32 {
                    libc::AF_INET => {
                        let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in>();
                        out.push(IpAddr::V4(addr.sin_addr.s_addr.to_ne_bytes().into()));
                    }
                    libc::AF_INET6 => {
                        let addr = &*entry.ifa_addr.cast::<libc::sockaddr_in6>();
                        out.push(IpAddr::V6(addr.sin6_addr.s6_addr.into()));
                    }
                    _ => (),
                }
            }
            current = entry.ifa_next;
        }
        libc::freeifaddrs(head);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn managed_endpoints_set_matching_certificate_identity() {
        for (input, address, server_name) in [
            ("192.0.2.1:18888", "192.0.2.1:18888", "192.0.2.1"),
            ("node.example:18888", "node.example:18888", "node.example"),
            ("[2001:db8::1]:18888", "[2001:db8::1]:18888", "2001:db8::1"),
        ] {
            let generated = managed_config(input).unwrap();
            let config: Config = toml::from_str(&generated).unwrap();
            config.validate().unwrap();
            assert_eq!(config.node.address, address);
            assert_eq!(config.node.server_name, server_name);
            assert!(config.node.open_enrollment);
            assert!(config.node.ca_file.is_none());
        }
    }

    #[test]
    fn managed_endpoints_reject_invalid_or_ambiguous_values() {
        for endpoint in [
            "192.0.2.1",
            "192.0.2.1:0",
            "192.0.2.1:65536",
            "[node.example]:18888",
            "2001:db8::1:18888",
            "https://node.example:18888",
            "node.example:18888\n",
        ] {
            assert!(managed_config(endpoint).is_err(), "accepted {endpoint:?}");
        }
    }
}
