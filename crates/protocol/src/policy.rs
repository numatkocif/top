use serde::{Deserialize, Serialize};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};

const DEFAULT_BLOCKED_PORTS: [u16; 24] = [
    22, 23, 25, 110, 111, 135, 137, 138, 139, 143, 445, 465, 587, 2375, 2376, 3389, 5432, 5900,
    6379, 1888, 18880, 18888, 27017, 11211,
];
const MAX_DNS_RESULTS: usize = 32;

#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    Ip(SocketAddr),
    Domain { host: String, port: u16 },
}

impl Target {
    pub fn port(&self) -> u16 {
        match self {
            Target::Ip(address) => address.port(),
            Target::Domain { port, .. } => *port,
        }
    }

    pub fn validate(&self) -> io::Result<()> {
        if self.port() == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "zero destination port",
            ));
        }
        if let Self::Domain { host, .. } = self {
            let name = host.strip_suffix('.').unwrap_or(host);
            let valid = !name.is_empty()
                && name.len() <= 253
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && !label.starts_with('-')
                        && !label.ends_with('-')
                        && label
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
                });
            if !valid {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid DNS name",
                ));
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    pub blocked_ports: Vec<u16>,
    pub allowed_targets: Vec<SocketAddr>,
    pub blocked_addresses: Vec<IpAddr>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            blocked_ports: DEFAULT_BLOCKED_PORTS.to_vec(),
            allowed_targets: Vec::new(),
            blocked_addresses: Vec::new(),
        }
    }
}

impl Policy {
    pub fn check_target(&self, target: &Target) -> io::Result<()> {
        target.validate()?;
        match target {
            Target::Ip(address) => self.check_addr(*address),
            Target::Domain { port, .. } if self.blocked_ports.contains(port) => Err(denied()),
            Target::Domain { .. } => Ok(()),
        }
    }

    pub fn check_addr(&self, address: SocketAddr) -> io::Result<()> {
        let address = canonical(address);
        let ip = address.ip();
        if address.port() == 0
            || self
                .blocked_addresses
                .iter()
                .any(|item| item.to_canonical() == ip)
        {
            return Err(denied());
        }
        if self
            .allowed_targets
            .iter()
            .any(|item| canonical(*item) == address)
        {
            return Ok(());
        }
        if self.blocked_ports.contains(&address.port()) {
            return Err(denied());
        }
        match ip {
            IpAddr::V4(ip) if public_v4(ip) => Ok(()),
            IpAddr::V6(ip) if public_v6(ip) => Ok(()),
            _ => Err(denied()),
        }
    }

    /// Returns only checked socket addresses. Callers connect to these directly.
    pub async fn resolve(&self, target: &Target) -> io::Result<Vec<SocketAddr>> {
        self.check_target(target)?;
        match target {
            Target::Ip(address) => Ok(vec![canonical(*address)]),
            Target::Domain { host, port } => {
                let mut addresses = Vec::with_capacity(4);
                for address in tokio::net::lookup_host((host.as_str(), *port))
                    .await?
                    .take(MAX_DNS_RESULTS)
                {
                    let address = canonical(address);
                    if self.check_addr(address).is_ok() && !addresses.contains(&address) {
                        addresses.push(address);
                    }
                }
                if addresses.is_empty() {
                    return Err(denied());
                }
                Ok(addresses)
            }
        }
    }
}

pub fn canonical(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(address) => match address.ip().to_ipv4_mapped() {
            Some(ip) => SocketAddr::new(IpAddr::V4(ip), address.port()),
            None => SocketAddr::V6(address),
        },
        SocketAddr::V4(_) => address,
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "destination denied by policy",
    )
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127 | 224..=255, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 168, _)
            | (192, 88, 99)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
    )
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    (0x2000..=0x3fff).contains(&a)
        && !matches!(
            (a, b),
            (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
        )
}
