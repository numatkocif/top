use crate::{ReleaseManifest, Target};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    fmt, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;

pub const PROTOCOL_VERSION: u16 = 1;
pub const ALPN: &[u8] = b"proxy-v1";
pub const MAX_CONTROL_FRAME: usize = 65_536;
const MAX_DATAGRAM: usize = 65_535;

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Register {
    pub device_id: Uuid,
    pub protocol_version: u16,
    pub registration_key: String,
    pub hostname: String,
    pub agent_version: String,
    pub os_version: String,
    pub architecture: String,
    pub ipv4: bool,
    pub ipv6: bool,
    pub capabilities: Vec<String>,
}

impl Register {
    pub fn validate(&self) -> io::Result<()> {
        let text = |value: &str, bound| {
            !value.is_empty() && value.len() <= bound && !value.chars().any(char::is_control)
        };
        if self.device_id.is_nil()
            || !text(&self.registration_key, 512)
            || !text(&self.hostname, 255)
            || !text(&self.agent_version, 64)
            || !text(&self.os_version, 255)
            || !text(&self.architecture, 32)
            || self.capabilities.len() > 16
            || self.capabilities.iter().any(|value| !text(value, 64))
        {
            return Err(invalid("invalid registration fields"));
        }
        Ok(())
    }
}

impl fmt::Debug for Register {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Register")
            .field("device_id", &self.device_id)
            .field("protocol_version", &self.protocol_version)
            .field("agent_version", &self.agent_version)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeObservation {
    pub ip: IpAddr,
    pub unix_seconds: u64,
    pub request_id: Uuid,
    pub nonce: Option<String>,
    pub signature: Option<String>,
}

impl ProbeObservation {
    pub fn signing_bytes(&self) -> Vec<u8> {
        format!(
            "proxy-ip-check-v1\n{}\n{}\n{}\n{}\n",
            self.ip,
            self.unix_seconds,
            self.request_id,
            self.nonce.as_deref().unwrap_or_default()
        )
        .into_bytes()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Control {
    Register(Register),
    Registered {
        node_id: Uuid,
        generation: u64,
        probe_challenge: String,
    },
    Rejected {
        reason: String,
    },
    Heartbeat,
    HeartbeatAck,
    UpgradeStatus {
        job_id: Uuid,
        success: bool,
        reason: String,
    },
    DeviceInfo {
        ipv4: Option<ProbeObservation>,
        ipv6: Option<ProbeObservation>,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum SessionRequest {
    Tcp {
        id: Uuid,
        target: Target,
    },
    ResolveTcp {
        target: Target,
    },
    Udp {
        id: Uuid,
    },
    ResolveUdp {
        id: Uuid,
        target: Target,
    },
    Upgrade {
        job_id: Uuid,
        manifest: ReleaseManifest,
        signature: String,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SessionResult {
    pub code: u8,
    pub bound: Option<SocketAddr>,
}

pub async fn read_frame<T: DeserializeOwned>(
    reader: &mut (impl AsyncRead + Unpin),
) -> io::Result<T> {
    let length = reader.read_u32().await? as usize;
    if length == 0 || length > MAX_CONTROL_FRAME {
        return Err(invalid("control frame exceeds the supported length"));
    }
    let mut data = vec![0; length];
    reader.read_exact(&mut data).await?;
    serde_json::from_slice(&data).map_err(|_| invalid("invalid control frame"))
}

pub async fn write_frame<T: Serialize>(
    writer: &mut (impl AsyncWrite + Unpin),
    value: &T,
) -> io::Result<()> {
    let data = serde_json::to_vec(value).map_err(|_| invalid("cannot serialize control frame"))?;
    if data.len() > MAX_CONTROL_FRAME {
        return Err(invalid("control frame exceeds the supported length"));
    }
    writer.write_u32(data.len() as u32).await?;
    writer.write_all(&data).await
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveResult {
    pub code: u8,
    pub addresses: Vec<SocketAddr>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Datagram {
    pub session_id: Uuid,
    pub target: Target,
    pub payload: Bytes,
}

impl Datagram {
    pub fn encode(&self) -> io::Result<Bytes> {
        self.target.validate()?;
        let header_len = match &self.target {
            Target::Ip(SocketAddr::V4(_)) => 23,
            Target::Ip(SocketAddr::V6(_)) => 35,
            Target::Domain { host, .. } => 20 + host.len(),
        };
        let len = header_len + self.payload.len();
        if len > MAX_DATAGRAM {
            return Err(invalid("datagram exceeds wire length"));
        }
        let mut output = BytesMut::with_capacity(len);
        output.extend_from_slice(self.session_id.as_bytes());
        match &self.target {
            Target::Ip(address) => match address.ip() {
                IpAddr::V4(ip) => {
                    output.put_u8(1);
                    output.extend_from_slice(&ip.octets());
                }
                IpAddr::V6(ip) => {
                    output.put_u8(4);
                    output.extend_from_slice(&ip.octets());
                }
            },
            Target::Domain { host, .. } => {
                output.put_u8(3);
                output.put_u8(host.len() as u8);
                output.extend_from_slice(host.as_bytes());
            }
        }
        output.put_u16(self.target.port());
        output.extend_from_slice(&self.payload);
        Ok(output.freeze())
    }

    pub fn decode(mut input: Bytes) -> io::Result<Self> {
        if !(19..=MAX_DATAGRAM).contains(&input.len()) {
            return Err(invalid("invalid datagram length"));
        }
        let session_id = Uuid::from_u128(input.get_u128());
        let target = match input.get_u8() {
            1 if input.remaining() >= 6 => {
                let ip = Ipv4Addr::from(input.get_u32());
                Target::Ip(SocketAddr::new(ip.into(), input.get_u16()))
            }
            4 if input.remaining() >= 18 => {
                let ip = Ipv6Addr::from(input.get_u128());
                Target::Ip(SocketAddr::new(ip.into(), input.get_u16()))
            }
            3 if input.remaining() >= 3 => {
                let length = usize::from(input.get_u8());
                if input.remaining() < length + 2 {
                    return Err(invalid("truncated datagram address"));
                }
                let host = std::str::from_utf8(&input[..length])
                    .map_err(|_| invalid("invalid datagram domain"))?
                    .to_owned();
                input.advance(length);
                Target::Domain {
                    host,
                    port: input.get_u16(),
                }
            }
            _ => return Err(invalid("invalid datagram address type or length")),
        };
        target.validate()?;
        Ok(Self {
            session_id,
            target,
            payload: input,
        })
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}
