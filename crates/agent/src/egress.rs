use crate::{
    State,
    config::{Config, address_families},
};
use bytes::Bytes;
use proxy_protocol::tunnel::{Connection, RecvStream, SendStream};
use proxy_protocol::{Datagram, SessionRequest, SessionResult, Target, read_frame, write_frame};
use std::{
    collections::HashMap,
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Semaphore, mpsc},
    time::{Instant, timeout},
};
use uuid::Uuid;

#[derive(Clone)]
pub struct Egress {
    config: Arc<Config>,
    tunnel: Connection,
    node_addresses: Arc<Vec<SocketAddr>>,
    dns: Arc<Semaphore>,
    sessions: Arc<Mutex<HashMap<Uuid, Entry>>>,
    state: Arc<State>,
    families: (bool, bool),
    local_ips: Arc<Mutex<LocalAddresses>>,
}
struct LocalAddresses {
    refreshed: Instant,
    addresses: Option<Vec<std::net::IpAddr>>,
}

enum Entry {
    Tcp,
    Udp(mpsc::Sender<Datagram>),
}
struct Slot {
    ctx: Egress,
    id: Uuid,
}
impl Drop for Slot {
    fn drop(&mut self) {
        match self.ctx.sessions.lock().unwrap().remove(&self.id) {
            Some(Entry::Tcp) => {
                self.ctx.state.tcp.fetch_sub(1, Ordering::Relaxed);
            }
            Some(Entry::Udp(_)) => {
                self.ctx.state.udp.fetch_sub(1, Ordering::Relaxed);
            }
            None => (),
        }
    }
}
impl Egress {
    pub async fn new(
        config: Arc<Config>,
        tunnel: Connection,
        state: Arc<State>,
        dns: Arc<Semaphore>,
    ) -> Self {
        let families = address_families(&config.network);
        let mut node_addresses = tunnel.node_address().into_iter().collect::<Vec<_>>();
        if config.node.proxy.is_some()
            && let Ok(endpoint) = proxy_protocol::tunnel::validate_endpoint(&config.node.address)
            && let (Some(host), Some(port)) =
                (endpoint.host_str(), endpoint.port_or_known_default())
            && let Ok(Ok(resolved)) = timeout(
                Duration::from_secs(1),
                tokio::net::lookup_host((host.trim_matches(['[', ']']), port)),
            )
            .await
        {
            node_addresses.extend(resolved.take(16));
        }
        Self {
            config,
            tunnel,
            node_addresses: Arc::new(node_addresses),
            dns,
            sessions: Default::default(),
            state,
            families,
            local_ips: Arc::new(Mutex::new(LocalAddresses {
                refreshed: Instant::now(),
                addresses: crate::config::local_ips().ok(),
            })),
        }
    }

    pub fn configured(&self, config: Arc<Config>) -> Self {
        Self {
            config,
            ..self.clone()
        }
    }
    fn reserve(&self, id: Uuid, entry: Entry) -> Option<Slot> {
        let mut sessions = self.sessions.lock().unwrap();
        if id.is_nil()
            || sessions.len() >= self.config.limits.sessions
            || sessions.contains_key(&id)
        {
            return None;
        }
        match entry {
            Entry::Tcp => self.state.tcp.fetch_add(1, Ordering::Relaxed),
            Entry::Udp(_) => self.state.udp.fetch_add(1, Ordering::Relaxed),
        };
        sessions.insert(id, entry);
        Some(Slot {
            ctx: self.clone(),
            id,
        })
    }

    fn count_drop(&self) {
        crate::add_counter(&self.state.dropped, 1);
    }
    pub fn route(&self, bytes: Bytes) {
        if self
            .tunnel
            .max_datagram_size()
            .is_none_or(|max| bytes.len() > max)
        {
            self.count_drop();
            return;
        }
        let Ok(d) = Datagram::decode(bytes) else {
            self.count_drop();
            return;
        };
        let routes = self.sessions.lock().unwrap();
        if !matches!(routes.get(&d.session_id), Some(Entry::Udp(tx)) if tx.try_send(d).is_ok()) {
            self.count_drop();
        }
    }

    fn check_endpoint(&self, cfg: &Config, addr: SocketAddr) -> io::Result<()> {
        let addr = proxy_protocol::canonical(addr);
        let peer = proxy_protocol::canonical(self.tunnel.remote_address());
        cfg.policy.check_addr(addr)?;
        let exact_exception = cfg
            .policy
            .allowed_targets
            .iter()
            .any(|a| proxy_protocol::canonical(*a) == addr);
        let mut local = self.local_ips.lock().unwrap();
        if local.refreshed.elapsed() >= Duration::from_secs(1) {
            local.addresses = crate::config::local_ips().ok();
            local.refreshed = Instant::now();
        }
        let addresses = local
            .addresses
            .as_ref()
            .ok_or(io::ErrorKind::PermissionDenied)?;
        if addr == peer
            || self.node_addresses.contains(&addr)
            || (!exact_exception
                && (addr.ip() == peer.ip()
                    || addresses.contains(&addr.ip())
                    || self
                        .node_addresses
                        .iter()
                        .any(|node| node.ip() == addr.ip())))
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    async fn addresses(&self, target: Target) -> io::Result<Vec<SocketAddr>> {
        self.config.policy.check_target(&target)?;
        let candidates = match target {
            Target::Ip(a) => vec![proxy_protocol::canonical(a)],
            target => {
                let permit = self
                    .dns
                    .clone()
                    .try_acquire_owned()
                    .map_err(|_| io::Error::other("DNS capacity"))?;
                let cfg = self.config.clone();
                // A cancelled socket operation must not free DNS capacity before the system lookup returns.
                tokio::spawn(async move {
                    let _permit = permit;
                    cfg.policy.resolve(&target).await
                })
                .await
                .map_err(io::Error::other)??
            }
        };
        let mut checked = Vec::new();
        let mut denied = false;
        for addr in candidates {
            if !self.supports_address(addr) {
                continue;
            }
            if self.check_endpoint(&self.config, addr).is_err() {
                denied = true;
                continue;
            }
            if !checked.contains(&addr) {
                checked.push(addr);
            }
        }
        if checked.is_empty() {
            return Err(if denied {
                io::ErrorKind::PermissionDenied
            } else {
                io::ErrorKind::HostUnreachable
            }
            .into());
        }
        Ok(checked)
    }

    fn supports_address(&self, addr: SocketAddr) -> bool {
        (addr.is_ipv4() && self.families.0) || (addr.is_ipv6() && self.families.1)
    }

    async fn connect(&self, addr: SocketAddr) -> io::Result<TcpStream> {
        let addr = proxy_protocol::canonical(addr);
        self.check_endpoint(&self.config, addr)?;
        if !self.supports_address(addr) {
            return Err(io::ErrorKind::HostUnreachable.into());
        }
        TcpStream::connect(addr).await
    }

    pub async fn serve(&self, mut send: SendStream, mut recv: RecvStream) -> anyhow::Result<()> {
        let request = timeout(
            self.config.timeout(),
            read_frame::<SessionRequest>(&mut recv),
        )
        .await??;
        let target_timeout = Duration::from_secs(self.config.connection.target_seconds);
        match request {
            SessionRequest::ResolveTcp { target } => {
                let (code, addresses) = match timeout(target_timeout, self.addresses(target)).await
                {
                    Ok(Ok(checked)) => (0, checked),
                    Ok(Err(err)) => (reply(&err), Vec::new()),
                    Err(_) => (4, Vec::new()),
                };
                let response = proxy_protocol::ResolveResult { code, addresses };
                timeout(self.config.timeout(), write_frame(&mut send, &response)).await??;
            }
            SessionRequest::Tcp { id, target } => {
                let Target::Ip(addr) = target else {
                    return result(&mut send, 2, None).await;
                };
                let Some(_slot) = self.reserve(id, Entry::Tcp) else {
                    return result(&mut send, 1, None).await;
                };
                let socket = match timeout(target_timeout, self.connect(addr)).await {
                    Ok(Ok(s)) => s,
                    Ok(Err(err)) => return result(&mut send, reply(&err), None).await,
                    Err(_) => return result(&mut send, 4, None).await,
                };
                let bound = socket.local_addr()?;
                result(&mut send, 0, Some(bound)).await?;
                let idle = Duration::from_secs(self.config.connection.tcp_idle_seconds);
                let (sread, swrite) = socket.into_split();
                let last = Mutex::new(Instant::now());
                let copy = async {
                    tokio::try_join!(
                        pump(recv, swrite, &self.state.up, &last),
                        pump(sread, send, &self.state.down, &last)
                    )
                };
                tokio::select! {
                    r = copy => { r?; }
                    _ = idle_timer(&last, idle) => (),
                    _ = self.tunnel.closed() => (),
                }
            }
            SessionRequest::Udp { id } => {
                let (tx, rx) = mpsc::channel(32);
                let Some(_slot) = self.reserve(id, Entry::Udp(tx)) else {
                    return result(&mut send, 1, None).await;
                };
                let sockets = self.udp_sockets().await;
                if sockets.0.is_none() && sockets.1.is_none() {
                    return result(&mut send, 4, None).await;
                }
                let bound = sockets
                    .0
                    .as_ref()
                    .or(sockets.1.as_ref())
                    .and_then(|s| s.local_addr().ok());
                result(&mut send, 0, bound).await?;
                let mut byte = [0u8; 1];
                tokio::select! {
                    _ = recv.read(&mut byte) => (),
                    _ = self.tunnel.closed() => (),
                    _ = self.udp_relay(id, rx, sockets) => (),
                }
                let _ = timeout(Duration::from_secs(1), send.shutdown()).await;
            }
            SessionRequest::Upgrade {
                job_id,
                manifest,
                signature,
            } => {
                let Ok(_slot) = self.state.upgrade_slot.try_acquire() else {
                    let outcome = proxy_protocol::UpgradeOutcome {
                        accepted: false,
                        message: "upgrade in progress".into(),
                    };
                    return Ok(
                        timeout(self.config.timeout(), write_frame(&mut send, &outcome)).await??,
                    );
                };
                crate::upgrade::receive(
                    &self.config,
                    job_id,
                    manifest,
                    signature,
                    recv,
                    send,
                    &self.state.restart,
                )
                .await?;
            }
            SessionRequest::ResolveUdp { id, target } => {
                if !matches!(self.sessions.lock().unwrap().get(&id), Some(Entry::Udp(_))) {
                    return result(&mut send, 1, None).await;
                }
                match timeout(target_timeout, self.addresses(target)).await {
                    Ok(Ok(addrs)) => result(&mut send, 0, addrs.first().copied()).await?,
                    Ok(Err(err)) => result(&mut send, reply(&err), None).await?,
                    Err(_) => result(&mut send, 4, None).await?,
                }
            }
        }
        Ok(())
    }

    async fn udp_sockets(&self) -> (Option<UdpSocket>, Option<UdpSocket>) {
        let v4 = if self.families.0 {
            UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await.ok()
        } else {
            None
        };
        let v6 = if self.families.1 {
            UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0)).await.ok()
        } else {
            None
        };
        (v4, v6)
    }

    async fn udp_relay(
        &self,
        id: Uuid,
        mut rx: mpsc::Receiver<Datagram>,
        (v4, v6): (Option<UdpSocket>, Option<UdpSocket>),
    ) {
        let idle = Duration::from_secs(self.config.connection.udp_idle_seconds);
        let mut deadline = Instant::now() + idle;
        let mut peers = HashMap::<SocketAddr, Instant>::new();
        let size = self
            .tunnel
            .max_datagram_size()
            .unwrap_or(0)
            .saturating_add(1)
            .min(65536);
        let (mut buf4, mut buf6) = (vec![0u8; size], vec![0u8; size]);
        loop {
            let received = tokio::select! {
                _ = tokio::time::sleep_until(deadline) => return,
                datagram = rx.recv() => {
                    let Some(d) = datagram else { return };
                    // Domain destinations first use the authenticated ResolveUdp stream.
                    let Target::Ip(addr) = d.target else { self.count_drop(); continue };
                    let addr = proxy_protocol::canonical(addr);
                    if self.check_endpoint(&self.state.settings.borrow(),addr).is_err() {
                        self.count_drop();
                        continue;
                    }
                    let now = Instant::now();
                    peers.retain(|_, last| now.duration_since(*last) < idle);
                    if !peers.contains_key(&addr) && peers.len() >= 64 { self.count_drop(); continue; }
                    let Some(socket) = (if addr.is_ipv4() { &v4 } else { &v6 }) else { self.count_drop(); continue; };
                    match timeout(idle.min(Duration::from_secs(1)), socket.send_to(&d.payload,addr)).await {
                        Ok(Ok(n)) if n == d.payload.len() => {
                            peers.insert(addr, now);
                            crate::add_counter(&self.state.up,n as u64);
                            deadline = now + idle;
                        }
                        _ => self.count_drop(),
                    }
                    continue;
                }
                packet = udp_receive(&v4,&mut buf4) => packet.map(|(n,a)| (n,a,true)),
                packet = udp_receive(&v6,&mut buf6) => packet.map(|(n,a)| (n,a,false)),
            };
            let Ok((n, addr, from_ipv4)) = received else {
                return;
            };
            let now = Instant::now();
            if self
                .check_endpoint(&self.state.settings.borrow(), addr)
                .is_err()
                || peers
                    .get(&addr)
                    .is_none_or(|last| now.duration_since(*last) >= idle)
                || n >= size
            {
                self.count_drop();
                continue;
            }
            let buf = if from_ipv4 { &buf4 } else { &buf6 };
            let d = Datagram {
                session_id: id,
                target: Target::Ip(addr),
                payload: Bytes::copy_from_slice(&buf[..n]),
            };
            let Ok(encoded) = d.encode() else {
                self.count_drop();
                continue;
            };
            if self
                .tunnel
                .max_datagram_size()
                .is_none_or(|max| encoded.len() > max)
                || self.tunnel.send_datagram(encoded).is_err()
            {
                self.count_drop();
                continue;
            }
            peers.insert(addr, now);
            deadline = now + idle;
            crate::add_counter(&self.state.down, n as u64);
        }
    }
}
async fn udp_receive(
    socket: &Option<UdpSocket>,
    buf: &mut [u8],
) -> io::Result<(usize, SocketAddr)> {
    match socket {
        Some(socket) => socket.recv_from(buf).await,
        None => std::future::pending().await,
    }
}
async fn result(send: &mut SendStream, code: u8, bound: Option<SocketAddr>) -> anyhow::Result<()> {
    timeout(
        Duration::from_secs(10),
        write_frame(send, &SessionResult { code, bound }),
    )
    .await??;
    Ok(())
}
fn reply(err: &io::Error) -> u8 {
    match err.kind() {
        io::ErrorKind::PermissionDenied => 2,
        io::ErrorKind::NetworkUnreachable => 3,
        io::ErrorKind::HostUnreachable | io::ErrorKind::TimedOut | io::ErrorKind::NotFound => 4,
        io::ErrorKind::ConnectionRefused => 5,
        _ => 1,
    }
}
async fn pump(
    mut read: impl AsyncRead + Unpin,
    mut write: impl AsyncWrite + Unpin,
    counter: &AtomicU64,
    last: &Mutex<Instant>,
) -> io::Result<()> {
    let mut buf = vec![0u8; 16384];
    loop {
        let n = read.read(&mut buf).await?;
        if n == 0 {
            return write.shutdown().await;
        }
        let mut written = 0;
        while written < n {
            let count = write.write(&buf[written..n]).await?;
            if count == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            written += count;
            crate::add_counter(counter, count as u64);
            *last.lock().unwrap() = Instant::now();
        }
    }
}
async fn idle_timer(last: &Mutex<Instant>, duration: Duration) {
    loop {
        let deadline = *last.lock().unwrap() + duration;
        tokio::time::sleep_until(deadline).await;
        if last.lock().unwrap().elapsed() >= duration {
            return;
        }
    }
}
