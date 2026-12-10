use crate::{
    State,
    config::{Config, address_families},
    egress::Egress,
    probe::Observations,
};
use anyhow::{Context, Result, bail};
use proxy_protocol::{
    Control, PROTOCOL_VERSION, Register, read_frame,
    tunnel::{Connection, RecvStream, SendStream},
    write_frame,
};
use rand::Rng;
use std::{sync::Arc, time::Duration};
use tokio::{
    sync::{Semaphore, watch},
    task::JoinSet,
    time::{Instant, MissedTickBehavior, timeout},
};
use tokio_util::sync::CancellationToken;
use uuid::Uuid;

struct Link {
    conn: Connection,
    send: SendStream,
    recv: RecvStream,
    node_id: Uuid,
    generation: u64,
    challenge: String,
}
fn hostname() -> String {
    let mut buf = [0u8; 256];
    let ok = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0;
    if ok {
        let end = buf.iter().position(|b| *b == 0).unwrap_or(buf.len());
        if end > 0 && end <= 253 {
            return String::from_utf8_lossy(&buf[..end]).into_owned();
        }
    }
    "unspecified".into()
}
fn os_version() -> String {
    std::fs::read_to_string("/etc/os-release")
        .ok()
        .and_then(|s| {
            s.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME="))
                .map(|s| s.trim_matches('"').chars().take(128).collect())
        })
        .unwrap_or_else(|| std::env::consts::OS.into())
}
async fn connect(cfg: &Config, id: Uuid) -> Result<Link> {
    let key = cfg.registration_key()?;
    let (ipv4, ipv6) = address_families(&cfg.network);
    let conn = proxy_protocol::tunnel::connect(
        &cfg.node.address,
        cfg.node.proxy.as_deref(),
        cfg.tls_roots()?,
    )
    .await?;
    tracing::info!(
        via_http_connect = cfg.node.proxy.is_some(),
        "verified WSS tunnel established"
    );
    let registration = async {
        let (mut send, mut recv) = conn.open_bi().await.context("open registration stream")?;
        let register = Register {
            device_id: id,
            protocol_version: PROTOCOL_VERSION,
            registration_key: key,
            hostname: hostname(),
            agent_version: env!("CARGO_PKG_VERSION").into(),
            os_version: os_version(),
            architecture: std::env::consts::ARCH.into(),
            ipv4,
            ipv6,
            capabilities: vec!["tcp".into(), "udp".into()],
        };
        write_frame(&mut send, &Control::Register(register))
            .await
            .context("send node registration")?;
        match read_frame(&mut recv)
            .await
            .context("read node registration result")?
        {
            Control::Registered {
                node_id,
                generation,
                probe_challenge,
            } if !node_id.is_nil()
                && probe_challenge.len() == 32
                && probe_challenge
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()) =>
            {
                Ok((send, recv, node_id, generation, probe_challenge))
            }
            Control::Rejected { reason } if reason == "incompatible protocol version" => {
                bail!("incompatible protocol version")
            }
            Control::Rejected { .. } => bail!("node rejected registration"),
            _ => bail!("invalid registration response"),
        }
    };
    match timeout(cfg.timeout(), registration).await {
        Ok(Ok((send, recv, node_id, generation, challenge))) => Ok(Link {
            conn,
            send,
            recv,
            node_id,
            generation,
            challenge,
        }),
        Ok(Err(error)) => {
            conn.close(1, b"registration failed");
            Err(error)
        }
        Err(_) => {
            conn.close(1, b"registration timed out");
            bail!("node registration timed out after WSS upgrade");
        }
    }
}

async fn control(
    mut send: SendStream,
    mut recv: RecvStream,
    pulse: Duration,
    mut reports: watch::Receiver<Observations>,
    cfg: Arc<Config>,
) -> Result<()> {
    let (ack, mut ack_recv) = watch::channel(Instant::now());
    let read = async {
        loop {
            match read_frame(&mut recv).await? {
                Control::HeartbeatAck => {
                    ack.send_replace(Instant::now());
                }
                _ => bail!("unexpected authenticated control message"),
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    let write = async {
        let mut heart = tokio::time::interval(pulse);
        heart.set_missed_tick_behavior(MissedTickBehavior::Skip);
        let mut reported_job = None;
        let mut initial = true;
        let mut reports_open = true;
        loop {
            let deadline = *ack_recv.borrow_and_update() + Duration::from_secs(30);
            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => bail!("heartbeat acknowledgement expired"),
                _ = ack_recv.changed() => (),
                _ = heart.tick() => {
                    timeout(pulse,write_frame(&mut send,&Control::Heartbeat)).await??;
                    if cfg.upgrade.public_key_file.is_some() {
                        let config=cfg.clone();
                        let status=tokio::task::spawn_blocking(move||crate::upgrade::report(&config)).await??;
                        if let Some(status @ Control::UpgradeStatus{job_id,..})=status && reported_job != Some(job_id) {
                            timeout(pulse,write_frame(&mut send,&status)).await??;
                            reported_job=Some(job_id);
                        }
                    }
                }
                change = reports.changed(), if reports_open && !initial => {
                    if change.is_err() { reports_open = false; continue; }
                    let (ipv4,ipv6) = reports.borrow_and_update().clone();
                    timeout(pulse,write_frame(&mut send,&Control::DeviceInfo {ipv4,ipv6})).await??;
                }
                _ = std::future::ready(()), if initial => {
                    initial = false;
                    let (ipv4,ipv6) = reports.borrow_and_update().clone();
                    if ipv4.is_some() || ipv6.is_some() { timeout(pulse,write_frame(&mut send,&Control::DeviceInfo {ipv4,ipv6})).await??; }
                }
            }
        }
        #[allow(unreachable_code)]
        Ok::<(), anyhow::Error>(())
    };
    tokio::try_join!(read, write)?;
    Ok(())
}

async fn online(link: Link, state: Arc<State>, dns: Arc<Semaphore>) -> Result<()> {
    let conn = link.conn;
    let cfg = state.settings.borrow().clone();
    let mut requests = JoinSet::new();
    let ctx = Egress::new(cfg.clone(), conn.clone(), state.clone(), dns).await;
    let probes = crate::probe::Probes::new(&cfg.probe)?;
    let (report_tx, reports) = watch::channel((None, None));
    let probing = probes.run(report_tx, &link.challenge);
    tokio::pin!(probing);
    let control = control(
        link.send,
        link.recv,
        Duration::from_secs(cfg.connection.heartbeat_seconds),
        reports,
        cfg.clone(),
    );
    tokio::pin!(control);
    loop {
        tokio::select! {
            done = &mut control => return done,
            _ = &mut probing => bail!("probe channel closed"),
            stream = conn.accept_bi() => {
                let (send, recv) = stream?;
                let live = state.settings.borrow().clone();
                if requests.len() >= live.limits.sessions + 64 {
                    continue;
                }
                let worker = ctx.configured(live);
                requests.spawn(async move { let _ = worker.serve(send,recv).await; });
            }
            data = conn.read_datagram() => ctx.route(data?),
            Some(res) = requests.join_next(), if !requests.is_empty() => { res.context("egress worker failed")?; }
        }
    }
}

pub async fn run(state: Arc<State>, mut reconnect: watch::Receiver<u64>, stop: CancellationToken) {
    let mut attempt = 0usize;
    let dns = Arc::new(Semaphore::new(state.settings.borrow().limits.dns));
    loop {
        let cfg = state.settings.borrow().clone();
        let maybe_link = tokio::select! {
            _ = stop.cancelled() => return,
            result = connect(&cfg, state.id) => match result {
                Ok(link) => Some(link),
                Err(error) => {
                    state.link.lock().unwrap().last_error = Some(error.to_string());
                    None
                }
            },
            _ = reconnect.changed() => { attempt=0; continue; }
        };
        if let Some(link) = maybe_link {
            attempt = 0;
            {
                let mut status = state.link.lock().unwrap();
                status.node = Some(link.node_id);
                status.generation = Some(link.generation);
                status.online = true;
                status.last_error = None;
                status.peer = Some(link.conn.remote_address());
            }
            crate::add_counter(&state.registrations, 1);
            tracing::info!("relay registered");
            let conn = link.conn.clone();
            let error = tokio::select! {
                result = online(link,state.clone(),dns.clone()) => result.err().map(|error| error.to_string()),
                _ = reconnect.changed() => None,
                _ = stop.cancelled() => None,
            };
            conn.close(0, b"disconnect");
            if stop.is_cancelled() {
                let _ = timeout(Duration::from_secs(2), conn.terminated()).await;
                return;
            }
            let mut status = state.link.lock().unwrap();
            status.online = false;
            status.last_error = error;
        }
        let base = [1u64, 2, 4, 8, 16, 30][attempt.min(5)];
        let millis = rand::thread_rng().gen_range(base * 800..=(base * 1200).min(30_000));
        attempt = attempt.saturating_add(1);
        let last_error = state.link.lock().unwrap().last_error.clone();
        tracing::warn!(
            retry_ms = millis,
            error = last_error.as_deref(),
            "node unavailable; reconnect scheduled"
        );
        tokio::select! {
            _ = stop.cancelled() => return,
            _ = tokio::time::sleep(Duration::from_millis(millis)) => (),
            _ = reconnect.changed() => { attempt=0; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{Connection as Timing, Device, Limits, Network, Node, Probe};
    use bytes::Bytes;
    use proxy_protocol::{Datagram, Policy, SessionRequest, SessionResult, Target};
    use std::sync::atomic::Ordering;
    use std::{fs, net::SocketAddr, path::Path};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::{TcpListener, UdpSocket},
    };

    struct TestNode {
        listener: TcpListener,
        tls: tokio_rustls::TlsAcceptor,
    }

    impl TestNode {
        async fn accept(&self) -> Result<Connection> {
            let (socket, peer) = self.listener.accept().await?;
            let tls = self.tls.accept(socket).await?;
            proxy_protocol::tunnel::accept(tls, peer).await
        }
    }

    async fn fixture(dir: &Path, allowed: Vec<SocketAddr>) -> (Config, TestNode) {
        let key = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let (ca_file, private_key) = (dir.join("ca.pem"), dir.join("key.pem"));
        fs::write(&ca_file, key.cert.pem()).unwrap();
        fs::write(&private_key, key.signing_key.serialize_pem()).unwrap();
        let server = proxy_protocol::server_tls(&ca_file, &private_key).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let registration_key_file = dir.join("registration-key");
        proxy_protocol::publish_secret(
            &registration_key_file,
            b"abcdefghijklmnopqrstuvwxyz0123456789",
        )
        .unwrap();
        let config = Config {
            node: Node {
                address: format!("wss://localhost:{port}/relay"),
                proxy: None,
                ca_file: Some(ca_file),
                registration_key_file: Some(registration_key_file),
                open_enrollment: false,
            },
            device: Device {
                data_dir: dir.join("agent-data"),
            },
            network: Network {
                ipv4: Some(true),
                ipv6: Some(false),
            },
            connection: Timing::default(),
            limits: Limits {
                sessions: 1,
                dns: 2,
            },
            probe: Probe::default(),
            upgrade: Default::default(),
            logging: Default::default(),
            policy: Policy {
                allowed_targets: allowed,
                ..Default::default()
            },
        };
        (
            config,
            TestNode {
                listener,
                tls: tokio_rustls::TlsAcceptor::from(Arc::new(server)),
            },
        )
    }

    async fn register(server: &TestNode, id: Uuid) -> (Connection, SendStream, RecvStream) {
        let conn = server.accept().await.unwrap();
        let (mut send, mut recv) = conn.accept_bi().await.unwrap();
        let Control::Register(reg) = read_frame(&mut recv).await.unwrap() else {
            panic!("expected register")
        };
        assert_eq!(reg.device_id, id);
        assert_eq!(reg.protocol_version, PROTOCOL_VERSION);
        assert_eq!(reg.registration_key, "abcdefghijklmnopqrstuvwxyz0123456789");
        write_frame(
            &mut send,
            &Control::Registered {
                node_id: Uuid::new_v4(),
                generation: 1,
                probe_challenge: "da".repeat(16),
            },
        )
        .await
        .unwrap();
        (conn, send, recv)
    }

    async fn request(
        conn: &Connection,
        request: SessionRequest,
    ) -> (SendStream, RecvStream, SessionResult) {
        let (mut send, mut recv) = conn.open_bi().await.unwrap();
        write_frame(&mut send, &request).await.unwrap();
        let result = read_frame(&mut recv).await.unwrap();
        (send, recv, result)
    }

    #[tokio::test]
    async fn operator_reconnect_preserves_identity_and_replaces_the_transport() {
        timeout(Duration::from_secs(6), async {
            let dir = tempfile::tempdir().unwrap();
            let (cfg, server) = fixture(dir.path(), vec![]).await;
            let id = crate::identity::device_id(&cfg.device.data_dir).unwrap();
            let state = Arc::new(State::new(id, cfg));
            let (requested, rx) = watch::channel(0u64);
            let agent = tokio::spawn(run(state.clone(), rx, CancellationToken::new()));
            let (first, _send, mut recv) = register(&server, id).await;
            assert!(matches!(
                read_frame::<Control>(&mut recv).await.unwrap(),
                Control::Heartbeat
            ));
            requested.send_replace(1);
            let (second, _send, mut recv) = register(&server, id).await;
            assert!(matches!(
                read_frame::<Control>(&mut recv).await.unwrap(),
                Control::Heartbeat
            ));
            assert_ne!(first.stable_id(), second.stable_id());
            timeout(Duration::from_secs(2), first.closed())
                .await
                .unwrap();
            assert_eq!(state.registrations.load(Ordering::Relaxed), 2);
            agent.abort();
            let _ = agent.await;
        })
        .await
        .expect("relay reconnected within the backoff deadline");
    }

    #[tokio::test]
    async fn rejects_node_name_mismatch_before_registration() {
        let dir = tempfile::tempdir().unwrap();
        let (mut cfg, server) = fixture(dir.path(), vec![]).await;
        cfg.node.address = cfg.node.address.replace("localhost", "127.0.0.1");
        let side = async {
            let _ = server.accept().await;
        };
        let (result, _) = timeout(Duration::from_secs(4), async {
            tokio::join!(connect(&cfg, Uuid::new_v4()), side)
        })
        .await
        .unwrap();
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn authenticated_tunnel_half_close_policy_udp_and_capacity() {
        timeout(Duration::from_secs(10), async {
            let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let intruder = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let (tcp_addr, udp_addr) = (tcp.local_addr().unwrap(), udp.local_addr().unwrap());
            let dir = tempfile::tempdir().unwrap();
            let (cfg, server) = fixture(dir.path(), vec![tcp_addr, udp_addr]).await;
            let id = Uuid::new_v4();
            let (link, (node, mut control_write, mut control_read)) =
                tokio::join!(connect(&cfg, id), register(&server, id));
            let state = Arc::new(State::new(id, cfg));

            let agent = tokio::spawn(online(
                link.unwrap(),
                state.clone(),
                Arc::new(Semaphore::new(2)),
            ));
            assert!(matches!(
                read_frame::<Control>(&mut control_read).await.unwrap(),
                Control::Heartbeat
            ));
            write_frame(&mut control_write, &Control::HeartbeatAck)
                .await
                .unwrap();

            let (_, _, blocked) = request(
                &node,
                SessionRequest::Tcp {
                    id: Uuid::new_v4(),
                    target: Target::Ip(intruder.local_addr().unwrap()),
                },
            )
            .await;
            assert_eq!(blocked.code, 2);

            let domain = Target::Domain {
                host: "localhost".into(),
                port: tcp_addr.port(),
            };
            let (mut resolve_tx, mut resolve_rx) = node.open_bi().await.unwrap();
            write_frame(
                &mut resolve_tx,
                &SessionRequest::ResolveTcp {
                    target: domain.clone(),
                },
            )
            .await
            .unwrap();
            resolve_tx.shutdown().await.unwrap();
            let addresses: proxy_protocol::ResolveResult =
                read_frame(&mut resolve_rx).await.unwrap();
            assert_eq!(addresses.code, 0);
            assert_eq!(addresses.addresses, vec![tcp_addr]);
            assert!(
                timeout(Duration::from_millis(40), tcp.accept())
                    .await
                    .is_err()
            );
            let (_, _, unselected) = request(
                &node,
                SessionRequest::Tcp {
                    id: Uuid::new_v4(),
                    target: domain,
                },
            )
            .await;
            assert_eq!(unselected.code, 2);
            assert!(
                timeout(Duration::from_millis(40), tcp.accept())
                    .await
                    .is_err()
            );
            let tcp_id = Uuid::new_v4();
            let (mut tx, mut rx, ok) = request(
                &node,
                SessionRequest::Tcp {
                    id: tcp_id,
                    target: Target::Ip(addresses.addresses[0]),
                },
            )
            .await;
            let (mut socket, peer) = tcp.accept().await.unwrap();
            assert_eq!(ok.code, 0);
            assert_eq!(ok.bound, Some(peer));
            let (_, _, full) = request(&node, SessionRequest::Udp { id: Uuid::new_v4() }).await;
            assert_ne!(full.code, 0);
            tx.write_all(b"outbound").await.unwrap();
            tx.shutdown().await.unwrap();
            let mut collected = Vec::new();
            socket.read_to_end(&mut collected).await.unwrap();
            assert_eq!(collected, b"outbound");
            socket.write_all(b"after EOF").await.unwrap();
            socket.shutdown().await.unwrap();
            let mut reply = Vec::new();
            rx.read_to_end(&mut reply).await.unwrap();
            assert_eq!(reply, b"after EOF");
            while state.tcp.load(Ordering::Relaxed) != 0 {
                tokio::task::yield_now().await;
            }

            let udp_id = Uuid::new_v4();
            let (mut lifetime, _hold, ok) =
                request(&node, SessionRequest::Udp { id: udp_id }).await;
            assert_eq!(ok.code, 0);
            let (_, _, resolved) = request(
                &node,
                SessionRequest::ResolveUdp {
                    id: udp_id,
                    target: Target::Domain {
                        host: "localhost".into(),
                        port: udp_addr.port(),
                    },
                },
            )
            .await;
            assert_eq!(resolved.bound, Some(udp_addr));
            let expected = Datagram {
                session_id: udp_id,
                target: Target::Ip(udp_addr),
                payload: Bytes::from_static(b"ping"),
            };
            node.send_datagram(expected.encode().unwrap()).unwrap();
            let mut buf = [0u8; 64];
            let (n, client) = udp.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
            intruder.send_to(b"wrong source", client).await.unwrap();
            udp.send_to(b"pong", client).await.unwrap();
            let reply = Datagram::decode(node.read_datagram().await.unwrap()).unwrap();
            assert_eq!(reply.session_id, udp_id);
            assert_eq!(reply.target, Target::Ip(udp_addr));
            assert_eq!(reply.payload.as_ref(), b"pong");
            assert!(
                timeout(Duration::from_millis(40), node.read_datagram())
                    .await
                    .is_err()
            );
            lifetime.shutdown().await.unwrap();
            while state.udp.load(Ordering::Relaxed) != 0 {
                tokio::task::yield_now().await;
            }
            node.send_datagram(expected.encode().unwrap()).unwrap();
            assert!(
                timeout(Duration::from_millis(40), udp.recv_from(&mut buf))
                    .await
                    .is_err()
            );
            node.close(0, b"done");
            let _ = agent.await.unwrap();
        })
        .await
        .expect("bounded real-socket test");
    }
}
