//! Relay streams and bounded datagrams over an authenticated TLS WebSocket.

use anyhow::{Context, Result, bail, ensure};
use bytes::{Bytes, BytesMut};
use futures_util::{SinkExt, StreamExt};
use rustls::{RootCertStore, pki_types::ServerName};
use std::{
    future::poll_fn,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, split},
    net::TcpStream,
    sync::{Mutex, Notify, mpsc, oneshot},
    time::{Instant, MissedTickBehavior, interval, timeout},
};
use tokio_rustls::TlsConnector;
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async_with_config, client_async_with_config,
    tungstenite::{
        Message,
        client::IntoClientRequest,
        handshake::server::{ErrorResponse, Request, Response},
        http::{HeaderValue, StatusCode, header},
        protocol::WebSocketConfig,
    },
};
use tokio_util::{
    compat::{Compat, FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt},
    sync::CancellationToken,
};
use url::{Host, Url};

const PATH: &str = "/relay";
const SUBPROTOCOL: &str = "top-relay.v1";
const PHASE_TIMEOUT: Duration = Duration::from_secs(8);
const CLOSE_TIMEOUT: Duration = Duration::from_millis(700);
const PING_INTERVAL: Duration = Duration::from_secs(10);
const STREAM_CHUNK: usize = 16 * 1024;
const DATAGRAM_LIMIT: usize = 65_535;
const CONNECT_HEADER_LIMIT: usize = 8192;
const STREAM_TAG: u8 = 0;
const DATAGRAM_TAG: u8 = 1;

pub type SendStream = tokio::io::WriteHalf<Compat<yamux::Stream>>;
pub type RecvStream = tokio::io::ReadHalf<Compat<yamux::Stream>>;
type OpenRequest = oneshot::Sender<yamux::Result<yamux::Stream>>;

/// Logical application connection, sharing a single TLS WebSocket.
#[derive(Clone, Debug)]
pub struct Connection(Arc<Shared>);

#[derive(Debug)]
struct Shared {
    peer: SocketAddr,
    direct_node: Option<SocketAddr>,
    inbound: Mutex<mpsc::Receiver<yamux::Stream>>,
    opens: mpsc::Sender<OpenRequest>,
    datagrams_in: Mutex<mpsc::Receiver<Bytes>>,
    datagrams_out: mpsc::Sender<Bytes>,
    close: CancellationToken,
    end: CancellationToken,
    rtt_us: Arc<AtomicU64>,
}

impl Drop for Shared {
    fn drop(&mut self) {
        self.close.cancel();
    }
}

impl Connection {
    pub async fn open_bi(&self) -> Result<(SendStream, RecvStream)> {
        let (reply, response) = oneshot::channel();
        self.0
            .opens
            .send(reply)
            .await
            .context("relay tunnel closed")?;
        let stream = response.await.context("relay tunnel closed")??;
        Ok(split_stream(stream))
    }

    pub async fn accept_bi(&self) -> Result<(SendStream, RecvStream)> {
        let stream = self
            .0
            .inbound
            .lock()
            .await
            .recv()
            .await
            .context("relay tunnel closed")?;
        Ok(split_stream(stream))
    }

    pub async fn read_datagram(&self) -> Result<Bytes> {
        self.0
            .datagrams_in
            .lock()
            .await
            .recv()
            .await
            .context("relay tunnel closed")
    }

    pub fn send_datagram(&self, payload: Bytes) -> Result<()> {
        ensure!(
            !payload.is_empty() && payload.len() <= DATAGRAM_LIMIT,
            "invalid tunnel datagram size"
        );
        ensure!(!self.is_closed(), "relay tunnel closed");
        self.0
            .datagrams_out
            .try_send(payload)
            .map_err(|_| anyhow::anyhow!("tunnel datagram queue unavailable"))
    }

    pub fn max_datagram_size(&self) -> Option<usize> {
        (!self.is_closed()).then_some(DATAGRAM_LIMIT)
    }

    pub fn close(&self, _code: u32, _reason: &[u8]) {
        self.0.close.cancel();
    }

    pub async fn closed(&self) {
        tokio::select! {
            _ = self.0.close.cancelled() => (),
            _ = self.0.end.cancelled() => (),
        }
    }

    /// Waits for the WebSocket driver to finish, including pending mux writes
    /// on a locally requested graceful close.
    pub async fn terminated(&self) {
        self.0.end.cancelled().await;
    }

    pub fn is_closed(&self) -> bool {
        self.0.close.is_cancelled() || self.0.end.is_cancelled()
    }

    pub fn stable_id(&self) -> usize {
        Arc::as_ptr(&self.0) as usize
    }

    pub fn remote_address(&self) -> SocketAddr {
        self.0.peer
    }

    /// The destination TCP peer is known on a direct client connection.
    pub fn node_address(&self) -> Option<SocketAddr> {
        self.0.direct_node
    }

    pub fn rtt(&self) -> Duration {
        Duration::from_micros(self.0.rtt_us.load(Ordering::Relaxed))
    }
}

fn split_stream(stream: yamux::Stream) -> (SendStream, RecvStream) {
    let (read, write) = split(stream.compat());
    (write, read)
}

pub fn validate_endpoint(input: &str) -> Result<Url> {
    let url = parse_url(input, "relay endpoint")?;
    ensure!(
        url.scheme() == "wss" && url.path() == PATH,
        "relay endpoint must use wss://host/relay"
    );
    Ok(url)
}

pub fn validate_proxy(input: &str) -> Result<Url> {
    let url = parse_url(input, "HTTP proxy endpoint")?;
    ensure!(
        url.scheme() == "http" && url.path() == "/",
        "proxy endpoint must use http://host[:port]"
    );
    Ok(url)
}

fn parse_url(input: &str, label: &str) -> Result<Url> {
    ensure!(
        !input.is_empty()
            && input.len() <= 512
            && !input.contains(['\\', '@'])
            && !input.chars().any(char::is_whitespace),
        "invalid {label}"
    );
    let url = Url::parse(input).with_context(|| format!("parse {label}"))?;
    ensure!(
        url.host().is_some()
            && url.port_or_known_default().is_some_and(|port| port != 0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none(),
        "invalid {label}"
    );
    Ok(url)
}

fn host_port(url: &Url) -> Result<(String, u16)> {
    let host = url.host().context("missing tunnel host")?;
    let host = match host {
        Host::Domain(name) => name.to_owned(),
        Host::Ipv4(ip) => ip.to_string(),
        Host::Ipv6(ip) => ip.to_string(),
    };
    let port = url.port_or_known_default().context("missing tunnel port")?;
    Ok((host, port))
}

pub async fn connect(
    endpoint: &str,
    proxy: Option<&str>,
    roots: RootCertStore,
) -> Result<Connection> {
    let endpoint = validate_endpoint(endpoint)?;
    let proxy = proxy.map(validate_proxy).transpose()?;
    let (host, port) = host_port(&endpoint)?;
    let target = match &proxy {
        Some(proxy) => host_port(proxy)?,
        None => (host.clone(), port),
    };
    let mut socket = timeout(
        PHASE_TIMEOUT,
        TcpStream::connect((target.0.as_str(), target.1)),
    )
    .await
    .context("relay TCP connection timed out")?
    .context("open relay TCP connection")?;
    socket.set_nodelay(true)?;
    let peer = socket.peer_addr()?;
    if proxy.is_some() {
        timeout(PHASE_TIMEOUT, connect_proxy(&mut socket, &host, port))
            .await
            .context("HTTP proxy CONNECT timed out")??;
    }
    let mut tls = rustls::ClientConfig::builder_with_provider(crate::tls::crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from(host).context("invalid relay TLS server name")?;
    let socket = timeout(
        PHASE_TIMEOUT,
        TlsConnector::from(Arc::new(tls)).connect(name, socket),
    )
    .await
    .context("relay TLS handshake timed out")?
    .context("verify relay TLS connection")?;
    let ws = upgrade_client(socket, &endpoint).await?;
    Ok(start(
        ws,
        peer,
        proxy.is_none().then_some(peer),
        yamux::Mode::Client,
    ))
}

async fn connect_proxy(
    io: &mut (impl AsyncRead + AsyncWrite + Unpin),
    host: &str,
    port: u16,
) -> Result<()> {
    let authority = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
    io.write_all(request.as_bytes())
        .await
        .context("send HTTP proxy CONNECT")?;
    let mut buf = [0; CONNECT_HEADER_LIMIT];
    let mut len = 0;
    while len < buf.len() {
        let count = io
            .read(&mut buf[len..])
            .await
            .context("read HTTP proxy CONNECT reply")?;
        ensure!(count != 0, "HTTP proxy closed before the CONNECT reply");
        len += count;
        let mut headers = [httparse::EMPTY_HEADER; 32];
        let mut response = httparse::Response::new(&mut headers);
        let httparse::Status::Complete(consumed) = response
            .parse(&buf[..len])
            .context("invalid HTTP proxy CONNECT reply")?
        else {
            continue;
        };
        let status = response.code.context("missing HTTP proxy CONNECT status")?;
        ensure!(
            (200..300).contains(&status),
            "HTTP proxy CONNECT failed with status {status}"
        );
        ensure!(
            consumed == len,
            "unexpected bytes after HTTP proxy CONNECT reply"
        );
        return Ok(());
    }
    bail!("HTTP proxy CONNECT headers exceed the limit")
}

/// Upgrades a caller-supplied stream that has already been authenticated.
pub async fn connect_over<I>(io: I, endpoint: &str, peer: SocketAddr) -> Result<Connection>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let url = validate_endpoint(endpoint)?;
    let ws = upgrade_client(io, &url).await?;
    Ok(start(ws, peer, Some(peer), yamux::Mode::Client))
}

async fn upgrade_client<I>(io: I, url: &Url) -> Result<WebSocketStream<I>>
where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let mut request = url
        .as_str()
        .into_client_request()
        .context("create relay WebSocket request")?;
    request.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    let (socket, response) = timeout(
        PHASE_TIMEOUT,
        client_async_with_config(request, io, Some(ws_config())),
    )
    .await
    .context("relay WebSocket upgrade timed out")?
    .context("upgrade relay WebSocket")?;
    ensure!(
        response
            .headers()
            .get(header::SEC_WEBSOCKET_PROTOCOL)
            .and_then(|value| value.to_str().ok())
            == Some(SUBPROTOCOL),
        "relay WebSocket negotiated an incompatible subprotocol"
    );
    Ok(socket)
}

/// Accepts a WebSocket behind a loopback TLS reverse proxy or a caller-supplied stream.
pub async fn accept<I>(io: I, peer: SocketAddr) -> Result<Connection>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut address = crate::canonical(peer);
    let handshake = |request: &Request, mut response: Response| {
        let reject = || {
            let mut response = ErrorResponse::new(None);
            *response.status_mut() = StatusCode::BAD_REQUEST;
            response
        };
        if request.uri().path() != PATH
            || request.uri().query().is_some()
            || request
                .headers()
                .get(header::SEC_WEBSOCKET_PROTOCOL)
                .and_then(|value| value.to_str().ok())
                != Some(SUBPROTOCOL)
        {
            return Err(reject());
        }
        if address.ip().is_loopback() {
            let mut headers = request.headers().get_all("x-real-ip").iter();
            if let Some(value) = headers.next() {
                let ip = value
                    .to_str()
                    .ok()
                    .and_then(|value| value.parse::<IpAddr>().ok())
                    .ok_or_else(reject)?;
                if headers.next().is_some() || ip.is_unspecified() {
                    return Err(reject());
                }
                address = crate::canonical(SocketAddr::new(ip, peer.port()));
            }
        }
        response.headers_mut().insert(
            header::SEC_WEBSOCKET_PROTOCOL,
            HeaderValue::from_static(SUBPROTOCOL),
        );
        Ok(response)
    };
    let socket = timeout(
        PHASE_TIMEOUT,
        accept_hdr_async_with_config(io, handshake, Some(ws_config())),
    )
    .await
    .context("relay WebSocket upgrade timed out")?
    .context("accept relay WebSocket")?;
    Ok(start(socket, address, None, yamux::Mode::Server))
}

fn ws_config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(STREAM_CHUNK)
        .write_buffer_size(0)
        .max_write_buffer_size(2 * (DATAGRAM_LIMIT + 64))
        .max_message_size(Some(DATAGRAM_LIMIT + 1))
        .max_frame_size(Some(DATAGRAM_LIMIT + 1))
}

fn start<I>(
    ws: WebSocketStream<I>,
    peer: SocketAddr,
    direct_node: Option<SocketAddr>,
    mode: yamux::Mode,
) -> Connection
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (io, bridge_io) = tokio::io::duplex(2 * STREAM_CHUNK);
    let (in_tx, inbound) = mpsc::channel(32);
    let (out_tx, out_rx) = mpsc::channel(32);
    let (data_in_tx, data_in_rx) = mpsc::channel(16);
    let (data_out_tx, data_out_rx) = mpsc::channel(16);
    let close = CancellationToken::new();
    let end = CancellationToken::new();
    let mux_end = CancellationToken::new();
    let rtt_us = Arc::new(AtomicU64::new(0));
    tokio::spawn(drive_streams(
        io,
        mode,
        out_rx,
        in_tx,
        close.clone(),
        end.clone(),
        mux_end.clone(),
    ));
    tokio::spawn(drive_socket(
        ws,
        bridge_io,
        data_out_rx,
        data_in_tx,
        rtt_us.clone(),
        end.clone(),
        mux_end,
    ));
    Connection(Arc::new(Shared {
        peer,
        direct_node,
        inbound: Mutex::new(inbound),
        opens: out_tx,
        datagrams_in: Mutex::new(data_in_rx),
        datagrams_out: data_out_tx,
        close,
        end,
        rtt_us,
    }))
}

async fn drive_streams(
    io: DuplexStream,
    mode: yamux::Mode,
    mut opens: mpsc::Receiver<OpenRequest>,
    inbound: mpsc::Sender<yamux::Stream>,
    close: CancellationToken,
    end: CancellationToken,
    mux_end: CancellationToken,
) {
    const MAX_STREAMS: usize = 2048;
    const INITIAL_WINDOW: usize = 256 * 1024;
    let mut config = yamux::Config::default();
    config.set_max_num_streams(MAX_STREAMS);
    config.set_max_connection_receive_window(Some(MAX_STREAMS * INITIAL_WINDOW));
    let mut mux = yamux::Connection::new(io.compat(), config, mode);
    let mut pending: Option<OpenRequest> = None;
    // Each poll drives the wire and services an outbound request without
    // waiting for an inbound stream to arrive.
    loop {
        let item = tokio::select! {
            biased;
            _ = end.cancelled() => break,
            _ = close.cancelled() => break,
            item = poll_fn(|cx| {
                if pending.as_ref().is_some_and(oneshot::Sender::is_closed) {
                    pending = None;
                }
                if pending.is_none() {
                    match opens.poll_recv(cx) {
                        Poll::Ready(Some(request)) => pending = Some(request),
                        Poll::Ready(None) => return Poll::Ready(None),
                        Poll::Pending => (),
                    }
                }
                if pending.is_some()
                    && let Poll::Ready(result) = mux.poll_new_outbound(cx)
                    && let Some(request) = pending.take()
                {
                    let _ = request.send(result);
                    // More requests may already be queued even if the socket is idle.
                    cx.waker().wake_by_ref();
                }
                mux.poll_next_inbound(cx)
            }) => item,
        };
        match item {
            Some(Ok(stream)) => {
                let _ = inbound.try_send(stream);
            }
            _ => break,
        }
    }
    if close.is_cancelled() && !end.is_cancelled() {
        let _ = timeout(CLOSE_TIMEOUT, poll_fn(|cx| mux.poll_close(cx))).await;
    }
    drop(mux);
    mux_end.cancel();
}

async fn drive_socket<I>(
    ws: WebSocketStream<I>,
    bridge_io: DuplexStream,
    mut outgoing: mpsc::Receiver<Bytes>,
    incoming: mpsc::Sender<Bytes>,
    rtt_us: Arc<AtomicU64>,
    end: CancellationToken,
    mux_end: CancellationToken,
) where
    I: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sink, mut source) = ws.split();
    let (mut from_mux, mut to_mux) = split(bridge_io);
    let flush = Notify::new();
    let epoch = Instant::now();
    let sent_ping = AtomicU64::new(0);
    let peer_closing = AtomicBool::new(false);
    let input = async {
        while let Some(message) = source.next().await {
            match message.context("read relay WebSocket")? {
                Message::Binary(bytes) => match bytes.first() {
                    Some(&STREAM_TAG) if (2..=STREAM_CHUNK + 1).contains(&bytes.len()) => {
                        if to_mux.write_all(&bytes[1..]).await.is_err() {
                            // The mux is finishing. The output task sends its final bytes.
                            return Ok::<_, anyhow::Error>(true);
                        }
                    }
                    Some(&DATAGRAM_TAG) if bytes.len() >= 2 => {
                        let _ = incoming.try_send(bytes.slice(1..));
                    }
                    _ => bail!("invalid relay WebSocket frame"),
                },
                Message::Ping(_) => flush.notify_one(),
                Message::Pong(bytes) => {
                    if let Ok(stamp) = <[u8; 8]>::try_from(bytes.as_ref()) {
                        let stamp = u64::from_be_bytes(stamp);
                        if stamp > 0
                            && sent_ping
                                .compare_exchange(stamp, 0, Ordering::Relaxed, Ordering::Relaxed)
                                .is_ok()
                        {
                            rtt_us.store(
                                micros_since(epoch).saturating_sub(stamp - 1),
                                Ordering::Relaxed,
                            );
                        }
                    }
                }
                Message::Close(_) => {
                    // Tungstenite queued the close reply when it read this frame.
                    peer_closing.store(true, Ordering::Relaxed);
                    flush.notify_one();
                    return Ok(true);
                }
                _ => bail!("unsupported relay WebSocket frame"),
            }
        }
        Ok(false)
    };
    let output = async {
        let mut scratch = [0; STREAM_CHUNK];
        let mut heartbeat = interval(PING_INTERVAL);
        heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            if peer_closing.load(Ordering::Relaxed) {
                let _ = sink.flush().await;
                return Ok(());
            }
            let msg = tokio::select! {
                data = from_mux.read(&mut scratch) => {
                    let count = data?;
                    if count == 0 { return sink.close().await.context("close relay WebSocket"); }
                    binary_frame(STREAM_TAG, &scratch[..count])
                }
                Some(dgram) = outgoing.recv() => binary_frame(DATAGRAM_TAG, &dgram),
                _ = heartbeat.tick() => {
                    let stamp = micros_since(epoch).saturating_add(1);
                    sent_ping.store(stamp, Ordering::Relaxed);
                    Message::Ping(Bytes::copy_from_slice(&stamp.to_be_bytes()))
                }
                _ = flush.notified() => {
                    sink.flush().await?;
                    continue;
                }
            };
            if let Err(error) = sink.send(msg).await {
                if peer_closing.load(Ordering::Relaxed) {
                    let _ = sink.flush().await;
                    return Ok(());
                }
                return Err(error).context("write relay WebSocket");
            }
        }
    };
    let bridge = async {
        let mut output = std::pin::pin!(output);
        tokio::select! {
            input = input => {
                if matches!(input, Ok(true)) {
                    let _ = timeout(CLOSE_TIMEOUT, &mut output).await;
                }
            }
            _ = &mut output => (),
        }
    };
    let mut bridge = std::pin::pin!(bridge);
    tokio::select! {
        _ = &mut bridge => (),
        _ = mux_end.cancelled() => { let _ = timeout(CLOSE_TIMEOUT, &mut bridge).await; }
    }
    end.cancel();
}

fn binary_frame(tag: u8, data: &[u8]) -> Message {
    let mut payload = BytesMut::with_capacity(1 + data.len());
    payload.extend_from_slice(&[tag]);
    payload.extend_from_slice(data);
    Message::Binary(payload.freeze())
}

fn micros_since(start: Instant) -> u64 {
    start.elapsed().as_micros().try_into().unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_supports_the_wss_endpoint_and_optional_http_proxy() {
        assert!(validate_endpoint("wss://relay.example/relay").is_ok());
        assert!(validate_endpoint("wss://[2001:db8::8]:8443/relay").is_ok());
        assert!(validate_proxy("http://127.0.0.1:18080").is_ok());
        for bad in [
            "relay.example:18888",
            "ws://relay.example/relay",
            "wss://relay.example/other",
            "wss://relay.example/relay?token=invalid",
            "wss://authority@relay.example/relay",
        ] {
            assert!(validate_endpoint(bad).is_err());
        }
        assert!(validate_proxy("http://localhost:80/path").is_err());
        assert!(validate_proxy("http://user:password@localhost:80").is_err());
    }

    #[tokio::test]
    async fn connect_reply_consumes_only_the_bounded_http_header() -> Result<()> {
        let (mut client, mut server) = tokio::io::duplex(1024);
        let (result, _) = tokio::join!(
            connect_proxy(&mut client, "relay.example", 443),
            async move {
                let request =
                    b"CONNECT relay.example:443 HTTP/1.1\r\nHost: relay.example:443\r\n\r\n";
                let mut received = vec![0; request.len()];
                server.read_exact(&mut received).await.unwrap();
                assert_eq!(received, request);
                server
                    .write_all(b"HTTP/1.1 200 Connection established\r\n")
                    .await
                    .unwrap();
                server.write_all(b"\r\n").await.unwrap();
            }
        );
        result
    }

    #[tokio::test]
    async fn wss_keeps_tcp_half_close_and_udp_datagrams() -> Result<()> {
        timeout(Duration::from_secs(3), async {
            let (client, server) = tokio::io::duplex(1024);
            let peer: SocketAddr = "127.0.0.1:443".parse()?;
            let (client, server) = tokio::try_join!(
                connect_over(client, "wss://relay.example/relay", peer),
                accept(server, peer),
            )?;
            let (mut write, mut response) = client.open_bi().await?;
            let payload = vec![3; 3 * STREAM_CHUNK];
            let upload = async {
                write.write_all(&payload).await?;
                write.shutdown().await?;
                let mut reply = Vec::new();
                response.read_to_end(&mut reply).await?;
                assert_eq!(reply, b"half-close works");
                Ok::<_, anyhow::Error>(())
            };
            let download = async {
                let (mut reply, mut request) = server.accept_bi().await?;
                let mut upload = Vec::new();
                request.read_to_end(&mut upload).await?;
                assert_eq!(upload, payload);
                reply.write_all(b"half-close works").await?;
                reply.shutdown().await?;
                Ok::<_, anyhow::Error>(())
            };
            let datagram = async {
                let payload = Bytes::from(vec![4; DATAGRAM_LIMIT]);
                client.send_datagram(payload.clone())?;
                assert_eq!(server.read_datagram().await?, payload);
                server.send_datagram(Bytes::from_static(b"udp reply"))?;
                assert_eq!(client.read_datagram().await?, &b"udp reply"[..]);
                Ok::<_, anyhow::Error>(())
            };
            tokio::try_join!(upload, download, datagram)?;
            drop(server);
            client.closed().await;
            Ok::<_, anyhow::Error>(())
        })
        .await?
    }

    #[tokio::test]
    async fn close_cancels_a_flow_blocked_websocket() -> Result<()> {
        let (client, server) = tokio::io::duplex(1024);
        let peer: SocketAddr = "127.0.0.1:443".parse()?;
        let request = |_: &Request, mut response: Response| {
            response.headers_mut().insert(
                header::SEC_WEBSOCKET_PROTOCOL,
                HeaderValue::from_static(SUBPROTOCOL),
            );
            Ok(response)
        };
        let (client, _idle_socket) = tokio::try_join!(
            connect_over(client, "wss://relay.example/relay", peer),
            async {
                accept_hdr_async_with_config(server, request, Some(ws_config()))
                    .await
                    .context("accept idle test peer")
            },
        )?;
        client.send_datagram(Bytes::from(vec![5; DATAGRAM_LIMIT]))?;
        tokio::time::sleep(Duration::from_millis(20)).await;
        client.close(0, b"test close");
        timeout(Duration::from_secs(2), client.terminated()).await?;
        Ok(())
    }
}
