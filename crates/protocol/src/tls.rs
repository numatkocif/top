use crate::ALPN;
use anyhow::{Context, ensure};
use quinn::{
    TransportConfig, VarInt,
    crypto::rustls::{QuicClientConfig, QuicServerConfig},
};
use rustls::{
    RootCertStore,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use std::{fs::File, io::BufReader, path::Path, sync::Arc};

pub fn read_certificates(path: &Path) -> anyhow::Result<Vec<CertificateDer<'static>>> {
    let file =
        File::open(path).with_context(|| format!("open certificates at {}", path.display()))?;
    let certificates =
        rustls_pemfile::certs(&mut BufReader::new(file)).collect::<Result<Vec<_>, _>>()?;
    ensure!(!certificates.is_empty(), "no certificates found");
    Ok(certificates)
}

pub fn read_private_key(path: &Path) -> anyhow::Result<PrivateKeyDer<'static>> {
    let file = File::open(path).with_context(|| format!("open TLS key at {}", path.display()))?;
    rustls_pemfile::private_key(&mut BufReader::new(file))?.context("no TLS private key found")
}

pub fn server_tls(cert_path: &Path, key_path: &Path) -> anyhow::Result<rustls::ServerConfig> {
    let builder = rustls::ServerConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?;
    Ok(builder
        .with_no_client_auth()
        .with_single_cert(read_certificates(cert_path)?, read_private_key(key_path)?)?)
}

pub fn server_quic(cert_path: &Path, key_path: &Path) -> anyhow::Result<quinn::ServerConfig> {
    let mut tls = server_tls(cert_path, key_path)?;
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(tls)?));
    server.transport_config(Arc::new(transport(1, 0)));
    Ok(server)
}

pub fn client_quic(ca_path: &Path) -> anyhow::Result<quinn::ClientConfig> {
    let mut ca = RootCertStore::empty();
    for certificate in read_certificates(ca_path)? {
        ca.add(certificate)?;
    }
    client_quic_with_roots(ca)
}

pub fn client_quic_with_roots(ca: RootCertStore) -> anyhow::Result<quinn::ClientConfig> {
    let mut tls = rustls::ClientConfig::builder_with_provider(crypto_provider())
        .with_safe_default_protocol_versions()?
        .with_root_certificates(ca)
        .with_no_client_auth();
    tls.alpn_protocols = vec![ALPN.to_vec()];
    let mut client = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(tls)?));
    client.transport_config(Arc::new(transport(2048, 4)));
    Ok(client)
}

#[allow(
    deprecated,
    reason = "The pinned Linux musl build uses the rustls ring provider for TLS 1.3."
)]
fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}

fn transport(bidi: u32, uni: u32) -> TransportConfig {
    let mut config = TransportConfig::default();
    config
        .max_concurrent_bidi_streams(VarInt::from_u32(bidi))
        .max_concurrent_uni_streams(VarInt::from_u32(uni))
        .stream_receive_window(VarInt::from_u32(128 * 1024))
        .receive_window(VarInt::from_u32(8 * 1024 * 1024))
        .send_window(8 * 1024 * 1024)
        .datagram_receive_buffer_size(Some(64 * 1024))
        .datagram_send_buffer_size(64 * 1024);
    config
}
