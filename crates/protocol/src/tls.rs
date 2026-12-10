use anyhow::{Context, ensure};
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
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

#[allow(
    deprecated,
    reason = "The pinned Linux musl build uses the rustls ring provider for TLS 1.3."
)]
pub(crate) fn crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::ring::default_provider())
}
