mod policy;
mod release;
mod tls;
mod wire;

pub use policy::{Policy, Target, canonical};
pub use release::{LEGACY_RELAY_PROGRAM, RELAY_PROGRAM, ReleaseManifest, UpgradeOutcome};
pub use tls::{
    client_quic, client_quic_with_roots, read_certificates, read_private_key, server_quic,
    server_tls,
};
pub use wire::{
    ALPN, Control, Datagram, MAX_CONTROL_FRAME, PROTOCOL_VERSION, ProbeObservation, Register,
    ResolveResult, SessionRequest, SessionResult, read_frame, write_frame,
};

use anyhow::Context;
use std::{io::Write, path::Path};

/// Creates a private file atomically without replacing an existing file.
pub fn publish_secret(path: &Path, contents: &[u8]) -> anyhow::Result<()> {
    let parent = path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut staged = tempfile::NamedTempFile::new_in(parent).context("create staged secret")?;
    staged.write_all(contents).context("write staged secret")?;
    staged.as_file().sync_all().context("sync staged secret")?;
    staged
        .persist_noclobber(path)
        .map_err(|error| error.error)
        .context("publish secret without replacing an existing file")?;
    Ok(())
}
