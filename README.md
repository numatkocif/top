# Proxy Agent

Proxy Agent connects to one authorized node using QUIC/TLS and forwards approved targets through the device's network. It runs on Linux x86_64 under a dedicated non-root account. It accepts only node-approved sessions over its registered tunnel.

## Build

The checkout contains the Agent and its shared wire crate. The pinned Rust toolchain and Cargo.lock define the build.

```sh
cargo build --locked --release -p proxy-agent
cargo test --locked --workspace
```

For a static Linux build, install a C compiler and musl development tools, then use the musl target.

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
CC_x86_64_unknown_linux_musl=musl-gcc \
cargo build --locked --release --target x86_64-unknown-linux-musl -p proxy-agent
```

The Linux release is at `target/x86_64-unknown-linux-musl/release/proxy-agent`. Confirm system DNS on the target system.

## Install and operate

1. Create the service user and group `proxy-agent`. Keep its state at `/opt/proxy-agent/data` with mode 0700. Install the binary and config as root-owned files.
2. Set the authorized node address and TLS name using `config/agent.example.toml`. Install the node CA certificate and a registration key file readable only by the service account.
3. Check configuration with `proxy-agent config check`. Run the service with the sample unit or start a foreground session with `proxy-agent run`.
4. Check `proxy-agent status` and `proxy-agent doctor` locally. Inspect errors with `journalctl -u proxy-agent`. Use `proxy-agent reconnect` for an authorized reconnect.
5. Keep the data directory for upgrades and normal restarts. Signed upgrades require a protected root-owned launcher and trusted Ed25519 key. For a deliberate uninstall, stop and disable the dedicated service, then remove its unit, installation and private state after confirming the paths. A fresh install generates a new UUID.

The connection options control handshake, heartbeat, target-connect and idle timers. The policy controls blocked ports and specific authorized destination exceptions. Optional HTTPS probe endpoints observe egress per address family. See the sample for defaults.

SOCKS5 client credentials and UDP behavior are documented in [Protocol](docs/protocol.md). Run the Agent only on an authorized device. Preserve default target checks and verify the allowed scope. Report security issues through the deployment owner's approved channel.
