# top-relay

`top-relay` is the Linux x86_64 egress Agent for the distributed SOCKS5 proxy. It connects to one authorized node using QUIC/TLS and forwards node-approved sessions through the device's network. It runs under a dedicated non-root account.

Download `top-relay-linux-x86_64-musl` and `SHA256SUMS` from the 1.1.0 release. Keep both files in the same directory and run `sha256sum -c SHA256SUMS` before installation. You can also build the standalone source below. [1.1.0 release](https://github.com/numatkocif/top/releases/tag/v1.1.0)

The `proxy-agent` 1.0.0 release remains available for historical reference. [1.0.0 release](https://github.com/numatkocif/top/releases/tag/v1.0.0)

## Build

The checkout contains the Agent and its shared wire crate. The pinned Rust toolchain and Cargo.lock define the build.

```sh
git clone --branch v1.1.0 https://github.com/numatkocif/top.git top-relay
cd top-relay
cargo build --locked --release -p top-relay
cargo test --locked --workspace
```

For a static Linux build, install a C compiler and musl development tools, then use the musl target.

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
CC_x86_64_unknown_linux_musl=musl-gcc \
cargo build --locked --release --target x86_64-unknown-linux-musl -p top-relay
```

The static Linux build produces `target/x86_64-unknown-linux-musl/release/top-relay`. Confirm system DNS on the target system.

## Install and operate

1. Create the system user and group `top-relay` with a shell of `/usr/sbin/nologin`. Create `/opt/top-relay` as root and install the executable as `/opt/top-relay/top-relay`, owned by root with mode 0755. Keep the system `top` command at its operating-system path.
2. Create `/opt/top-relay/data` owned by `top-relay` with mode 0700. Copy `config/agent.example.toml` to `/opt/top-relay/config.toml`, owned by root and readable by the service account. Set the authorized node address and TLS name. Install the node CA at the path in the configuration. Put the registration key at its configured path, owned by `top-relay` with mode 0600.
3. Check the configuration as the service user with `sudo -u top-relay /opt/top-relay/top-relay config check`. Use `sudo -u top-relay /opt/top-relay/top-relay run` for a foreground session, or copy `systemd/top-relay.service` to `/etc/systemd/system/`, run `sudo systemctl daemon-reload`, then `sudo systemctl enable --now top-relay.service`.
4. Inspect `journalctl -u top-relay.service` and run `/opt/top-relay/top-relay status` or `/opt/top-relay/top-relay doctor` as the service user. Run `/opt/top-relay/top-relay reconnect` as that user for an authorized reconnect.
5. Use `sudo systemctl stop top-relay.service` for a planned stop. For a deliberate uninstall, disable the dedicated service, confirm the paths, then remove its unit and files under `/opt/top-relay`. Keep the data directory during normal restarts and upgrades. A fresh installation with an empty data directory generates a new UUID.

Signed upgrades use a protected root-owned launcher and trusted Ed25519 public key. For a manual migration from `proxy-agent` 1.0.0, stop and disable the old `proxy-agent.service` first. Back up the old installation, copy its private data into the new service state directory, and update ownership and the absolute paths in the configuration. Keep the existing `device-id` file to preserve registration. If a signed 1.0.0 worker is active, archive the old `data/releases` directory with the backup before starting the new launcher so it starts the installed 1.1.0 executable. Confirm the same UUID and the new version after registration.

The connection options control handshake, heartbeat, target-connect and idle timers. The policy controls blocked ports and specific authorized destination exceptions. Optional HTTPS probe endpoints observe egress per address family. See the sample for defaults.

SOCKS5 client credentials and UDP behavior are documented in [Protocol](docs/protocol.md). Run the Agent only on an authorized device. Preserve default target checks and verify the allowed scope. Report security issues through the deployment owner's approved channel.
