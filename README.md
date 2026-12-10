# top-relay

`top-relay` connects an authorized Linux x86_64 exit device to a node using outbound QUIC over UDP and forwards authenticated SOCKS5 traffic through the device.

## Install from a release

Download `top-relay-linux-x86_64-musl` and `SHA256SUMS` into the same directory. [GitHub Releases](https://github.com/numatkocif/top/releases)

```sh
sha256sum -c SHA256SUMS
chmod +x top-relay-linux-x86_64-musl
mv top-relay-linux-x86_64-musl top-relay
cat /proc/1/comm
```

Replace `NODE_HOST` with the host name or IP address of your node. For IPv6, use `[IPv6]:18888`. The node must support open enrollment and present a publicly trusted QUIC certificate for the exact name or IP used in the command. The exit device needs outbound access to that node's configured UDP port.

### Systemd

```sh
sudo ./top-relay run NODE_HOST:18888
```

The command installs `top-relay.service` and enables it at boot. The dedicated `top-relay` user runs the relay. The system service keeps running when the terminal closes, retries disconnected tunnels, and restarts after a process failure. The UUID and automatically created enrollment secret stay in `/opt/top-relay/data`. Protect that directory and preserve it when updating the binary.

```sh
sudo /opt/top-relay/top-relay status
sudo journalctl -u top-relay.service -n 50
sudo systemctl stop top-relay.service
sudo systemctl start top-relay.service
```

`stop` stops the current service. Use `sudo systemctl disable --now top-relay.service` to keep it stopped after a reboot. Run the installation command with a verified new binary to update the service in place.

### Tini and other Linux init processes

Run these commands as root or as the non-root relay user in a Linux container with a writable state directory.

```sh
nohup ./top-relay run NODE_HOST:18888 >> top-relay.log 2>&1 </dev/null &
./top-relay status
tail -f top-relay.log
```

When started as root, the launcher prepares the dedicated non-login account and drops privileges before opening the tunnel. Root setup supports Debian-style account tools and Alpine BusyBox account tools. For an image without account tools, create the `top-relay` non-login user and group in the image or start as an existing non-root user. For non-root use, set `HOME` to an absolute writable home directory.

Run `status` as the same starting user. Send `SIGTERM` with `kill -TERM PID` using the PID from `status` to stop the relay. `nohup` keeps the relay running after terminal logout. The relay reconnects after a network interruption. Use the container manager for crash recovery and startup after a container or host reboot.

Persist `/opt/top-relay/data` for root-launched containers or `$HOME/.top-relay/data` for non-root launches. Keep that directory owned by the relay's runtime user and preserve the UID when replacing the container. An empty root-owned volume can be initialized by the root launcher.

## Manually configured nodes

For private-CA deployments using a preissued registration key, create a dedicated non-login `top-relay` account, install the root-owned executable at `/opt/top-relay/top-relay`, and prepare a service-owned mode-0700 data directory at `/opt/top-relay/data`. Copy the [example configuration](config/agent.example.toml) to `/opt/top-relay/config.toml`. Set the authorized node address and TLS name and install its CA at the configured path. Store the registration key in a service-owned mode-0600 file.

```sh
sudo -u top-relay /opt/top-relay/top-relay --config /opt/top-relay/config.toml config check
sudo -u top-relay /opt/top-relay/top-relay --config /opt/top-relay/config.toml run
```

Set the same explicit configuration path in the supplied [systemd unit](systemd/top-relay.service) for a manually configured service. Signed upgrades require a protected root-owned launcher and a configured Ed25519 trust key. Keep the device UUID and enrollment state private and intact during migration.

## Build

```sh
git clone --branch v1.2.1 https://github.com/numatkocif/top.git top-relay
cd top-relay
cargo build --locked --release -p top-relay
cargo test --locked --workspace
```

For a static Linux build, install a C compiler and musl development tools.

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_TARGET_X86_64_UNKNOWN_LINUX_MUSL_LINKER=musl-gcc \
CC_x86_64_unknown_linux_musl=musl-gcc \
cargo build --locked --release --target x86_64-unknown-linux-musl -p top-relay
```

The static binary is `target/x86_64-unknown-linux-musl/release/top-relay`. See [Protocol](docs/protocol.md) for wire and SOCKS5 details.
