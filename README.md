# top-relay

`top-relay` connects an authorized Linux x86_64 exit device to a node over WSS
and forwards authenticated SOCKS5 traffic through the exit device. The relay
initiates the connection on TCP 443. It can connect directly or through an
explicit HTTP CONNECT proxy.

## Download and verify

Download the binary and checksum into the same directory. [GitHub Releases](https://github.com/numatkocif/top/releases)

```sh
wget -O top-relay-linux-x86_64-musl https://github.com/numatkocif/top/releases/latest/download/top-relay-linux-x86_64-musl
wget -O SHA256SUMS https://github.com/numatkocif/top/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS &&
  mv top-relay-linux-x86_64-musl top-relay &&
  chmod +x top-relay
```

## Connect an exit device

Use the node's public WSS URL. The relay verifies the node's TLS certificate
using the hostname in that URL, including when it connects through a proxy.

```sh
nohup ./top-relay run wss://n.toptwo.online/relay >> top-relay.log 2>&1 </dev/null &
```

When the exit network requires an HTTP CONNECT proxy, set the proxy address
explicitly. The proxy carries the relay's connection to the node. The exit
device makes its target connections using its own outbound network.

```sh
nohup ./top-relay run wss://n.toptwo.online/relay --proxy http://127.0.0.1:18080 >> top-relay.log 2>&1 </dev/null &
```

Open enrollment generates the device UUID and enrollment secret at first
launch. Root launch prepares a dedicated non-login account and drops
privileges before connecting. Start as an existing non-root user with a
writable home directory when the container cannot create accounts.

Before replacing an earlier release, stop its running process so the new
instance can acquire the identity directory lock. Use the previous binary's
`status` output to identify the process and preserve its data directory.

```sh
./top-relay --json status
tail -f top-relay.log
```

A registered relay reports `tunnel.online: true`. Check `tunnel.last_error` for
proxy, TLS, WSS upgrade or registration failures. The relay retries after
network interruptions. Send SIGTERM with `kill -TERM PID` using the PID from
`status` to stop it. A container manager or process supervisor can arrange
automatic startup at container or host reboot.

Root-launched instances store their state in `/opt/top-relay/data`. Instances
launched by an existing non-root user use `$HOME/.top-relay/data`. Preserve the
state directory across binary updates, volume changes and transport migration
to retain the device identity. For a manually enrolled private-CA node, see the
[configuration example](config/agent.example.toml). Start it as the relay user
with `./top-relay --config /path/to/config.toml run`.

### Alpine Linux x86_64

Use the static musl executable from [Download and verify](#download-and-verify).
Enrollment was verified on Alpine 3.22.8 x86_64 with the v2.0.0 release. On a
minimal image, install the HTTPS certificate bundle and diagnostic client with
`apk` if you need them for downloads or troubleshooting.

```sh
apk add --no-cache ca-certificates curl
```

Start the downloaded executable in the background.

```sh
nohup ./top-relay run 'wss://n.toptwo.online/relay' >> top-relay.log 2>&1 </dev/null &
```

If the Alpine device reaches the node through an HTTP CONNECT proxy, use its
proxy address in the startup command.

```sh
nohup ./top-relay run 'wss://n.toptwo.online/relay' --proxy='http://127.0.0.1:18080' >> top-relay.log 2>&1 </dev/null &
```

Run `./top-relay --json status` as the launching user. Enrollment is complete
when `tunnel.online` is `true` and the node dashboard shows the device online.

## Build

```sh
git clone --branch v2.0.0 https://github.com/numatkocif/top.git top-relay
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

The static binary is `target/x86_64-unknown-linux-musl/release/top-relay`. See
[Protocol](docs/protocol.md) for the wire and SOCKS5 details.
