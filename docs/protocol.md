# Proxy protocol V1

The node handles RFC 1928 SOCKS5 on TCP/UDP 1888 by default. Username/password negotiation follows RFC 1929. CONNECT and UDP ASSOCIATE are supported. TCP reply success follows a successful Agent-side egress connect. UDP ASSOCIATE retains the TCP control lifetime and advertises a reachable relay address.

The device connects to a public `wss://host/relay` endpoint. It can reach the endpoint directly or establish an HTTP CONNECT tunnel first. It verifies the certificate and host before requesting WebSocket subprotocol `top-relay.v1`. The edge reverse proxy terminates TLS and forwards the WebSocket upgrade over loopback. Version 1 refers to the framed application messages on this transport. The relay opens a bidirectional control stream. A versioned register message carries a device UUID, key, version, OS, host label and capabilities. The node returns the active generation and a random probe challenge after successful registration. A replacement Agent tunnel with the same UUID fences off the previous generation.

With `allow_open_registration = true`, the node accepts registration with a relay-generated credential in `registration_key`. The value is `open-v1:` followed by 64 hexadecimal characters representing 32 random bytes. The first successful registration associates the UUID with the SHA-256 verifier of these bytes. Later connections for this UUID require the same credential for as long as the device record exists. Legacy shared-key registrations use UUIDs without a relay verifier. Register messages keep the existing V1 format. The node defaults to shared-key registration.

## Encoding

Control and stream setup messages are serde externally tagged snake-case JSON with a four-byte big-endian payload length. Unit variants use JSON strings. The maximum payload size is 65,536 bytes. The source types and golden V1 vectors are in the shared protocol crate.

The node opens one bidirectional stream for each CONNECT, then sends the session UUID and concrete destination. For a domain, the node first requests a bounded list of checked resolutions from the Agent. It filters the returned addresses through its own restrictions and sends a selected concrete address. The Agent checks that literal again before connecting. Once Agent replies successfully, the stream carries ordinary bytes, with half-close propagated independently in each direction. For UDP, one stream establishes the lifetime of each association. A bounded target resolution request can obtain the concrete system-DNS answer from the Agent before the node sends the IP-form datagram and counts its address family.

UDP payload frames on WSS carry a 16-byte session UUID followed by a SOCKS-style address. Type 1 carries four address bytes, type 3 a one-byte length and ASCII name, and type 4 sixteen address bytes. A two-byte big-endian port follows the address. The remainder is payload. The WebSocket binary message starts with a channel byte. Channel 0 carries the Yamux byte stream with multiplexed control and TCP/UDP session streams. Channel 1 carries one encoded UDP datagram. Encoded datagrams are limited to 65,535 bytes. Oversized datagrams and datagrams that cannot be queued are dropped. WSS uses the ordering and retransmission behavior of TCP.

## Egress and identity

Both roles check applicable policy. The Agent checks each resolved address and connects to a chosen concrete socket address. Private and special address ranges, configured control endpoints and high-risk ports are denied by default. Narrow exact socket-address exceptions are intended for explicitly authorized destinations. A healthy bound Agent without a required address family can fail a request without changing the durable credential binding. Automatic failover uses eligible active Agents following confirmed device loss.

Shared-port SOCKS UDP admission relies on unique source attribution under the TCP-origin and declared-endpoint rules. The SOCKS5 UDP header contains no authenticated association identifier. Ambiguous mappings are rejected. UDP is best effort, and client combinations sharing a NAT address depend on observable source tuples. UUID and shared registration key cannot prove device identity against another holder of the same key.

## Probe observations

Probe endpoints return the selected IP address, Unix timestamp, request UUID and optional nonce and signature. The canonical signed message is `proxy-ip-check-v1\n<ip>\n<unix_seconds>\n<request_id>\n<nonce>\n`. A signed and fresh observation can be correlated to a tunnel through its challenge. It represents the source on the probe path. Other destinations can observe different source addresses.

## Upgrade manifests

The signed release manifest is compact UTF-8 JSON serialized in this field order: `program`, `platform`, `version`, `size`, `sha256`, `protocol_version`. The current signer defaults to `top-relay`, platform `x86_64-linux`, and protocol version `1`. The shared verifier ships with `top-relay` 1.1.0 and nodes built from the updated workspace. It also accepts previously signed manifests with the exact lowercase ID `proxy-agent`. Each Ed25519 signature covers the serialized manifest with its original `program` value. Transfer uses the signed manifest, a hex-encoded signature and exactly the designated number of bytes. Both node and Agent verify size, signature and SHA-256. The Agent's protected launcher owns local promotion and health rollback.

The V1.0 verifier accepts the legacy ID `proxy-agent`. For a one-time signed bridge to 1.1.0 on a V1.0 node or Agent, add `--legacy-program-id` to the current `proxy-test sign-release` command. An operator can also install the new Agent manually.
