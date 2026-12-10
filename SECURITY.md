# Security and disclosure

Operate the system on devices and destinations for which you have authorization. Run each production role under its dedicated non-root account. Protect the master key, node registration key, API keys, TLS private keys, trusted release root and offline Ed25519 signing key independently.

SOCKS5 username/password negotiation is cleartext between client and node. Require trusted client access and use application TLS where available. QUIC authenticates the node to the Agent and protects their traffic. A device UUID and shared registration key do not uniquely authenticate the physical device. Disable credentials or devices and close scoped sessions through authenticated operations when responding to abuse.

The Agent performs the final policy check before network egress. Both sides restrict configured management addresses, unsafe categories and configured high-risk ports. Keep address/port exceptions exact. Confirm that public clients cannot connect straight to TCP 18880 and that the reverse proxy overwrites forwarding headers. The default trusted TCP peers are loopback addresses.

Restrict issue and security reporting to the deployment owner's approved contact. Share affected build identifiers, sanitized evidence and authorized reproduction conditions. Keep credentials, user payloads and actual target addresses out of reports.
