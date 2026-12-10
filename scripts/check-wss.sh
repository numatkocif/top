#!/bin/sh
# Verify the TLS certificate and real WebSocket upgrade from an exit device.
set -eu

case ${1:-} in
    wss://*/relay) ;;
    *) printf 'Usage: %s wss://NODE/relay [http://PROXY:PORT]\n' "$0" >&2; exit 2 ;;
esac

endpoint=https://${1#wss://}
proxy=${2:-}
headers=$(mktemp)
trap 'rm -f "$headers"' EXIT HUP INT TERM

if [ -n "$proxy" ]; then
    set -- --noproxy '' --proxy "$proxy"
else
    set -- --noproxy '*'
fi

curl_code=0
# This probe deliberately stops after Upgrade. The relay binary performs registration.
curl -q "$@" --http1.1 -sS --connect-timeout 8 --max-time 13 \
    -D "$headers" -o /dev/null \
    -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' \
    -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    -H 'Sec-WebSocket-Protocol: top-relay.v1' \
    -w 'HTTP CONNECT=%{http_connect} HTTP=%{http_code} TLS=%{ssl_verify_result}\n' \
    "$endpoint" || curl_code=$?

if grep -Eq '^HTTP/[0-9.]+ 101[[:space:]]' "$headers" \
    && grep -iEq '^Sec-WebSocket-Accept:[[:space:]]*s3pPLMBiTxaQ9kYGzzhZRbK\+xOo=[[:space:]]*$' "$headers" \
    && grep -iEq '^Sec-WebSocket-Protocol:[[:space:]]*top-relay\.v1[[:space:]]*$' "$headers"; then
    printf '%s\n' 'WSS Upgrade verified. Start top-relay to verify registration and relay traffic.'
else
    printf 'WSS Upgrade failed (curl exit %s).\n' "$curl_code" >&2
    exit 1
fi
