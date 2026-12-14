#!/bin/sh
# Runs the real Go relay with TLS and checks the Rust relay's /v1/stream
# tunnel against it. The Go relay makes a self-signed certificate in its
# data directory; the tunnel trusts it through STILLPOST_LEGACY_CA.
set -eu

cd "$(dirname "$0")/.."

data="${TMPDIR:-/tmp}/spt-tls-check"
port=18446
rm -rf "$data"
mkdir -p "$data"

go build -o "$data/spt-relay" ./cmd/stillpost-server

"$data/spt-relay" \
  -addr "127.0.0.1:$port" \
  -store memory \
  -rp-id localhost \
  -data "$data" \
  -turn=false \
  -push=false &
go_pid=$!
trap 'kill "$go_pid" 2>/dev/null || true' EXIT INT TERM

i=0
while [ ! -f "$data/tls-cert.pem" ] && [ "$i" -lt 100 ]; do
  sleep 0.2
  i=$((i + 1))
done
if [ ! -f "$data/tls-cert.pem" ]; then
  echo "Go relay did not write a certificate" >&2
  exit 1
fi
sleep 0.5

PAMP_TEST_LEGACY_UPSTREAM="https://localhost:$port" \
STILLPOST_LEGACY_CA="$data/tls-cert.pem" \
  cargo test -p stillpost-relay --test go_relay -- --ignored --nocapture
