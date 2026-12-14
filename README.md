# Stillpost Relay

One origin, two protocol editions.

The Rust `stillpost-relay` serves the Private Asynchronous Messaging Protocol
at `/pamp/v1/*`. Every other path is forwarded to the Go relay beside it,
which keeps SPT/1 and SPT/1.1 clients working at `/v1/*`, with the
descriptor and its capability list. Older clients see no change.

The Go relay holds sealed envelopes until their recipients collect them.
It implements accounts, device registration, one-time prekey pools, the
per-device queue, profile and avatar storage, push wake-ups, and TURN for
calls. Neither relay can read a letter: everything client-to-client is
end-to-end encrypted, and the relay only sees routing fields and
ciphertext.

- [Protocol](https://github.com/stillpost/protocol): the Stillpost Protocol
  specification and its Rust reference implementation.
- [Web client](https://github.com/stillpost/client-web): the browser
  client this relay serves.

## Layout

- `stillpost-relay/`: the Rust PAMP relay and the front door.
- `Cargo.toml`: the Rust workspace.
- `cmd/stillpost-server`: the Go SPT server binary.
- `cmd/spt-fixturegen`: regenerates the Go half of the conformance
  vectors.
- `internal/`: API, store (SQLite or in-memory), web push, TURN.
- `internal/conformance`: verifies the fixtures in the protocol
  repository against this implementation.
- `deploy/`: container build.
- `docs/DEPLOYING.md`: running one, including on Fly.io (`fly.toml`).

## Build and test

```sh
go test ./...
go build ./cmd/stillpost-server
cargo test
```

A development pair: the legacy relay on an internal port, the Rust relay
in front on the public port. The legacy upstream is optional; without it
only `/pamp/v1/*` answers.

```sh
go run ./cmd/stillpost-server -addr 127.0.0.1:8443 -plaintext -store memory
STILLPOST_LEGACY_UPSTREAM=http://127.0.0.1:8443 cargo run -- 127.0.0.1:8444
```

`GET /v1/descriptor` through `127.0.0.1:8444` returns the same bytes as the
Go relay. `POST /pamp/v1/deposit` is served by Rust. The `/v1/stream`
WebSocket is tunnelled to the Go relay byte for byte, so older clients keep
their live delivery. The upstream URL may use `http://`, `https://`,
`ws://` or `wss://`.

A development relay makes its own self-signed TLS certificate in
`<data>/tls-cert.pem`. Point the tunnel at that file so it trusts it:

```sh
STILLPOST_LEGACY_CA=/tmp/sptdata/tls-cert.pem \
STILLPOST_LEGACY_UPSTREAM=https://localhost:8443 \
  cargo run -- 127.0.0.1:8444
```

`scripts/stream-tls-check.sh` starts the real Go relay over TLS and runs
the ignored `go_relay` test against it.

Cross-implementation conformance against the Rust core (expects the
protocol repository checked out beside this one):

```sh
scripts/conformance.sh
```

## Deployment

`deploy/Dockerfile.relay` builds one image with both relays, and
`deploy/relay-entrypoint.sh` runs them as one machine: the Go relay on
`127.0.0.1:8444` (with the `fly.toml` flags, its `/data` volume and TURN
on UDP), and `stillpost-relay` on the public port `8443` in front of it.
If either exits, both stop and the platform restarts the machine. Set
`PAMP_HOME_KEY` as a secret so the PAMP home key survives restarts; PAMP
state persists in `/data/pamp.db` beside the Go relay's database.

## Licence

The legacy Go relay (SPT/1 and SPT/1.1) is licensed under the GNU Affero
General Public License v3.0 only: it is a network service, and anyone
running a modified one must offer its users the modified source. See
`LICENSE` and `NOTICE`.

The Rust PAMP relay in `stillpost-relay/` is licensed under the Mozilla Public
License 2.0; see `stillpost-relay/LICENSE`.
