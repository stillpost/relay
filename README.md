# Stillpost Relay

The Stillpost relay: a Go server that holds sealed envelopes until their
recipients collect them. It implements the Stillpost Protocol's operations — accounts, device
registration, one-time prekey pools, the per-device queue, profile and
avatar storage, push wake-ups, and TURN for calls — and it can never read
a letter: everything client-to-client is end-to-end encrypted, and the
relay only ever sees routing fields and ciphertext.

- [Protocol](https://github.com/stillpost/protocol) — the Stillpost Protocol
  specification and its Rust reference implementation.
- [Web client](https://github.com/stillpost/client-web) — the browser
  client this relay serves.

## Layout

- `cmd/stillpost-server` — the server binary.
- `cmd/spt-fixturegen` — regenerates the Go half of the conformance
  vectors.
- `internal/` — API, store (SQLite or in-memory), web push, TURN.
- `internal/conformance` — verifies the fixtures in the protocol
  repository against this implementation.
- `deploy/` — container build.
- `docs/DEPLOYING.md` — running one, including on Fly.io (`fly.toml`).

## Build and test

```sh
go test ./...
go build ./cmd/stillpost-server
```

A development relay with plaintext HTTP and an in-memory store:

```sh
go run ./cmd/stillpost-server -addr 127.0.0.1:8443 -plaintext -store memory
```

Cross-implementation conformance against the Rust core (expects the
protocol repository checked out beside this one):

```sh
scripts/conformance.sh
```

## Licence

GNU Affero General Public License v3.0 only — the relay is a network
service, and anyone running a modified one must offer its users the
modified source. See `LICENSE` and `NOTICE`.
