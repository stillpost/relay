# PAMP relay

The reference relay for the Private Asynchronous Messaging Protocol.
It speaks the HTTPS binding from the relay draft: deterministic CBOR over
`POST /pamp/v1/<op>`.

## Status

This is the first slice. It implements:

- `deposit`, `fetch`, `ack`, `prekey-count`, `mailbox-delete`
- `push-subscribe` (returns a wake-up token; sends no wake-up yet)

`locator-publish`, `locator-resolve` and `locator-get` front an
in-process key transparency log: an append-only Merkle log with heads
signed by the home key, inclusion and consistency proofs, the 24-hour
merge delay (`Relay::with_merge_delay` changes it), and staged updates
served as pending until they take effect. The home is its own single
witness, and labels are a plain hash until the drafts select the VRF;
the wire forms the -00 CDDL leaves open are pinned in `pamp::kt`. The
store, log included, is in memory and empty after a restart.

Every path outside `/pamp` is forwarded to the legacy SPT/1 and SPT/1.1
relay named by `PAMP_LEGACY_UPSTREAM`, so older clients keep the same
origin. `GET /v1/descriptor` and its capabilities come from that relay,
unchanged. A WebSocket upgrade (`/v1/stream`) is not proxied yet and
returns 501; connect the legacy relay directly until that lands.

The relay holds mailbox tokens, envelope size classes and arrival order.
It holds no account, no root key and no plaintext.

The protocol layer lives in the `pamp` crate. This crate supplies only
what the protocol does not define: the HTTP server, the mailbox store and
the delivery rules of this deployment.

## Run

```sh
PAMP_LEGACY_UPSTREAM=http://127.0.0.1:8443 cargo run -- 127.0.0.1:8080
```

## Test

```sh
cargo test
```

The end-to-end test starts the relay on a loopback port and moves a
message between two `stillpost-client` clients over `HttpTransport`.

## Licence

Mozilla Public License 2.0. See `LICENSE`.
