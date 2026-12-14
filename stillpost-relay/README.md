# stillpost-relay

The Stillpost relay. One origin, two protocol lines:

- **PAMP** at `POST /pamp/v1/<op>` and `GET /pamp/v1/home-key`, served
  natively: the reference relay for the Private Asynchronous Messaging
  Protocol, speaking the HTTPS binding of the relay draft (deterministic
  CBOR).
- **SPT/1 and SPT/1.1** at `/v1/*` (descriptor, control, the `/v1/stream`
  WebSocket) and every other path, forwarded to the legacy Go relay named
  by `STILLPOST_LEGACY_UPSTREAM`. Bodies, status codes and every response
  header pass through unchanged; the WebSocket is tunnelled byte for byte.
  A native Rust port of the legacy protocol is planned; until then the Go
  relay stays the legacy implementation.

## PAMP status

- mailbox creation and capability registration (`capability-issue`,
  scopes 1, 2 and the single-use hop form), `capability-revoke`;
- `deposit` with signed, time-bucketed receipts (`pamp/ack/1`), `fetch`,
  per-device `ack`, `mailbox-delete`, `push-subscribe`: a random wake
  token per subscription, bound to the device capability; each new
  deposit sends a content-free wake-up (an empty RFC 8030 push) to the
  subscribed devices, gone endpoints (404/410) are dropped, and revoking
  a device capability drops its subscriptions. Endpoints must be https
  and resolve to public addresses (`Relay::with_insecure_push` relaxes
  this for development). Wake-ups are sent without VAPID, and sealed
  push is not offered (the request has no field to select it);
- `prekey-count` is reserved and answers `not_found`; `GET
  /pamp/v1/home-custody` answers `not_found` (no threshold custody);
- `locator-publish`, `locator-resolve` and `locator-get` front an
  in-process key transparency log: an append-only Merkle log with heads
  signed by the home key, inclusion and consistency proofs, the 24-hour
  merge delay (`Relay::with_merge_delay` changes it), and staged updates
  served as pending until they take effect. The home is its own single
  witness, and labels are a plain hash until the drafts select the VRF;
  the wire forms the -00 CDDL leaves open are pinned in `pamp::kt`;
- `onion-forward` (op 12) is not implemented.

PAMP state, the log included, is served from memory. With `PAMP_STORE`
every mutation is written to SQLite first and the whole state loads back
at startup, so a restart or a deploy loses nothing; without it, state is
memory only.

## Configuration

| Variable | Meaning |
|---|---|
| `PAMP_STORE` | path of the SQLite file that makes PAMP state durable; without it state is memory only |
| `PAMP_HOME_KEY` | 153-byte hex seed of the home signing key; without it the key is ephemeral and every restart breaks clients' pins |
| `STILLPOST_LEGACY_UPSTREAM` | URL of the legacy relay (`http`, `https`, `ws`, `wss`); without it only `/pamp/v1/*` answers |
| `STILLPOST_LEGACY_CA` | PEM file trusted for an `https`/`wss` upstream with a private CA |

The listen address is the first argument (default `127.0.0.1:8080`).
