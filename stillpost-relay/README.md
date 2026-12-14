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
- the canary and seizure disclosures (relay draft, "Canary and seizure
  disclosure") are signed by the operator, never by the server on its
  own: `stillpost-relay canary` signs one for the current minute bucket,
  `stillpost-relay disclose TOKEN...` signs a disclosure and burns the
  named mailboxes. Both run against the same `PAMP_HOME_KEY` and
  `PAMP_STORE` as the server, which picks them up within a minute and
  serves them at `GET /pamp/v1/canary` (the latest; `not_found` before
  the first) and `GET /pamp/v1/disclosures` (a CBOR array). Clients
  treat a canary older than 48 hours as a dead or coerced home, so sign
  one at least every two days, by hand: an automated canary keeps
  signing after it stops being true;
- envelopes nobody acknowledges are deleted at the retention limit: a
  sweep each period deletes what the previous sweep marked, so an
  envelope lives one to two periods (`PAMP_RETENTION_DAYS`, default 7)
  and the home keeps one bit per envelope, no timestamps;
- `onion-forward` (op 12): the home is an onion hop. It answers 200
  before peeling and peels in the background, so a layer that fails
  (does not open, a used or unknown capability) is dropped with the
  same answer as one that succeeds. The next layer goes to the next
  hop with fresh fill, at the size it arrived; the final layer's
  deposit goes to the recipient home with its capability moved to the
  Authorization header. Onion capabilities are single-use (hop-form
  `capability-issue`, scope 3) and dropped at expiry. Channel keys are
  random, rotated daily with the previous day's kept, and announced in
  a hop record signed by the home key at `GET /pamp/v1/hop-record`
  (needs `PAMP_PUBLIC_URL`). Forwards and hop-form issues are
  rate-limited per source address (60 a minute; 429 with
  Retry-After). Next hops must be https and public, as push endpoints
  are. The wire choices the onion draft leaves open are listed in
  `src/onion.rs`.

PAMP state, the log included, is served from memory. With `PAMP_STORE`
every mutation is written to SQLite first and the whole state loads back
at startup, so a restart or a deploy loses nothing; without it, state is
memory only.

## Configuration

| Variable | Meaning |
|---|---|
| `PAMP_STORE` | path of the SQLite file that makes PAMP state durable; without it state is memory only |
| `PAMP_PUBLIC_URL` | this home's public base URL, named in its signed hop record |
| `PAMP_CLIENT_IP_HEADER` | header a trusted proxy sets to the client address (`fly-client-ip` on Fly); unset, the TCP peer is used. Never set it on a directly reachable home |
| `PAMP_RETENTION_DAYS` | retention period for unacknowledged envelopes (default 7; they live 7 to 14 days) |
| `PAMP_HOME_KEY` | 153-byte hex seed of the home signing key; without it the key is ephemeral and every restart breaks clients' pins |
| `STILLPOST_LEGACY_UPSTREAM` | URL of the legacy relay (`http`, `https`, `ws`, `wss`); without it only `/pamp/v1/*` answers |
| `STILLPOST_LEGACY_CA` | PEM file trusted for an `https`/`wss` upstream with a private CA |

The listen address is the first argument (default `127.0.0.1:8080`).
