# Changelog

This file has two version lines. `stillpost-relay` is the Rust crate,
named `pamp-relay` up to 0.4.0. The other sections record the legacy Go
relay history (0.2.0 to 0.4.1).

## stillpost-relay 0.6.0 — 2026-12-14

- PAMP state is durable: with `PAMP_STORE` (deployed as `/data/pamp.db`)
  every mutation — mailbox creation, capability hashes, deposits,
  acknowledgements, deletions, hop hashes, push endpoints, the
  transparency log's merges, pending queue and contact index — is
  written to SQLite before memory changes, and everything loads back at
  startup. Log leaves are rebuilt from their records, so the root after
  a restart equals the root before it.

## stillpost-relay 0.5.0 — 2026-12-14

- Renamed from `pamp-relay`: the crate is the Stillpost relay, serving
  PAMP natively and SPT/1 and SPT/1.1 through the legacy relay. The
  library is `stillpost_relay`; `PAMP_LEGACY_UPSTREAM` and
  `PAMP_LEGACY_CA` are now `STILLPOST_LEGACY_UPSTREAM` and
  `STILLPOST_LEGACY_CA`. `PAMP_HOME_KEY` keeps its name.
- The legacy proxy is faithful for real traffic: every value of a
  repeated response header comes back (it kept one), bodies up to the
  legacy relay's own 16 MiB cap pass through so oversized ones get its
  413, and the timeout follows its two-minute window (was 30 s).
- Deployed in front of the Go relay on one machine (`deploy/`).

## pamp-relay 0.4.0 — 2026-12-14

- `locator-publish`, `locator-resolve` and `locator-get` over an
  in-process key transparency log: signed heads, inclusion and
  consistency proofs, the merge delay, staged updates served as pending.
- Errors follow the relay registry: proof-invalid 7, version-stale 8,
  not-found 9, unsupported-media-type 12 (was 2).

## pamp-relay 0.3.0 — 2026-12-14

- Draft-00 mailbox and capability machinery: capability hashes with
  scopes 1, 2 and 3, first-claim mailbox creation, per-device acks,
  six-field signed receipts, the 1052672-byte frame ceiling.
- Signed deposit acknowledgements under a composite ML-DSA-87 plus
  Ed448 home key (`PAMP_HOME_KEY`, else ephemeral), served at
  `GET /pamp/v1/home-key`.

## pamp-relay 0.2.0 — 2026-12-11

- Follow the revised PAMP schemas: fetch reads a capability at field 2 and a
  cursor at field 3, the size class table is 256 to 1 MiB, and the push
  operation is `push-subscribe`.

- The PAMP drafts, CDDL, test vectors and landing copy are current.

## Legacy relay 0.4.1 — 2026-12-10

Audit fixes and the Stillpost Protocol 1.1 padding and primary-relay slices, deployed with the frozen 1.1 landing.

- Landing: a short "what comes after" teaser, and the text says "Stillpost
  Protocol" instead of "SPT"; the protocol submodule now points at the
  frozen 1.1 specification, so `/spec/v1.1/` reads Frozen 1.1.

- Dark (Mocha) social preview.

- New social-preview image and logo (the landing pages pick the logo up from
  the protocol submodule on the next bump).

- Capability 1 is renamed `ACCOUNT_SYNC` (was `NOTE_TO_SELF_SYNC`) to match
  the spec: the slot is the account's encrypted container, not just
  note-to-self letters. The advertised code is still 1.

- Last-resort offers are counted per requesting account, so repeated `LOOKUP`s by one account no longer burn the 30/hour and 100/key caps.
- `SYNC_PUT` refuses generations above 2^32 − 1 or more than 16 above the stored highest (`INVALID_ENVELOPE`).
- Audit fixes: `MANIFEST_UPDATE` enforces the §6.4 validity rules
  (non-empty, not lapsed, at most 30 days) and runs under the same lock
  as `DEVICE_ADD`; a revoked device no longer blocks `DEVICE_ADD`;
  flagged last-resort prekeys get no longer TTL ceiling than the one-time
  pool; a new flagged record replaces the old one; `last_resort_uses`
  is pruned to the one-hour window.

- SPT/1.1 §10 metadata padding: the bucket ladder (1024 then ×1.4, exact
  integer arithmetic), letter content label 13 (zero-octet padding,
  always on, every content type), and attachment manifest label 19
  (`padded_size`) with last-chunk padding. Receivers ignore both labels;
  the relay never decrypts peer content, so this is a client feature
  with no capability code.
- §9 Primary relay (`SPECIFICATION-1.1.md`) — capability 3 semantics
  and the `relay.primary` profile key; spec drafted, implementation
  pending.

## Legacy relay 0.4.0 — 2026-12-09

SPT/1.1 §8 Note-to-Self sync.

- `SYNC_PUT` (op 23) and `SYNC_GET` (op 24): one sync slot per account,
  a 16-generation window with highest-generation-wins (identical re-put
  is idempotent, divergent re-put is refused with `SYNC_CONFLICT`, 29);
  `SYNC_NOT_FOUND` (30) outside the window; blob cap 524288 octets;
  the slot dies with the account.
- `REGISTER` tombstone refusal discloses the minimum acceptable manifest
  epoch (`{min_epoch}`) — and only after the submitted root verifies.
- `SYNC_GET` rides the control rate limit, `SYNC_PUT` the send limit;
  the §6.2 expiry gate applies to both.
- Deploys advertise capabilities 1,2 (`NOTE_TO_SELF_SYNC` joins
  `DEVICE_REVOCATION`).

## Legacy relay 0.3.0 — 2026-12-08

SPT/1.1 Slices 0–2.

- §5–§7 revocation: `MANIFEST_UPDATE` (op 22), `MANIFEST_EXPIRED` (28),
  last-resort prekeys, the epoch tombstone; revoking a device drops its
  queued letters; manifest sets must cover active devices and carry
  revoked/expired devices forward; flagged keys are excluded from the
  one-time prekey pool.
- SPT-012 backup container conformance vectors (SPBC envelope,
  recovery phrase, dual KDF profiles), verified against the Rust core;
  capability-code vectors (label 12).
- The landing page stays served by the relay at stillpost.dev. Its
  sources moved to the protocol repository (rendered output is synced
  in by the protocol's scripts/build-landing.sh); the SPT/1.1 draft is
  published at /spec/v1.1/ and listed in the version index.
- Hardening: IPv6 /64 rate-limit keying; security headers on the
  landing pages; delete-log redaction.
- Deploys advertise capability 2 (`DEVICE_REVOCATION`).

## Legacy relay 0.2.1 — 2026-12-03

- Re-registration: a device whose relay lost the account takes it back.
  REGISTER accepts a returning device when the submitted root matches the
  existing account's root, so a wiped or restored store no longer strands
  accounts.
- Landing page at the relay root: what Stillpost is, served by the relay
  itself, theme-aware diagrams.

## Legacy relay 0.2.0

The relay at first-release parity with the clients.

- Queueing and delivery for every content type, per-device queues
- Attachment transfers with quotas and seven-day expiry
- STUN/TURN for calls on the same port (UDP)
- Push wake-ups (content-free, VAPID-signed)
- Profiles, groups routing, pairing beacons
- Per-IP rate limiting on the control endpoint

## Legacy relay 0.1.0

The SPT/1 relay baseline: the protocol core, the control plane, and
multi-relay accounts.
