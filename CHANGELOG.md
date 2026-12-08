# Changelog

## Unreleased

- SPT/1.1 groundwork (the Boletus continuation):
  - Capability-code advertisement plumbing and conformance vectors.
  - SPT-012 backup container vectors (SPBC envelope, recovery phrase,
    dual KDF profiles), verified against the Rust core.
- The landing page stays served by the relay at stillpost.dev. Its
  sources moved to the protocol repository (rendered output is synced
  in by the protocol's scripts/build-landing.sh). Moving it to its own
  static host waits for SPT/1.1's DNS relay discovery, which decouples
  the relay's endpoint from its identity host.
- Hardening: IPv6 /64 rate-limit keying; security headers on the
  landing pages; delete-log redaction.

## 0.2.1

- Re-registration: a device whose relay lost the account takes it back.
  REGISTER accepts a returning device when the submitted root matches the
  existing account's root, so a wiped or restored store no longer strands
  accounts.
- Landing page at the relay root: what Stillpost is, served by the relay
  itself, theme-aware diagrams.

## 0.1.0

First public reference implementation of SPT/1.

- Durable SQLite store, WebSocket delivery stream, per-device queue quotas
- Attachment transfers with quotas and seven-day expiry
- STUN/TURN for calls on the same port (UDP)
- Push wake-ups (content-free, VAPID-signed)
- Profiles, groups routing, pairing beacons
- Per-IP rate limiting on the control endpoint
