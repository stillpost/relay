# Changelog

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
