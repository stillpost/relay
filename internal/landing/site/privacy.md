---
title: "Stillpost — relay privacy"
section: "Relay privacy"
---

# Relay privacy

What the relay at stillpost.dev processes, and what it cannot see.

## What the relay sees

- **Who corresponds with whom.** Every envelope's outer sender and
  recipient fields are visible to the relay; routing requires them.
  Encryption hides the letters, not the addressing.
- **Timing.** When letters arrive, when they are fetched, and from which
  network address (used for rate limiting).
- **Control operations.** Registration, profile records, device
  management, and attachment-transfer metadata.
- **Encrypted blobs.** Queued letters (deleted on acknowledgement or after
  the retention window) and attachment chunks (deleted on expiry).

## What the relay cannot see

- **Letter contents.** Peer messages and attachment chunks are sealed to
  the recipient's device keys; the relay holds ciphertext only.
- **Private keys.** No password, no key escrow, no recovery copies exist
  on the relay.

## Retention

Queued letters are deleted on acknowledgement or after seven days.
Attachment transfers expire after at most seven days. Aggregated
rate-limit counters hold IP addresses for about a minute.

## Contact

Operate your own relay for a stricter policy — the relay is a single
self-hostable binary. For this deployment, write to `security@isworking.dev`.

The wire protocol's own privacy and security considerations are part of the
[specification](/spec/v1/).
