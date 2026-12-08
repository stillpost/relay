---
title: "Stillpost Protocol — SPT/1.1 Specification"
section: "Protocol specification"
---

# Stillpost Protocol — Specification 1.1

**Protocol name:** Stillpost Protocol
**Protocol identifier:** `SPT/1` (minor version 1.1)
**Status:** Draft 1.1
**Date:** 8 December 2026
**Codename (public lane label):** Boletus

---

This document is the SPT/1.1 continuation specification. It is **strictly
additive** on top of the frozen SPT/1 specification ("Frozen 1.0", 8 December
2026): every wire element 1.0 defines stays exactly as frozen, `/v1`
endpoints stay, the descriptor stays version 1, and `SPECIFICATION.md`
itself is not modified except by errata that do not change how any released
value is parsed (§30.4 of the frozen text).

This document adds: new operations (22–23), new status codes, new peer
labels, capability codes on descriptor label 12, the SPT-012 backup and
recovery container, device revocation flows, manifest refresh, last-resort
delivery, Note-to-Self sync, the primary-relay designation, metadata-padding
hooks, and additive relay services (stream resume, quota visibility,
Retry-After).

Normative registries for 1.1 additions live in this document's appendix
(§A). The frozen registries in Appendix C of SPT/1.0 remain authoritative
for everything 1.0 defines; where this appendix extends a 1.0 registry, the
extension rows are normative and the 1.0 rows are unchanged.

**Status of sections:** each section below ships with its slice. A section
marked *Draft* is under review; *Frozen* means its text and conformance
vectors are complete and clients may implement it. No client may implement
a section whose vectors do not exist (same discipline as §30.4 of SPT/1.0).

| § | Module | Slice | Status |
|---|---|---|---|
| 1 | Capability framework activation | 0 | Draft |
| 2 | Client upgrade and migration contract | 0 | Draft |
| 3 | SPT-012 backup and recovery | 1 | reserved |
| 4 | Device revocation | 2 | reserved |
| 5 | Manifest refresh | 2 | reserved |
| 6 | Last-resort delivery | 2 | reserved |
| 7 | Note-to-Self sync | 3 | reserved |
| 8 | Primary relay | 4 | reserved |
| 9 | Metadata padding | 5 | reserved |
| 10 | Registry debt cleanup | 6 | reserved |
| 11 | Additive relay services | 6 | reserved |

---

## 1. Capability framework activation (Draft)

SPT/1.0 froze descriptor label 12 (capabilities) with no codes assigned and
reserved code 1. This section activates the framework.

### 1.1 Capability codes

The following codes are assigned on descriptor label 12. Codes are never
reused; a retired code remains reserved forever.

| Code | Name | Meaning |
|---|---|---|
| 1 | `NOTE_TO_SELF_SYNC` | The relay offers the Note-to-Self sync service (§7). |
| 2 | `DEVICE_REVOCATION` | The relay enforces device revocation (§4): it accepts root-signed manifest updates, rejects routing to revoked devices, and honours the re-registration epoch tombstone. |
| 3 | `PRIMARY_RELAY` | The relay accepts and honours the primary-relay designation (§8). |

### 1.2 Advertisement rules

- A relay MUST advertise a capability code **only when the corresponding
  service is fully deployed on that relay**. Advertising a code whose
  service is absent or partial is a specification violation.
- A relay SHOULD include label 12 once it offers any service from this
  specification; an absent or empty label 12 means "no optional
  capabilities", exactly as frozen.
- Capabilities are a property of one relay and one descriptor. A relay's
  descriptor refresh MAY change the advertised set; clients MUST re-read
  capabilities on every descriptor refresh.

### 1.3 Client rules

- A client MUST ignore capability codes it does not implement (restated
  from SPT/1.0 C.6).
- A client MUST NOT use a service from §3–§8 of this specification against
  a relay that does not advertise the corresponding code. There is no
  fallback: the feature is unavailable on that relay.
- **Exception:** the additive relay services of §11 (stream resume,
  quota visibility, Retry-After) carry no capability code. Clients MAY
  probe them and MUST fall back to the 1.0 behaviour when a relay rejects
  them.
- When a previously advertised code disappears from a refreshed
  descriptor, the client MUST stop using the corresponding service and
  treat its local state for that service as dormant, not deleted.

### 1.4 Conformance vectors

Before any client consumes label 12 values, vectors MUST exist for:
(a) a descriptor carrying label 12 with codes `[1, 2, 3]`, decoded
identically by the reference implementations; (b) a descriptor carrying
unknown codes, decoded with the unknown codes ignored; (c) the frozen
descriptor vector already covers the absent-label case. These vectors are
registered in both reference repositories' testvector files and synced by
the conformance script.

---

## 2. Client upgrade and migration contract (Draft)

This section is client-behaviour normative text; it defines no wire bytes.
Its purpose is to make the 1.0 → 1.1 → Candida upgrade road deterministic
before any Boletus client code ships.

### 2.1 Vault state version

- Each client keeps an internal integer `state_version` in its local vault
  storage, starting at the value its 1.0 release wrote (clients that
  predate the field read as `state_version = 0` and migrate on first open).
- Upgrades that do not change the vault's *format* are silent and local:
  the client applies tested `v(n) → v(n+1)` migrations on open. These
  migrations never touch the network and are always reversible by the
  previous release's reader (a client MUST be able to write storage the
  immediately previous release of the same client can still read, so a
  downgrade-by-reinstall does not strand data).

### 2.2 The container is the only road

- Between different clients (web ↔ macOS) and between protocol versions
  (1.0 ↔ 1.1, 1.1 ↔ Candida), migration happens **only** through the
  SPT-012 encrypted container (§3). Clients MUST NOT read, import, or
  convert another client's or another version's raw vault storage, and
  MUST NOT grow per-client converters.
- When a client release changes the vault *format* (not just the state
  ladder), the release notes and in-app update notice say so, and existing
  installs migrate by the restore-from-backup flow of §3. This is a
  deliberate product tradeoff: one honest, tested road instead of many
  silent ones.

### 2.3 Downgrade and forward-format refusal

- A client MUST refuse to open a vault whose `state_version` is newer than
  it supports, with a clear message directing the user to update the app.
  It MUST NOT silently reinterpret or downgrade newer storage.
- A client MUST refuse to open a container whose format version is newer
  than it supports (§3), with the same clarity.

### 2.4 Update notices

How a client learns that an update exists is a product concern (app-store
or distribution channel), not a protocol one; no wire operation is defined
for it in 1.1. Clients SHOULD surface protocol-relevant updates ("this
relay now offers services your client cannot use") when a descriptor
advertises capability codes the client does not implement, phrased as an
update suggestion, never as an error.

---

## §A — 1.1 registry extensions (grows per slice; entries appear when their
section leaves *reserved*)

Nothing registered yet. Planned entries: operations 22 (`MANIFEST_UPDATE`)
and 23 (`QUOTA_GET`); status code `MANIFEST_EXPIRED`; peer labels for
last-resort disclosure and stream resume; capability codes 1–3 (§1);
SPT-012 container constants; wordlist registration.
