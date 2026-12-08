---
title: "Stillpost Protocol — SPT/1.1 Specification"
section: "Protocol specification"
---

# Stillpost Protocol — Specification 1.1

**Protocol name:** Stillpost Protocol  
**Protocol identifier:** `SPT/1` (minor version 1.1)  
**Specification series:** `SPT-001` through `SPT-018`, continued  
**Version:** 1.1  
**Status:** Draft 1.1  
**Date:** 8 December 2026

This document is the SPT/1.1 continuation specification. It is **strictly
additive** on top of the frozen SPT/1 specification ("Frozen 1.0", 8 December
2026): every wire element 1.0 defines stays exactly as frozen, the `/v1`
endpoints stay, the descriptor stays version 1, and `SPECIFICATION.md` itself
is not modified except by errata that do not change how any released value is
parsed (§30.4 of the frozen text). The authoritative normative registries for
1.1 additions live in Appendix A of this document.

---

## Abstract

Stillpost Protocol 1.1 extends the frozen SPT/1 specification with the
continuation module agreed at the 1.0 freeze: the capability framework on
descriptor label 12, the SPT-012 encrypted backup container and recovery
phrase, device revocation, manifest refresh, last-resort delivery,
Note-to-Self sync, the primary-relay designation, metadata-padding hooks, and
additive relay services (delivery-stream resume, quota visibility,
Retry-After).

Nothing in 1.1 changes how any 1.0 value is parsed. A 1.0 client
interoperates with a 1.1 relay, and a 1.1 client degrades gracefully against
a 1.0 relay: capabilities it does not recognise are ignored, operations it
does not know are refused by the relay, and every 1.1 service that old
clients cannot use falls back to the 1.0 behaviour.

This specification is wire-normative where it defines bytes and
client-behaviour normative where it says so. Each section carries its own
status (Draft, Frozen, or Reserved); no section may be implemented before it
reads Frozen and its conformance vectors exist — the §30.4 discipline of the
frozen text, applied per section.

## 1. Conventions and terminology

### 1.1 Terms

Terms follow §1.1 of the frozen text. This document adds:

- **Backup container.** The SPT-012 encrypted envelope (§4) that carries a
  vault snapshot between clients and across protocol versions.
- **Recovery phrase.** The human-readable transcription of the account-root
  seed (§4.1); the phrase and the seed are the same secret in two forms.
- **State ladder.** The per-client integer `state_version` (§3.1) that
  governs silent in-app vault migration.

### 1.2 Relationship to the frozen 1.0 text

The frozen text reserved module homes that this document completes. Nothing
in the frozen text changes meaning; the mapping is:

| Frozen section | Completed by |
|---|---|
| §13.3 (exhaustion, last-resort reserved) | §7 of this document |
| §17.2 (revocation flows deferred) | §5 of this document |
| §18 (SPT-012 marked 1.1) | §4 of this document |
| C.6 (capability codes: none assigned) | §2 and Appendix A.1 |

### 1.3 Section status

| § | Module | Status |
|---|---|---|
| 2 | Capability framework | Draft |
| 3 | Client upgrade and migration contract | Draft |
| 4 | SPT-012 backup and recovery | Draft |
| 5 | Device revocation | Reserved |
| 6 | Manifest refresh | Reserved |
| 7 | Last-resort delivery | Reserved |
| 8 | Note-to-Self sync | Reserved |
| 9 | Primary relay | Reserved |
| 10 | Metadata padding | Reserved |
| 11 | Registry debt cleanup | Reserved |
| 12 | Additive relay services | Reserved |

A section marked *Reserved* is agreed scope whose text has not been written.
It MUST NOT be implemented before it reads Draft and its conformance vectors
are registered. A section marked *Frozen* is complete: text, vectors, and
client behaviour are fixed for the 1.1 freeze.

## 2. Capability framework

SPT/1.0 froze descriptor label 12 (capabilities) with no codes assigned and
reserved code 1. This section activates the framework.

### 2.1 Capability codes

The following codes are assigned on descriptor label 12. Codes are never
reused; a retired code remains reserved forever.

| Code | Name | Meaning |
|---|---|---|
| 1 | `NOTE_TO_SELF_SYNC` | The relay offers the Note-to-Self sync service (§8). |
| 2 | `DEVICE_REVOCATION` | The relay enforces device revocation (§5): it accepts root-signed manifest updates, rejects routing to revoked devices, and honours the re-registration epoch tombstone. |
| 3 | `PRIMARY_RELAY` | The relay accepts and honours the primary-relay designation (§9). |

### 2.2 Advertisement rules

- A relay MUST advertise a capability code **only when the corresponding
  service is fully deployed on that relay**. Advertising a code whose
  service is absent or partial is a specification violation.
- A relay SHOULD include label 12 once it offers any service from this
  specification; an absent or empty label 12 means "no optional
  capabilities", exactly as frozen.
- Capabilities are a property of one relay and one descriptor. A relay's
  descriptor refresh MAY change the advertised set; clients MUST re-read
  capabilities on every descriptor refresh.

### 2.3 Client rules

- A client MUST ignore capability codes it does not implement (restated
  from frozen C.6).
- A client MUST NOT use a service from §4–§9 of this specification against
  a relay that does not advertise the corresponding code. There is no
  fallback: the feature is unavailable on that relay.
- **Exception:** the additive relay services of §12 (stream resume, quota
  visibility, Retry-After) carry no capability code. Clients MAY probe them
  and MUST fall back to the 1.0 behaviour when a relay rejects them.
- When a previously advertised code disappears from a refreshed descriptor,
  the client MUST stop using the corresponding service and treat its local
  state for that service as dormant, not deleted.

### 2.4 Conformance vectors

Registered in both reference repositories and synced by the conformance
script: (a) a descriptor carrying label 12 with codes `[1, 2, 3]`, decoded
identically by the reference implementations; (b) a descriptor carrying
unknown codes, decoded with the unknown codes carried and ignored; (c) the
frozen descriptor vector covers the absent-label case.

## 3. Client upgrade and migration contract

This section is client-behaviour normative text; it defines no wire bytes.
Its purpose is to make the 1.0 → 1.1 → Candida upgrade road deterministic
before any Boletus client code ships.

### 3.1 Vault state version

- Each client keeps an internal integer `state_version` in its local vault
  storage, starting at the value its 1.0 release wrote (clients that
  predate the field read as `state_version = 0` and migrate on first open).
- Upgrades that do not change the vault's *format* are silent and local:
  the client applies tested `v(n) → v(n+1)` migrations on open. These
  migrations never touch the network and are always reversible by the
  previous release's reader (a client MUST be able to write storage the
  immediately previous release of the same client can still read, so a
  downgrade-by-reinstall does not strand data).

### 3.2 The container is the only road

- Between different clients (web ↔ macOS) and between protocol versions
  (1.0 ↔ 1.1, 1.1 ↔ Candida), migration happens **only** through the
  SPT-012 encrypted container (§4). Clients MUST NOT read, import, or
  convert another client's or another version's raw vault storage, and
  MUST NOT grow per-client converters.
- When a client release changes the vault *format* (not just the state
  ladder), the release notes and in-app update notice say so, and existing
  installs migrate by the restore-from-backup flow of §4. This is a
  deliberate product tradeoff: one honest, tested road instead of many
  silent ones.

### 3.3 Downgrade and forward-format refusal

- A client MUST refuse to open a vault whose `state_version` is newer than
  it supports, with a clear message directing the user to update the app.
  It MUST NOT silently reinterpret or downgrade newer storage.
- A client MUST refuse to open a container whose format version is newer
  than it supports (§4.3), with the same clarity.

### 3.4 Update notices

How a client learns that an update exists is a product concern (app-store
or distribution channel), not a protocol one; no wire operation is defined
for it in 1.1. Clients SHOULD surface protocol-relevant updates ("this
relay now offers services your client cannot use") when a descriptor
advertises capability codes the client does not implement, phrased as an
update suggestion, never as an error.

## 4. SPT-012 backup and recovery

The encrypted backup container is the single migration artifact of SPT/1.1
(§3.2): user-facing backup export, device-to-device restore, and
cross-version migration (1.0 → 1.1 → Candida) all travel through it. The
same byte envelope serves all three: as a file the user exports, and as
the Note-to-Self sync payload (§8) that gives single-device users a real
recovery path.

**Honesty framing (Appendix A discipline of the frozen text).** The
container protects confidentiality of its contents against someone who
obtains the bytes but not the phrase or passphrase. It does not protect
against a compromised device while logged in, and the sync copy lives on
the relay under the account's Note-to-Self slot (ciphertext only; the
relay cannot open it).

### 4.1 Recovery phrase

- The recovery phrase is the human-readable transcription of the
  account-root ML-DSA-87 seed (32 octets, FIPS 204). The phrase and the
  seed are the same secret in two representations; the phrase is never
  stored by any client.
- **Words:** 24 words from the registered English wordlist (2048 words,
  11 bits each). 24 × 11 = 264 bits = 256 bits of entropy + 8-bit
  checksum. A shorter phrase would restore a weaker identity than the
  original account and is not permitted.
- **Checksum:** the first 8 bits of SHA-256 over the 32-octet entropy,
  folded into the bits of the last word (the BIP-39 arrangement). A single
  mistyped word is detected with probability 255/256.
- **Wordlist:** the BIP-39 English list, vendored verbatim into the
  protocol repository (`src/wordlist/bip39_english.txt`) with its license
  and credit note; implementations MUST NOT fetch a wordlist at runtime.
  Registered in Appendix A.3.
- **Parsing:** input is case-insensitive, whitespace-separated; exactly 24
  words; the checksum MUST verify before any key derivation.
- **No stretching step.** Unlike BIP-39's usual mnemonic-to-seed treatment,
  the phrase here maps one-to-one onto the root seed: the entropy IS the
  key material, so no PBKDF2 stretching step exists between phrase and
  seed.
- **Generation:** new accounts draw 256 bits from the CSPRNG at creation
  and derive the root seed from them; existing 1.0 accounts derive their
  phrase from the root seed their vault already holds, shown once with a
  confirm-by-reentry step. Both directions are the same math and MUST be
  covered by vectors.

### 4.2 Container envelope

A container is: the four ASCII octets `SPBC`, immediately followed by one
deterministic-CBOR map (the header), immediately followed by the AEAD
ciphertext of §4.4. Header and ciphertext are byte-contiguous; there is no
framing or padding between them. The envelope is byte-identical whether it
is exported as a file or stored in Note-to-Self.

### 4.3 Header

The header is a plaintext, canonical-CBOR map:

| Label | Name | Type | Meaning |
|---|---|---|---|
| 0 | `fmt` | uint | Container format version; `1` for this document |
| 1 | `profile` | uint | `1` = seed-derived, `2` = passphrase-derived (§4.4) |
| 2 | `kdf` | map | `{0: id (uint), 1: m_kib (uint, argon2id only), 2: t (argon2id only), 3: p (argon2id only)}`; id `1` = Argon2id, id `2` = HKDF-SHA-256 |
| 3 | `salt` | bytes | 16 random octets, fresh on every container write |
| 4 | `nonce` | bytes | 12 random octets, fresh on every container write |
| 5 | `aead` | uint | `1` = AES-256-GCM |
| 6 | `created` | uint | Unix seconds of the write; informational, never trusted for freshness |
| 7 | `gen` | uint | Optional; the Note-to-Self sync generation this copy belongs to (§8). Absent in file exports |

Labels 0–6 are required. Receivers MUST reject a container whose magic
differs, whose header does not decode canonically, or whose `fmt` they do
not support (§3.3: loud refusal, never reinterpretation).

### 4.4 AEAD and key derivation

- **CEK:**
  - **Profile 1 (seed-derived).** The container holds no secret beyond
    what the phrase already unlocks, so no password-hardening work is
    spent: `CEK = HKDF-SHA-256(ikm = 32-octet root seed, salt = header
    salt, info = "Stillpost SPT/1.1 container seed-profile", L = 32)`.
    The header carries `kdf = {0: 2}`. Argon2id exists to slow brute force
    against low-entropy secrets; applying it to a 256-bit seed buys
    nothing and costs seconds on every open.
  - **Profile 2 (passphrase-derived).** For exported files. The passphrase
    is a weaker, human-chosen secret and is hardened accordingly:
    `CEK = HKDF-SHA-256(ikm = Argon2id(passphrase, salt, m = 65536 KiB,
    t = 3, p = 1, L = 32), salt = header salt, info = "Stillpost SPT/1.1
    container passphrase-profile", L = 32)`. The header carries
    `kdf = {0: 1, 1: 65536, 2: 3, 3: 1}`. The passphrase profile MUST NOT
    be represented as equivalent in strength to the phrase (the frozen
    text's recovery-secret clause); clients say "backup passphrase", never
    "recovery phrase", for it.
- **Sealing:** `ciphertext = AES-256-GCM(CEK, nonce, plaintext of §4.5,
  aad = "SPBC" ‖ encoded header)`. The magic and the full header are bound
  as associated data; any header tampering fails the tag.
- A receiver MUST reject an Argon2id header whose declared parameters fall
  below the profile floors: a container that under-derives its key was not
  built by a conforming implementation.
- Decryption failure is reported as "wrong passphrase" or "wrong account"
  per profile, with no distinction between a corrupted and a wrong-key
  container.

### 4.5 Plaintext payload

One canonical-CBOR map. **Keys are text throughout** (this is a
client-side document, not a wire registry); **byte-shaped values
(account IDs, root SPKIs, server IDs) are lowercase-hex text**; booleans
are uint `0`/`1`, the wire's own convention:

| Key | Type | Meaning |
|---|---|---|
| `state_version` | uint | The §3.1 ladder value this snapshot represents |
| `account` | map | `{account_id (hex, 48 octets), root_spki (hex, 44), manifest_epoch (uint, optional)}`. The root seed is NOT in the container — the phrase is its carrier |
| `contacts` | array | One map per contact: `{account_id (hex, 48), root_spki (hex, 44), addresses (map: relay host text → username text), nickname (text, optional), verified (uint 0/1, optional, default 0), blocked (uint 0/1, optional, default 0)}` |
| `settings` | map | Text keys → text or uint values. Keys are namespaced; receivers MUST ignore keys they do not know |
| `conversations_meta` | array | `{address (text), kind (uint: 1 peer, 2 group), ttl (uint, optional), pinned (uint 0/1, optional), last_read (uint, optional)}` — minimal metadata only |
| `groups` | array | Group **metadata** for re-joining: `{group_id (hex, 48), name (text), created_at (uint), members (array of {account_id (hex, 48), host (text), username (text), role (uint)})}` |
| `sync_state` | array, optional | One map per relay: `{server_id (hex, 16), generation (uint), last_upload (uint)}` (§8 bookkeeping) |

Keys `state_version` through `groups` are required; `sync_state` is
optional.

### 4.6 Restore semantics

- A restore reconstructs the local vault from the container and then
  behaves like a **new device of the existing account**: it generates its
  own long-term device keypairs, prekey pool, and last-resort key (§7);
  nothing per-device crosses the container. Prekey secrets and group
  chain keys are never in the container.
- Because the phrase yields the root seed, the restoring device holds
  account-root authority: it may sign its own manifest update (§5) and
  re-register on a relay that lost the account, subject to the epoch
  tombstone (§5).
- Group chain keys do not survive restore. The restored device joins
  group cryptography through the group protocol's own flow for new
  devices of an existing member; the container carries enough metadata
  (§4.5, `groups`) for the client to show and re-enter its groups. The
  group-device re-keying flow is specified with the group slices and is a
  **known open item** for Slices 2 and 3.
- A restore MUST NOT silently merge into an existing non-empty vault: the
  client asks (replace / merge-and-keep-mine / cancel), and says plainly
  what each does.

### 4.7 Size budget

- The container MUST be ≤ 512 KiB total (the Note-to-Self `SYNC_PUT` cap;
  file exports use the same bound). A builder that cannot fit the payload
  MUST refuse with a clear error naming what does not fit; it MUST NOT
  silently trim contacts or settings.
- Excluded by design: message history, attachment content, per-device
  prekey secrets, group chain keys, call state.

### 4.8 Conformance vectors

Registered in both reference repositories and synced by the conformance
script:

1. **Phrase round-trip:** a fixed 32-octet entropy → the exact 24-word
   phrase → back to the identical seed; the fixture phrase for entropy
   `0xAB`-repeated-32 is a pinned constant carried identically on both
   sides; plus a checksum-failure negative.
2. **Container KAT:** fixed salt, nonce, and key inputs → byte-identical
   envelope bytes in both implementations (profile 1 and profile 2).
3. **Restore decode:** the KAT containers decode to the recorded payload
   values in both implementations.
4. **Negatives:** wrong seed, wrong passphrase, tampered header byte
   (AAD failure), truncated ciphertext.

## 5. Device revocation

Reserved for Slice 2. Agreed design (recorded in the discussion ledger): a
new operation `MANIFEST_UPDATE` (op 22) carrying the complete root-signed
manifest; relay-side epoch tombstone surviving account deletion; queued
letters to a revoked device are dropped; pull-based contact propagation.

## 6. Manifest refresh

Reserved for Slice 2. Agreed design: refresh rides `MANIFEST_UPDATE`
(epoch+1, no status changes); the relay accepts refresh regardless of the
current manifest's expiry; a new status `MANIFEST_EXPIRED` gates everything
else on a lapsed manifest; clients refresh at <50% remaining validity or
≥24 h before expiry; the frozen "7 d RECOMMENDED" value is untouched.

## 7. Last-resort delivery

Reserved for Slice 2. Agreed design: a separate flagged reusable ML-KEM-1024
prekey per device, relay-gated to pool-empty only, rate-capped per target,
disclosed by an additive peer label, rotated at 24 h or 100 reuses; the
frozen no-static-fallback rule is amended in this document's text to name
the flagged rotating prekey as the sole disclosed exception.

## 8. Note-to-Self sync

Reserved for Slice 3. Agreed scope: `SYNC_PUT`/`SYNC_GET`, 16 generations,
512 KiB, capability code 1; the SPT-012 container is stored in the
account's own slot (§4).

## 9. Primary relay

Reserved for Slice 4. Capability code 3.

## 10. Metadata padding

Reserved for Slice 5. Agreed design: letter-body padding inside the CMS
encryption and last-chunk padding for attachments, one published bucket
ladder (~1.4× steps), always-on with no user toggle; timing and cover
traffic explicitly out of 1.1.

## 11. Registry debt cleanup

Reserved for Slice 6. Retired codes formally marked; capability framework
registration completed.

## 12. Additive relay services

Reserved for Slice 6. Agreed design: stream resume tokens (stateless HMAC,
10-minute TTL, degrade-never-error), op 23 `QUOTA_GET` (`{0: used_bytes,
1: quota_bytes}`), and the optional `retry_after_seconds` field on
`RATE_LIMITED` (client-clamped to ≤ 300 s). No capability codes; clients
probe and fall back.

## Appendix A — Normative registries (SPT/1.1 additions)

Frozen values live here when their section freezes; Draft entries carry the
status of their section.

### A.1 Capability codes (descriptor label 12)

| Code | Name | Status |
|---|---|---|
| 1 | `NOTE_TO_SELF_SYNC` | Reserved in frozen C.6; assigned by §2 (Draft) |
| 2 | `DEVICE_REVOCATION` | Draft |
| 3 | `PRIMARY_RELAY` | Draft |
| ≥4 | (unassigned) | — |

### A.2 Backup container constants (§4)

| Constant | Value |
|---|---|
| Magic | `SPBC` (4 ASCII octets) |
| Container format version | 1 |
| Key profiles | 1 = seed-derived, 2 = passphrase-derived |
| KDF identifiers | 1 = Argon2id, 2 = HKDF-SHA-256 |
| AEAD identifier | 1 = AES-256-GCM |
| Salt length | 16 octets |
| Nonce length | 12 octets |
| Argon2id parameters (passphrase profile) | m = 65536 KiB, t = 3, p = 1, output 32 octets |
| Phrase words | 24 (256-bit entropy + 8-bit checksum) |
| Size cap | 512 KiB |

### A.3 Recovery-phrase wordlist (§4.1)

- List: BIP-39 English, 2048 words, vendored at
  `src/wordlist/bip39_english.txt` in the protocol repository (MIT per the
  BIP 39 document; credit the Bitcoin BIP-39 authors).
- Fixture phrase for entropy `0xAB`-repeated-32 (pinned conformance
  constant, both implementations): `produce front turtle firm rival still
  push install produce front turtle firm rival still push install produce
  front turtle firm rival still push infant`.

### A.4 Reserved registries

Operations (22 `MANIFEST_UPDATE`, 23 `QUOTA_GET`), status code
`MANIFEST_EXPIRED`, the last-resort disclosure label, the last-resort
prekey-record flag, and the stream-resume labels register here as their
sections freeze. Codes are never reused.
