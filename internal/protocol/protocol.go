// Package protocol defines the SPT/1 decrypted-payload label registries and
// schemas for the first operational profile: control operations, directory
// bundles, prekey records, manifests, server descriptors, peer message
// payloads, and federation operations.
//
// This file is the single source of truth for the draft registries required
// by specification §29. The outer SPT envelope labels are fixed in
// specification §9 and implemented by package envelope; everything below is
// the inner (CMS-protected) payload profile.
//
// Extension framework (specification §30): operation codes and content
// types 1..63 are base profile values; 64 upward are extension-registry
// assignments. Unknown operations are answered with
// StatusUnsupportedOperation. Inner payloads are tolerant-decoded within a
// known operation or content type; the outer envelope stays strict.
//
// Registry summary (all maps: integer labels, deterministic CBOR):
//
//	Control request/response envelope: {0: op|status, 1: body}
//	REGISTER body:  {0: username?, 1: root SPKI, 2: device id, 3: signing SPKI,
//	                 4: encryption SPKI, 5: manifest COSE, 8: prekey COSE array}
//	                 (labels 6, 7 are reserved; they carried the retired
//	                 WebAuthn attestation and client data, §8)
//	REGISTER response: {0: username, 1: account id, 2: descriptor COSE}
//	LOOKUP body: {0: username or federated address user@host}
//	LOOKUP response: {0: account id, 1: root SPKI, 2: manifest COSE,
//	                  3: devices array, 4: server id, 5: created, 6: expires,
//	                  7: server descriptor COSE}
//	 device entry: {0: device id, 1: signing SPKI, 2: encryption SPKI,
//	                3: prekey id?, 4: prekey SPKI?}
//	PREKEY record payload (COSE_Sign1, device-signed): {0: account id,
//	                 1: device id, 2: prekey id, 3: SPKI, 4: created, 5: expires}
//	PREKEY_UPLOAD body: {0: COSE record array}
//	SEND body:    {0: peer COSE envelope array}
//	SEND response: {0: array of {0: message id, 1: status}}
//	FETCH body:   {0: max?}
//	FETCH response: {0: queued COSE envelope array}
//	ACK body:     {0: message id array}
//	ACK response: {0: deleted count}
//	HANDLE_CHECK body: {0: encryption SPKI (required when unregistered),
//	                    1: wanted handle}
//	HANDLE_CHECK response: empty map (handle free)
//	PUSH_REGISTER body (§20): {0: push subscription JSON} (absent = remove)
//	PAIRING_OPEN body (§17.1): {0: beacon key, 1: sealed beacon blob}
//	PAIRING_READ body: {0: encryption SPKI? (unregistered), 1: beacon key}
//	PAIRING_READ response: {0: beacon?, 1: request?, 2: response?}
//	PAIRING_WRITE body: {0: encryption SPKI, 1: beacon key, 2: sealed
//	                     request blob}
//	PAIRING_RESPOND body: {0: beacon key, 1: sealed response blob}
//	DEVICE_ADD body (§5.7): {0: manifest COSE, 1: signing SPKI,
//	                         2: encryption SPKI, 3: prekey COSE array?}
//	PEER message payload (inside recipient-encrypted CMS):
//	              {0: conversation id, 1: content type, 2: created,
//	               3: text?, 4: attachment manifest?, 5: reply to?}
//	Federation control payload: {0: op, 1: origin base URL, 2: body}
//	FED_LOOKUP body: {0: username}
//	FED_DELIVER body: {0: sender bundle, 1: peer COSE envelope}
//	 sender bundle: {0: account id, 1: root SPKI, 2: manifest COSE,
//	                 3: device id, 4: signing SPKI}
//	Manifest (COSE_Sign1, account-root-signed): {0: version, 1: account id,
//	                 2: device id, 3: signing fingerprint, 4: encryption
//	                 fingerprint, 5: created, 6: epoch, 7: status,
//	                 8: valid from, 9: valid until, 10: label?}
//	Descriptor (COSE_Sign1, server-root-signed): {0: version, 1: server id,
//	                 2: root SPKI, 3: service signing SPKI, 4: service
//	                 encryption SPKI, 5: sequence, 6: issued, 7: expires,
//	                 8: base URL, 9: extension id array, 10: profile
//	                 policy?, 11: VAPID public key? (§20)}
package protocol

import (
	"errors"
	"fmt"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cryptox"
)

// Control operations. 1..63 are base profile; 64 upward are extension
// registry assignments (specification §30.1).
const (
	OpRegister     uint64 = 1
	OpLookup       uint64 = 2
	OpPrekeyUpload uint64 = 3
	OpSend         uint64 = 4
	OpFetch        uint64 = 5
	OpAck          uint64 = 6
	OpHandleCheck  uint64 = 7 // handle availability probe (formerly AUTH_CHALLENGE)
	// 8 is retired: it was the passkey assertion operation, which no longer
	// exists (§8). Codes are never reused, so 8 stays reserved.
	OpSubscribe      uint64 = 11 // stream only (§15.5)
	OpTransferPut    uint64 = 12 // attachment chunk upload (§14.5)
	OpTransferGet    uint64 = 13 // attachment chunk download
	OpICEServers     uint64 = 14 // STUN/TURN for calls (§16.7)
	OpPushRegister   uint64 = 15 // web-push subscription for this device (§20)
	OpPairingOpen    uint64 = 16 // publish a pairing beacon (§17.1)
	OpPairingRead    uint64 = 17 // read a beacon and any pending blobs (§17.1)
	OpPairingWrite   uint64 = 18 // deposit a pairing request blob (§17.1)
	OpDeviceAdd      uint64 = 19 // root-signed device add/revoke (§5.7)
	OpPairingRespond uint64 = 20 // deposit a pairing response blob (§17.1)
	OpAccountDelete  uint64 = 21 // authenticated: erase the account from this relay
	// OpManifestUpdate (SPT/1.1 §5.1): publishes the complete root-signed
	// manifest set (one manifest per device, same epoch); revocation and
	// refresh ride it.
	OpManifestUpdate uint64 = 22
	// OpSyncPut (SPT/1.1 §8.2): stores one generation of the account's
	// Note-to-Self slot (the backup container lives there).
	OpSyncPut uint64 = 23
	// OpSyncGet (SPT/1.1 §8.3): fetches one generation of the slot.
	OpSyncGet uint64 = 24
	// OpQuotaGet (SPT/1.1 §12.2): reports the account's transfer-storage
	// usage and quota.
	OpQuotaGet uint64 = 25

	// ExtensionBase is the first operation code available to registered
	// control extensions.
	ExtensionBase uint64 = 64
)

// Note on relay addressing (specification §4.5, §19): addresses are
// Matrix-style `username@relay-host`. The LOOKUP body therefore accepts a
// bare username (own relay) or a full address whose host names the serving
// relay; an address naming any other relay is rejected with
// StatusServerMismatch, because sending to a relay's users requires an
// account on that relay (§19.2). The FEDERATION_CONTROL envelope class
// remains reserved for future registered extensions and defines no
// operations in this profile.

// Peer message content types (specification §12.1). 1..63 base, 64 upward
// extension-registry assignments.
const (
	PeerContentText       uint64 = 1
	PeerContentAttachment uint64 = 2

	PeerContentTyping   uint64 = 6  // ephemeral typing notice, never stored
	PeerContentRead     uint64 = 7  // read receipt: {0: highest read message id}
	PeerContentEdit     uint64 = 8  // edit: {0: message id, 1: text}, author only
	PeerContentRetract  uint64 = 9  // retract: {0: message id}, author only
	PeerContentReaction uint64 = 10 // reaction: {0: id, 1: emoji, 2: add/remove}
	PeerContentPack     uint64 = 11 // pack share: {0: name, 1: items}

	PeerContentExtensionBase uint64 = 64
)

// Response statuses, aligned with the specification §23 error model.
const (
	StatusOK                    uint64 = 0
	StatusInvalidEnvelope       uint64 = 1
	StatusInvalidSignature      uint64 = 2
	StatusInvalidCertificate    uint64 = 3
	StatusUntrustedServer       uint64 = 4
	StatusUntrustedContact      uint64 = 5
	StatusReplayDetected        uint64 = 6
	StatusMessageExpired        uint64 = 7
	StatusPrekeysExhausted      uint64 = 8
	StatusPrekeyAlreadyReserved uint64 = 9
	StatusDeviceRevoked         uint64 = 10
	StatusAccountNotFound       uint64 = 11
	// 12 is retired: it was PASSKEY_INVALID. Codes are never reused.
	StatusAuthorizationFailed  uint64 = 13
	StatusAttachmentInvalid    uint64 = 14
	StatusAttachmentExpired    uint64 = 15
	StatusServerMismatch       uint64 = 16
	StatusUnsupportedVersion   uint64 = 17
	StatusUnsupportedOperation uint64 = 18
	StatusRateLimited          uint64 = 19
	StatusInternalError        uint64 = 20
	StatusUsernameUnavailable  uint64 = 21
	StatusProfileRejected      uint64 = 22
	StatusQueueFull            uint64 = 23
	StatusTransferIncomplete   uint64 = 24
	StatusTransferQuota        uint64 = 25
	StatusTransferNotFound     uint64 = 26
	StatusPairingNotFound      uint64 = 27 // no live pairing beacon for this key (§17.1)
	// StatusManifestExpired (SPT/1.1 §6.2): the account's manifest has
	// lapsed; only MANIFEST_UPDATE (and LOOKUP) are accepted.
	StatusManifestExpired uint64 = 28
	// StatusSyncConflict (SPT/1.1 §8.2): a sync write at or below the
	// current generation whose bytes differ from it.
	StatusSyncConflict uint64 = 29
	// StatusSyncNotFound (SPT/1.1 §8.3): empty slot or a requested
	// generation outside the retained window.
	StatusSyncNotFound uint64 = 30
)

// StatusName maps a status to its specification name.
func StatusName(s uint64) string {
	switch s {
	case StatusOK:
		return "OK"
	case StatusInvalidEnvelope:
		return "INVALID_ENVELOPE"
	case StatusInvalidSignature:
		return "INVALID_SIGNATURE"
	case StatusInvalidCertificate:
		return "INVALID_CERTIFICATE"
	case StatusUntrustedServer:
		return "UNTRUSTED_SERVER"
	case StatusUntrustedContact:
		return "UNTRUSTED_CONTACT"
	case StatusReplayDetected:
		return "REPLAY_DETECTED"
	case StatusMessageExpired:
		return "MESSAGE_EXPIRED"
	case StatusPrekeysExhausted:
		return "PREKEYS_EXHAUSTED"
	case StatusPrekeyAlreadyReserved:
		return "PREKEY_ALREADY_RESERVED"
	case StatusDeviceRevoked:
		return "DEVICE_REVOKED"
	case StatusAccountNotFound:
		return "ACCOUNT_NOT_FOUND"
	case StatusAuthorizationFailed:
		return "AUTHORIZATION_FAILED"
	case StatusAttachmentInvalid:
		return "ATTACHMENT_INVALID"
	case StatusAttachmentExpired:
		return "ATTACHMENT_EXPIRED"
	case StatusServerMismatch:
		return "SERVER_MISMATCH"
	case StatusUnsupportedVersion:
		return "UNSUPPORTED_VERSION"
	case StatusUnsupportedOperation:
		return "UNSUPPORTED_OPERATION"
	case StatusTransferIncomplete:
		return "TRANSFER_INCOMPLETE"
	case StatusTransferQuota:
		return "TRANSFER_QUOTA"
	case StatusTransferNotFound:
		return "TRANSFER_NOT_FOUND"
	case StatusPairingNotFound:
		return "PAIRING_NOT_FOUND"
	case StatusManifestExpired:
		return "MANIFEST_EXPIRED"
	case StatusSyncConflict:
		return "SYNC_CONFLICT"
	case StatusSyncNotFound:
		return "SYNC_NOT_FOUND"
	case StatusQueueFull:
		return "QUEUE_FULL"
	case StatusProfileRejected:
		return "PROFILE_REJECTED"
	case StatusUsernameUnavailable:
		return "USERNAME_UNAVAILABLE"
	case StatusRateLimited:
		return "RATE_LIMITED"
	case StatusInternalError:
		return "INTERNAL_ERROR"
	}
	return "UNKNOWN_STATUS"
}

// Device statuses for manifests (specification §5.7).
const (
	DeviceStatusActive  uint64 = 0
	DeviceStatusRevoked uint64 = 1
	DeviceStatusExpired uint64 = 2
)

// ---------------------------------------------------------------------------
// Control payload wrapper
// ---------------------------------------------------------------------------

// EncodeControl builds a control request or response payload:
// {0: opOrStatus, 1: body}. body may be nil for an empty map.
func EncodeControl(opOrStatus uint64, body *cbor.Map) ([]byte, error) {
	if body == nil {
		body = cbor.NewMap()
	}
	return cbor.Encode(cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: opOrStatus},
		cbor.KV{Key: uint64(1), Val: body},
	))
}

// ParseControl decodes a control payload into its operation/status code and
// body map.
func ParseControl(payload []byte) (code uint64, body *cbor.Map, err error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return 0, nil, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return 0, nil, err
	}
	cv, ok := m.GetUint(0)
	if !ok {
		return 0, nil, errors.New("protocol: control payload missing code")
	}
	if code, err = cbor.AsUint(cv); err != nil {
		return 0, nil, errors.New("protocol: control code must be unsigned")
	}
	bv, ok := m.GetUint(1)
	if !ok {
		return 0, nil, errors.New("protocol: control payload missing body")
	}
	if body, err = cbor.AsMap(bv); err != nil {
		return 0, nil, err
	}
	return code, body, nil
}

// Federation control payload removed: the FEDERATION_CONTROL class is
// reserved (§30) and defines no base-profile operations.

// ---------------------------------------------------------------------------
// REGISTER
// ---------------------------------------------------------------------------

// RegisterRequest is the CMS-protected body of a registration control
// request. Username may be empty, in which case the server allocates one.
type RegisterRequest struct {
	Username       string
	RootSPKI       []byte
	DeviceID       []byte
	SigningSPKI    []byte
	EncryptionSPKI []byte
	ManifestCOSE   []byte
	Prekeys        [][]byte
}

// EncodeRegister serialises a registration body.
func EncodeRegister(r *RegisterRequest) (*cbor.Map, error) {
	if len(r.RootSPKI) == 0 || len(r.DeviceID) != 16 || len(r.SigningSPKI) == 0 ||
		len(r.EncryptionSPKI) == 0 || len(r.ManifestCOSE) == 0 {
		return nil, errors.New("protocol: register body missing required fields")
	}
	prekeys := make([]any, 0, len(r.Prekeys))
	for _, p := range r.Prekeys {
		prekeys = append(prekeys, p)
	}
	return cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: r.Username},
		cbor.KV{Key: uint64(1), Val: r.RootSPKI},
		cbor.KV{Key: uint64(2), Val: r.DeviceID},
		cbor.KV{Key: uint64(3), Val: r.SigningSPKI},
		cbor.KV{Key: uint64(4), Val: r.EncryptionSPKI},
		cbor.KV{Key: uint64(5), Val: r.ManifestCOSE},
		cbor.KV{Key: uint64(8), Val: prekeys},
	), nil
}

// ParseRegister strictly decodes a registration body. Labels 6 and 7 are
// reserved (they carried the retired WebAuthn attestation and client data).
func ParseRegister(m *cbor.Map) (*RegisterRequest, error) {
	get := func(label uint64) ([]byte, error) {
		v, ok := m.GetUint(label)
		if !ok {
			return nil, fmt.Errorf("protocol: register body missing label %d", label)
		}
		return cbor.AsBytes(v)
	}
	r := &RegisterRequest{}
	if v, ok := m.GetUint(0); ok {
		u, err := cbor.AsText(v)
		if err != nil {
			return nil, err
		}
		if len(u) > 64 {
			return nil, errors.New("protocol: username too long")
		}
		r.Username = u
	}
	for label, dst := range map[uint64]*[]byte{
		1: &r.RootSPKI, 2: &r.DeviceID, 3: &r.SigningSPKI, 4: &r.EncryptionSPKI,
		5: &r.ManifestCOSE,
	} {
		b, err := get(label)
		if err != nil {
			return nil, err
		}
		*dst = b
	}
	if len(r.DeviceID) != 16 {
		return nil, errors.New("protocol: device id must be 16 octets")
	}
	if v, ok := m.GetUint(8); ok {
		arr, err := cbor.AsArray(v)
		if err != nil {
			return nil, err
		}
		for _, e := range arr {
			b, err := cbor.AsBytes(e)
			if err != nil {
				return nil, errors.New("protocol: prekey array must contain byte strings")
			}
			r.Prekeys = append(r.Prekeys, b)
		}
	}
	return r, nil
}

// EncodeRegisterResponse builds the registration success body.
func EncodeRegisterResponse(username string, accountID, descriptorCOSE []byte) (*cbor.Map, error) {
	return cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: username},
		cbor.KV{Key: uint64(1), Val: accountID},
		cbor.KV{Key: uint64(2), Val: descriptorCOSE},
	), nil
}

// ParseRegisterResponse decodes a registration success body.
func ParseRegisterResponse(m *cbor.Map) (username string, accountID, descriptorCOSE []byte, err error) {
	v, ok := m.GetUint(0)
	if !ok {
		return "", nil, nil, errors.New("protocol: register response missing username")
	}
	if username, err = cbor.AsText(v); err != nil {
		return
	}
	if v, ok = m.GetUint(1); !ok {
		return "", nil, nil, errors.New("protocol: register response missing account id")
	}
	if accountID, err = cbor.AsBytes(v); err != nil {
		return
	}
	if v, ok = m.GetUint(2); !ok {
		return "", nil, nil, errors.New("protocol: register response missing descriptor")
	}
	descriptorCOSE, err = cbor.AsBytes(v)
	return
}

// ---------------------------------------------------------------------------
// LOOKUP
// ---------------------------------------------------------------------------

// EncodeLookup builds a directory-lookup body. The username may be a local
// opaque username or a federated address of the form user@host
// (specification §4.5).
func EncodeLookup(username string) (*cbor.Map, error) {
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: username}), nil
}

// ParseLookup decodes a lookup body.
func ParseLookup(m *cbor.Map) (string, error) {
	v, ok := m.GetUint(0)
	if !ok {
		return "", errors.New("protocol: lookup body missing username")
	}
	return cbor.AsText(v)
}

// ContactEntry is one device entry in a directory bundle. Prekey fields are
// present only when the server reserved a one-time prekey for that device.
type ContactEntry struct {
	DeviceID       []byte
	SigningSPKI    []byte
	EncryptionSPKI []byte
	PrekeyID       []byte
	PrekeySPKI     []byte
	// ManifestCOSE (device entry label 5) is this device's own
	// account-root-signed manifest. Accounts with a single device carry
	// the account manifest there; the account-level label 2 remains the
	// first device's manifest for compatibility.
	ManifestCOSE []byte
	// LastResort (device-entry label 6, SPT/1.1 §7.1): the prekey handed
	// out with this entry is the device's flagged reusable last-resort
	// key; the sender marks the letter with peer label 12.
	LastResort bool
}

// EncodeLookupResponse builds a contact bundle. manifestCOSE is the
// account-root-signed device manifest; entries carry per-device prekeys;
// descriptorCOSE is the recipient home server's signed descriptor so the
// requesting client can pin the remote root (specification §6.1).
func EncodeLookupResponse(accountID, rootSPKI, manifestCOSE, serverID, descriptorCOSE []byte,
	entries []*ContactEntry, createdAt, expiresAt uint64, profileCOSE []byte) (*cbor.Map, error) {
	devs := make([]any, 0, len(entries))
	for _, c := range entries {
		pairs := []cbor.KV{
			{Key: uint64(0), Val: c.DeviceID},
			{Key: uint64(1), Val: c.SigningSPKI},
			{Key: uint64(2), Val: c.EncryptionSPKI},
		}
		if c.PrekeyID != nil {
			pairs = append(pairs,
				cbor.KV{Key: uint64(3), Val: c.PrekeyID},
				cbor.KV{Key: uint64(4), Val: c.PrekeySPKI},
			)
		}
		if c.ManifestCOSE != nil {
			pairs = append(pairs, cbor.KV{Key: uint64(5), Val: c.ManifestCOSE})
		}
		if c.LastResort {
			pairs = append(pairs, cbor.KV{Key: uint64(6), Val: uint64(1)})
		}
		devs = append(devs, cbor.NewMap(pairs...))
	}
	pairs := []cbor.KV{
		{Key: uint64(0), Val: accountID},
		{Key: uint64(1), Val: rootSPKI},
		{Key: uint64(2), Val: manifestCOSE},
		{Key: uint64(3), Val: devs},
		{Key: uint64(4), Val: serverID},
		{Key: uint64(5), Val: createdAt},
		{Key: uint64(6), Val: expiresAt},
		{Key: uint64(7), Val: descriptorCOSE},
	}
	if profileCOSE != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(8), Val: profileCOSE})
	}
	return cbor.NewMap(pairs...), nil
}

// ParseLookupResponse decodes a contact bundle.
func ParseLookupResponse(m *cbor.Map) (accountID, rootSPKI, manifestCOSE, serverID, descriptorCOSE []byte,
	entries []*ContactEntry, createdAt, expiresAt uint64, err error) {
	grab := func(l uint64) ([]byte, error) {
		v, ok := m.GetUint(l)
		if !ok {
			return nil, fmt.Errorf("protocol: lookup response missing label %d", l)
		}
		return cbor.AsBytes(v)
	}
	if accountID, err = grab(0); err != nil {
		return
	}
	if rootSPKI, err = grab(1); err != nil {
		return
	}
	if manifestCOSE, err = grab(2); err != nil {
		return
	}
	if serverID, err = grab(4); err != nil {
		return
	}
	if descriptorCOSE, err = grab(7); err != nil {
		return
	}
	var v any
	var ok bool
	if v, ok = m.GetUint(3); !ok {
		err = errors.New("protocol: lookup response missing devices")
		return
	}
	var arr []any
	if arr, err = cbor.AsArray(v); err != nil {
		return
	}
	for _, e := range arr {
		var em *cbor.Map
		if em, err = cbor.AsMap(e); err != nil {
			return
		}
		c := &ContactEntry{}
		if c.DeviceID, err = emGetBytes(em, 0); err != nil {
			return
		}
		if c.SigningSPKI, err = emGetBytes(em, 1); err != nil {
			return
		}
		if c.EncryptionSPKI, err = emGetBytes(em, 2); err != nil {
			return
		}
		if pv, pok := em.GetUint(3); pok {
			if c.PrekeyID, err = cbor.AsBytes(pv); err != nil {
				return
			}
		}
		if pv, pok := em.GetUint(4); pok {
			if c.PrekeySPKI, err = cbor.AsBytes(pv); err != nil {
				return
			}
		}
		if pv, pok := em.GetUint(5); pok {
			if c.ManifestCOSE, err = cbor.AsBytes(pv); err != nil {
				return
			}
		}
		if pv, pok := em.GetUint(6); pok {
			u, uerr := cbor.AsUint(pv)
			if uerr != nil {
				err = uerr
				return
			}
			c.LastResort = u == 1
		}
		entries = append(entries, c)
	}
	if createdAt, err = emGetUint(m, 5); err != nil {
		return
	}
	if expiresAt, err = emGetUint(m, 6); err != nil {
		return
	}
	return
}

func emGetBytes(m *cbor.Map, label uint64) ([]byte, error) {
	v, ok := m.GetUint(label)
	if !ok {
		return nil, fmt.Errorf("protocol: missing label %d", label)
	}
	return cbor.AsBytes(v)
}

func emGetUint(m *cbor.Map, label uint64) (uint64, error) {
	v, ok := m.GetUint(label)
	if !ok {
		return 0, fmt.Errorf("protocol: missing label %d", label)
	}
	return cbor.AsUint(v)
}

// ---------------------------------------------------------------------------
// Prekeys
// ---------------------------------------------------------------------------

// PrekeyRecord is the device-signed payload of a one-time prekey
// (specification §13.1: account ID, device ID, prekey ID, ML-KEM public key,
// creation and expiry, signed by the device signing key).
type PrekeyRecord struct {
	AccountID []byte
	DeviceID  []byte
	PrekeyID  []byte
	SPKI      []byte
	CreatedAt uint64
	ExpiresAt uint64
	// LastResort (label 6, SPT/1.1 §7.1): 1 = the flagged reusable
	// last-resort prekey; 0/absent = an ordinary one-time prekey.
	LastResort uint64
}

// EncodePrekeyRecord serialises a prekey record payload.
func EncodePrekeyRecord(p *PrekeyRecord) ([]byte, error) {
	if len(p.PrekeyID) != 16 {
		return nil, errors.New("protocol: prekey id must be 16 octets")
	}
	pairs := []cbor.KV{
		{Key: uint64(0), Val: p.AccountID},
		{Key: uint64(1), Val: p.DeviceID},
		{Key: uint64(2), Val: p.PrekeyID},
		{Key: uint64(3), Val: p.SPKI},
		{Key: uint64(4), Val: p.CreatedAt},
		{Key: uint64(5), Val: p.ExpiresAt},
	}
	// Label 6 is absent on ordinary prekeys, so 1.0 bytes are unchanged
	// (SPT/1.1 §7.1).
	if p.LastResort == 1 {
		pairs = append(pairs, cbor.KV{Key: uint64(6), Val: uint64(1)})
	}
	return cbor.Encode(cbor.NewMap(pairs...))
}

// ParsePrekeyRecord decodes a prekey record payload.
func ParsePrekeyRecord(payload []byte) (*PrekeyRecord, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, err
	}
	p := &PrekeyRecord{}
	if p.AccountID, err = emGetBytes(m, 0); err != nil {
		return nil, err
	}
	if len(p.AccountID) != cryptox.FingerprintSize {
		return nil, errors.New("protocol: prekey account id must be 48 octets")
	}
	if p.DeviceID, err = emGetBytes(m, 1); err != nil {
		return nil, err
	}
	if len(p.DeviceID) != 16 {
		return nil, errors.New("protocol: prekey device id must be 16 octets")
	}
	if p.PrekeyID, err = emGetBytes(m, 2); err != nil {
		return nil, err
	}
	if len(p.PrekeyID) != 16 {
		return nil, errors.New("protocol: prekey id must be 16 octets")
	}
	if p.SPKI, err = emGetBytes(m, 3); err != nil {
		return nil, err
	}
	if p.CreatedAt, err = emGetUint(m, 4); err != nil {
		return nil, err
	}
	if p.ExpiresAt, err = emGetUint(m, 5); err != nil {
		return nil, err
	}
	if pv, pok := m.GetUint(6); pok {
		if u, err := cbor.AsUint(pv); err != nil {
			return nil, err
		} else {
			p.LastResort = u
		}
	}
	return p, nil
}

// EncodePrekeyUpload builds a prekey-upload body.
func EncodePrekeyUpload(records [][]byte) (*cbor.Map, error) {
	arr := make([]any, 0, len(records))
	for _, r := range records {
		arr = append(arr, r)
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: arr}), nil
}

// ParsePrekeyUpload decodes a prekey-upload body.
func ParsePrekeyUpload(m *cbor.Map) ([][]byte, error) {
	v, ok := m.GetUint(0)
	if !ok {
		return nil, errors.New("protocol: prekey upload missing records")
	}
	arr, err := cbor.AsArray(v)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, e := range arr {
		b, err := cbor.AsBytes(e)
		if err != nil {
			return nil, errors.New("protocol: prekey records must be byte strings")
		}
		out = append(out, b)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// SEND / FETCH / ACK
// ---------------------------------------------------------------------------

// EncodeSend builds a send body carrying fully formed peer SPT envelopes.
func EncodeSend(peerEnvelopes [][]byte) (*cbor.Map, error) {
	arr := make([]any, 0, len(peerEnvelopes))
	for _, e := range peerEnvelopes {
		arr = append(arr, e)
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: arr}), nil
}

// ParseSend decodes a send body.
func ParseSend(m *cbor.Map) ([][]byte, error) {
	v, ok := m.GetUint(0)
	if !ok {
		return nil, errors.New("protocol: send body missing envelopes")
	}
	arr, err := cbor.AsArray(v)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, e := range arr {
		b, err := cbor.AsBytes(e)
		if err != nil {
			return nil, errors.New("protocol: peer envelopes must be byte strings")
		}
		out = append(out, b)
	}
	return out, nil
}

// SendResult is the per-envelope outcome of a send operation, shared by the
// local send response and the federation deliver response.
type SendResult struct {
	MessageID []byte
	Status    uint64
}

// EncodeSendResponse builds the send response body.
func EncodeSendResponse(results []*SendResult) (*cbor.Map, error) {
	arr := make([]any, 0, len(results))
	for _, r := range results {
		arr = append(arr, cbor.NewMap(
			cbor.KV{Key: uint64(0), Val: r.MessageID},
			cbor.KV{Key: uint64(1), Val: r.Status},
		))
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: arr}), nil
}

// ParseSendResponse decodes a send or federation-deliver response body.
func ParseSendResponse(m *cbor.Map) ([]*SendResult, error) {
	v, ok := m.GetUint(0)
	if !ok {
		return nil, errors.New("protocol: send response missing results")
	}
	arr, err := cbor.AsArray(v)
	if err != nil {
		return nil, err
	}
	var out []*SendResult
	for _, e := range arr {
		em, err := cbor.AsMap(e)
		if err != nil {
			return nil, err
		}
		r := &SendResult{}
		if r.MessageID, err = emGetBytes(em, 0); err != nil {
			return nil, err
		}
		if r.Status, err = emGetUint(em, 1); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// EncodeFetch builds a fetch body. max 0 means "up to the server cap".
func EncodeFetch(max uint64) (*cbor.Map, error) {
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: max}), nil
}

// ParseFetch decodes a fetch body.
func ParseFetch(m *cbor.Map) (uint64, error) {
	v, ok := m.GetUint(0)
	if !ok {
		return 0, nil // absent means server default
	}
	return cbor.AsUint(v)
}

// FetchItem is one queued delivery. Alongside the original signed envelope
// the relay supplies the sender's public bundle — relay username, account
// root, root-signed manifest, and device signing key — so a recipient can
// verify a first message from a sender it has never looked up. The
// recipient re-derives the account ID from the root and checks the
// manifest signature itself; the relay cannot forge a sender, though (as
// with any directory result) it could substitute a different account,
// which contact verification exposes (§6.2).
//
// Item map: {0: envelope, 1: sender username, 2: sender root SPKI,
// 3: sender manifest COSE, 4: sender device signing SPKI}.
type FetchItem struct {
	Envelope      []byte
	SenderUser    string
	SenderRoot    []byte
	SenderMF      []byte
	SenderSigning []byte
	SenderProfile []byte // optional account-root-signed profile (§31.6)
}

// EncodeFetchResponse builds a fetch response carrying queued deliveries.
// prekeysLeft, when not nil, travels in label 1: the authenticated device's
// remaining unreserved prekey count, so clients can reconcile their local
// pool against relay-side consumption. Older clients ignore the label.
func EncodeFetchResponse(items []*FetchItem, prekeysLeft *uint64) (*cbor.Map, error) {
	arr := make([]any, 0, len(items))
	for _, it := range items {
		pairs := []cbor.KV{
			{Key: uint64(0), Val: it.Envelope},
			{Key: uint64(1), Val: it.SenderUser},
			{Key: uint64(2), Val: it.SenderRoot},
			{Key: uint64(3), Val: it.SenderMF},
			{Key: uint64(4), Val: it.SenderSigning},
		}
		if it.SenderProfile != nil {
			pairs = append(pairs, cbor.KV{Key: uint64(5), Val: it.SenderProfile})
		}
		arr = append(arr, cbor.NewMap(pairs...))
	}
	pairs := []cbor.KV{{Key: uint64(0), Val: arr}}
	if prekeysLeft != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(1), Val: *prekeysLeft})
	}
	return cbor.NewMap(pairs...), nil
}

// ParseFetchItems decodes a fetch response body.
func ParseFetchItems(m *cbor.Map) ([]*FetchItem, error) {
	v, ok := m.GetUint(0)
	if !ok {
		return nil, errors.New("protocol: fetch response missing items")
	}
	arr, err := cbor.AsArray(v)
	if err != nil {
		return nil, err
	}
	var out []*FetchItem
	for _, e := range arr {
		em, err := cbor.AsMap(e)
		if err != nil {
			return nil, errors.New("protocol: queued items must be maps")
		}
		it := &FetchItem{}
		if it.Envelope, err = emGetBytes(em, 0); err != nil {
			return nil, err
		}
		if uv, ok := em.GetUint(1); ok {
			if it.SenderUser, err = cbor.AsText(uv); err != nil {
				return nil, err
			}
		}
		if it.SenderRoot, err = emGetBytes(em, 2); err != nil {
			return nil, err
		}
		if it.SenderMF, err = emGetBytes(em, 3); err != nil {
			return nil, err
		}
		if it.SenderSigning, err = emGetBytes(em, 4); err != nil {
			return nil, err
		}
		if pv, ok := em.GetUint(5); ok {
			if it.SenderProfile, err = cbor.AsBytes(pv); err != nil {
				return nil, err
			}
		}
		out = append(out, it)
	}
	return out, nil
}

// ParseFetchResponse returns only the envelopes of a fetch response.
func ParseFetchResponse(m *cbor.Map) ([][]byte, error) {
	items, err := ParseFetchItems(m)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(items))
	for _, it := range items {
		out = append(out, it.Envelope)
	}
	return out, nil
}

// EncodeAck builds an acknowledgement body.
func EncodeAck(messageIDs [][]byte) (*cbor.Map, error) {
	arr := make([]any, 0, len(messageIDs))
	for _, id := range messageIDs {
		arr = append(arr, id)
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: arr}), nil
}

// ParseAck decodes an acknowledgement body.
func ParseAck(m *cbor.Map) ([][]byte, error) {
	v, ok := m.GetUint(0)
	if !ok {
		return nil, errors.New("protocol: ack body missing message ids")
	}
	arr, err := cbor.AsArray(v)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, e := range arr {
		b, err := cbor.AsBytes(e)
		if err != nil {
			return nil, errors.New("protocol: message ids must be byte strings")
		}
		if len(b) != 16 {
			return nil, errors.New("protocol: message ids must be 16 octets")
		}
		out = append(out, b)
	}
	return out, nil
}

// EncodeAckResponse builds the ack or prekey-upload response body.
func EncodeAckResponse(deleted uint64) (*cbor.Map, error) {
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: deleted}), nil
}

// ParseAckResponse decodes the ack response body.
func ParseAckResponse(m *cbor.Map) (uint64, error) { return emGetUint(m, 0) }

// ---------------------------------------------------------------------------
// Handle availability probe (operation 7)
// ---------------------------------------------------------------------------

// EncodeHandleCheck builds a handle-probe request body. The encryption
// SPKI is required from unregistered devices so the server can encrypt its
// response (the requester is otherwise unknown to the directory). Trusting
// it only for response encryption is safe: a wrong SPKI merely renders the
// response unreadable to the requester.
//
// The probe names the handle a device intends to register (label 1) so the
// relay can refuse a taken handle before any work is done. This is an
// availability check, not a reservation; registration re-checks
// atomically.
//
// Operation 7 was once the WebAuthn challenge operation; the body shape is
// unchanged, but the reply no longer carries a challenge (§8).
func EncodeHandleCheck(encryptionSPKI []byte, wantedHandle string) (*cbor.Map, error) {
	pairs := []cbor.KV{}
	if encryptionSPKI != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(0), Val: encryptionSPKI})
	}
	if wantedHandle != "" {
		pairs = append(pairs, cbor.KV{Key: uint64(1), Val: wantedHandle})
	}
	return cbor.NewMap(pairs...), nil
}

// ParseHandleCheck decodes a handle-probe body.
func ParseHandleCheck(m *cbor.Map) (encryptionSPKI []byte, wantedHandle string, err error) {
	if v, ok := m.GetUint(0); ok {
		if encryptionSPKI, err = cbor.AsBytes(v); err != nil {
			return nil, "", err
		}
	}
	if v, ok := m.GetUint(1); ok {
		if wantedHandle, err = cbor.AsText(v); err != nil {
			return nil, "", err
		}
	}
	return encryptionSPKI, wantedHandle, nil
}

// EncodeHandleCheckResponse builds the probe reply: an empty map on
// success (the handle is free), or an error status such as
// USERNAME_UNAVAILABLE otherwise.
func EncodeHandleCheckResponse() (*cbor.Map, error) { return cbor.NewMap(), nil }

// ---------------------------------------------------------------------------
// Push notifications (operation 15, §20)
// ---------------------------------------------------------------------------

// PairingMaxBlob bounds every pairing blob. The sealed documents carry
// ML-DSA-87 and ML-KEM-1024 public keys plus a signature, so they are a
// few kilobytes rather than a few dozen bytes; anything larger is a
// framing error, not storage pressure.
const PairingMaxBlob = 16384

// EncodePushRegister builds a PUSH_REGISTER body: label 0 carries the
// browser push subscription document (opaque JSON to the relay). An absent
// label 0 removes the device's subscription.
func EncodePushRegister(subscriptionJSON []byte) (*cbor.Map, error) {
	if subscriptionJSON == nil {
		return cbor.NewMap(), nil
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: subscriptionJSON}), nil
}

// ParsePushRegister decodes a PUSH_REGISTER body; a nil result means
// "remove this device's subscription".
func ParsePushRegister(m *cbor.Map) ([]byte, error) {
	if v, ok := m.GetUint(0); ok {
		return cbor.AsBytes(v)
	}
	return nil, nil
}

// ---------------------------------------------------------------------------
// Device pairing (operations 16-18, 20, §17.1)
// ---------------------------------------------------------------------------

// Every pairing blob is opaque to the relay: clients seal them under a
// pairing secret transferred out of band (QR code or typed code). The
// relay stores the sealed bytes keyed by SHA-256 of that secret for a
// short window and learns neither the secret nor any blob content.

// EncodePairingOpen builds a PAIRING_OPEN body: label 0 is the beacon key
// (SHA-256 of the pairing secret), label 1 the sealed beacon blob the new
// device will read.
func EncodePairingOpen(beaconKey, beaconBlob []byte) (*cbor.Map, error) {
	if len(beaconKey) != 32 || len(beaconBlob) == 0 || len(beaconBlob) > PairingMaxBlob {
		return nil, errors.New("protocol: pairing beacon out of profile bounds")
	}
	return cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: beaconKey},
		cbor.KV{Key: uint64(1), Val: beaconBlob},
	), nil
}

// ParsePairingOpen decodes a PAIRING_OPEN body.
func ParsePairingOpen(m *cbor.Map) (beaconKey, beaconBlob []byte, err error) {
	if beaconKey, err = emGetBytes(m, 0); err != nil {
		return nil, nil, err
	}
	if len(beaconKey) != 32 {
		return nil, nil, errors.New("protocol: beacon key must be 32 octets")
	}
	if beaconBlob, err = emGetBytes(m, 1); err != nil {
		return nil, nil, err
	}
	if len(beaconBlob) > PairingMaxBlob {
		return nil, nil, errors.New("protocol: pairing blob too large")
	}
	return beaconKey, beaconBlob, nil
}

// EncodePairingRead builds a PAIRING_READ body. The encryption SPKI is
// required from unregistered devices so the server can seal the reply to
// the otherwise-unknown requester; registered devices omit it.
func EncodePairingRead(encryptionSPKI []byte, beaconKey []byte) (*cbor.Map, error) {
	if len(beaconKey) != 32 {
		return nil, errors.New("protocol: beacon key must be 32 octets")
	}
	pairs := []cbor.KV{{Key: uint64(1), Val: beaconKey}}
	if encryptionSPKI != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(0), Val: encryptionSPKI})
	}
	return cbor.NewMap(pairs...), nil
}

// ParsePairingRead decodes a PAIRING_READ body.
func ParsePairingRead(m *cbor.Map) (encryptionSPKI, beaconKey []byte, err error) {
	if v, ok := m.GetUint(0); ok {
		if encryptionSPKI, err = cbor.AsBytes(v); err != nil {
			return nil, nil, err
		}
	}
	if beaconKey, err = emGetBytes(m, 1); err != nil {
		return nil, nil, err
	}
	if len(beaconKey) != 32 {
		return nil, nil, errors.New("protocol: beacon key must be 32 octets")
	}
	return encryptionSPKI, beaconKey, nil
}

// EncodePairingReadResponse builds the reply: whichever blobs are live.
// Labels map 0: beacon, 1: request, 2: response; each is present only
// when stored and unexpired.
func EncodePairingReadResponse(beacon, request, response []byte) (*cbor.Map, error) {
	pairs := []cbor.KV{}
	add := func(l uint64, b []byte) {
		if len(b) > 0 {
			pairs = append(pairs, cbor.KV{Key: l, Val: b})
		}
	}
	add(0, beacon)
	add(1, request)
	add(2, response)
	return cbor.NewMap(pairs...), nil
}

// PairingReadResponse is a decoded PAIRING_READ reply; nil fields are
// absent.
type PairingReadResponse struct {
	Beacon   []byte
	Request  []byte
	Response []byte
}

// ParsePairingReadResponse decodes a PAIRING_READ reply.
func ParsePairingReadResponse(m *cbor.Map) (*PairingReadResponse, error) {
	r := &PairingReadResponse{}
	grab := func(l uint64) ([]byte, error) {
		if v, ok := m.GetUint(l); ok {
			return cbor.AsBytes(v)
		}
		return nil, nil
	}
	var err error
	if r.Beacon, err = grab(0); err != nil {
		return nil, err
	}
	if r.Request, err = grab(1); err != nil {
		return nil, err
	}
	if r.Response, err = grab(2); err != nil {
		return nil, err
	}
	return r, nil
}

// EncodePairingWrite builds an unregistered PAIRING_WRITE body: label 0
// the requester's encryption SPKI (for the reply), label 1 the beacon
// key, label 2 the sealed request blob.
func EncodePairingWrite(encryptionSPKI, beaconKey, requestBlob []byte) (*cbor.Map, error) {
	if len(encryptionSPKI) == 0 || len(beaconKey) != 32 || len(requestBlob) == 0 || len(requestBlob) > PairingMaxBlob {
		return nil, errors.New("protocol: pairing request out of profile bounds")
	}
	return cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: encryptionSPKI},
		cbor.KV{Key: uint64(1), Val: beaconKey},
		cbor.KV{Key: uint64(2), Val: requestBlob},
	), nil
}

// ParsePairingWrite decodes a PAIRING_WRITE body.
func ParsePairingWrite(m *cbor.Map) (encryptionSPKI, beaconKey, requestBlob []byte, err error) {
	if encryptionSPKI, err = emGetBytes(m, 0); err != nil {
		return nil, nil, nil, err
	}
	if beaconKey, err = emGetBytes(m, 1); err != nil {
		return nil, nil, nil, err
	}
	if len(beaconKey) != 32 {
		return nil, nil, nil, errors.New("protocol: beacon key must be 32 octets")
	}
	if requestBlob, err = emGetBytes(m, 2); err != nil {
		return nil, nil, nil, err
	}
	if len(requestBlob) > PairingMaxBlob {
		return nil, nil, nil, errors.New("protocol: pairing blob too large")
	}
	return encryptionSPKI, beaconKey, requestBlob, nil
}

// EncodePairingRespond builds a registered PAIRING_RESPOND body: label 0
// the beacon key, label 1 the sealed response blob.
func EncodePairingRespond(beaconKey, responseBlob []byte) (*cbor.Map, error) {
	if len(beaconKey) != 32 || len(responseBlob) == 0 || len(responseBlob) > PairingMaxBlob {
		return nil, errors.New("protocol: pairing response out of profile bounds")
	}
	return cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: beaconKey},
		cbor.KV{Key: uint64(1), Val: responseBlob},
	), nil
}

// ParsePairingRespond decodes a PAIRING_RESPOND body.
func ParsePairingRespond(m *cbor.Map) (beaconKey, responseBlob []byte, err error) {
	if beaconKey, err = emGetBytes(m, 0); err != nil {
		return nil, nil, err
	}
	if len(beaconKey) != 32 {
		return nil, nil, errors.New("protocol: beacon key must be 32 octets")
	}
	if responseBlob, err = emGetBytes(m, 1); err != nil {
		return nil, nil, err
	}
	if len(responseBlob) > PairingMaxBlob {
		return nil, nil, errors.New("protocol: pairing blob too large")
	}
	return beaconKey, responseBlob, nil
}

// ---------------------------------------------------------------------------
// Device add (operation 19, §17.1)
// ---------------------------------------------------------------------------

// DeviceAddRequest carries a root-signed manifest binding one device, the
// device's full SPKIs (the manifest binds only their fingerprints), and
// optional initial prekey records signed by the new device key.
type DeviceAddRequest struct {
	ManifestCOSE   []byte
	SigningSPKI    []byte
	EncryptionSPKI []byte
	Prekeys        [][]byte
}

// EncodeDeviceAdd serialises a DEVICE_ADD body.
func EncodeDeviceAdd(r *DeviceAddRequest) (*cbor.Map, error) {
	if len(r.ManifestCOSE) == 0 || len(r.SigningSPKI) == 0 || len(r.EncryptionSPKI) == 0 {
		return nil, errors.New("protocol: device-add body missing required fields")
	}
	prekeys := make([]any, 0, len(r.Prekeys))
	for _, p := range r.Prekeys {
		prekeys = append(prekeys, p)
	}
	return cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: r.ManifestCOSE},
		cbor.KV{Key: uint64(1), Val: r.SigningSPKI},
		cbor.KV{Key: uint64(2), Val: r.EncryptionSPKI},
		cbor.KV{Key: uint64(3), Val: prekeys},
	), nil
}

// ParseDeviceAdd strictly decodes a DEVICE_ADD body.
func ParseDeviceAdd(m *cbor.Map) (*DeviceAddRequest, error) {
	r := &DeviceAddRequest{}
	var err error
	if r.ManifestCOSE, err = emGetBytes(m, 0); err != nil {
		return nil, err
	}
	if r.SigningSPKI, err = emGetBytes(m, 1); err != nil {
		return nil, err
	}
	if r.EncryptionSPKI, err = emGetBytes(m, 2); err != nil {
		return nil, err
	}
	if v, ok := m.GetUint(3); ok {
		arr, err := cbor.AsArray(v)
		if err != nil {
			return nil, err
		}
		for _, e := range arr {
			b, err := cbor.AsBytes(e)
			if err != nil {
				return nil, errors.New("protocol: prekey array must contain byte strings")
			}
			r.Prekeys = append(r.Prekeys, b)
		}
	}
	return r, nil
}

// ---------------------------------------------------------------------------
// Peer message payload (inside the recipient-encrypted CMS)
// ---------------------------------------------------------------------------

// PeerMessage is the decrypted content of a PEER_MESSAGE envelope
// (specification §12.1). The server never parses this; it is defined here
// so all clients and the test-vector suite agree on the schema.
//
// Extension content types (64 upward, specification §30.1) reuse this map:
// a client that understands the type decodes it; a client that does not
// renders an unsupported state and MUST ignore unknown labels within a
// known type.
type PeerMessage struct {
	ConversationID     []byte
	ContentType        uint64
	CreatedAt          uint64
	Text               string
	AttachmentManifest []byte
	ReplyTo            []byte
	// Inner identity binding (specification §12.1), additive labels 7..11.
	// Older senders omit them; a recipient checks them when present.
	SenderAccountID    []byte
	SenderDeviceID     []byte
	RecipientAccountID []byte
	RecipientDeviceID  []byte
	MessageID          []byte
	// LastResort (label 12, SPT/1.1 §7.2): 1 = the sender sealed this
	// letter to the recipient's flagged reusable last-resort prekey; the
	// client discloses the degraded channel to the user.
	LastResort uint64
	// Pad (label 13, SPT/1.1 §10.2): zero-octet padding sized so the
	// encoded content lands on a ladder bucket. Receivers ignore it.
	Pad []byte
}

// EncodePeerMessage serialises the peer-message payload.
func EncodePeerMessage(p *PeerMessage) ([]byte, error) {
	if len(p.ConversationID) != cryptox.FingerprintSize {
		return nil, errors.New("protocol: conversation id must be 48 octets")
	}
	pairs := []cbor.KV{
		{Key: uint64(0), Val: p.ConversationID},
		{Key: uint64(1), Val: p.ContentType},
		{Key: uint64(2), Val: p.CreatedAt},
	}
	if p.Text != "" {
		pairs = append(pairs, cbor.KV{Key: uint64(3), Val: p.Text})
	}
	if p.AttachmentManifest != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(4), Val: p.AttachmentManifest})
	}
	if p.ReplyTo != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(5), Val: p.ReplyTo})
	}
	// Identity labels ride last so encoders that predate them produce
	// byte-identical output.
	for _, id := range []struct {
		key uint64
		val []byte
	}{
		{7, p.SenderAccountID}, {8, p.SenderDeviceID}, {9, p.RecipientAccountID},
		{10, p.RecipientDeviceID}, {11, p.MessageID},
	} {
		if id.val != nil {
			pairs = append(pairs, cbor.KV{Key: id.key, Val: id.val})
		}
	}
	if p.LastResort == 1 {
		pairs = append(pairs, cbor.KV{Key: uint64(12), Val: uint64(1)})
	}
	if p.Pad != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(13), Val: p.Pad})
	}
	return cbor.Encode(cbor.NewMap(pairs...))
}

// ParsePeerMessage decodes a peer-message payload. Labels beyond the known
// set are ignored, per the tolerant-inner rule of §30.3.
func ParsePeerMessage(payload []byte) (*PeerMessage, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, err
	}
	p := &PeerMessage{}
	if p.ConversationID, err = emGetBytes(m, 0); err != nil {
		return nil, err
	}
	if p.ContentType, err = emGetUint(m, 1); err != nil {
		return nil, err
	}
	if p.CreatedAt, err = emGetUint(m, 2); err != nil {
		return nil, err
	}
	if v, ok := m.GetUint(3); ok {
		if p.Text, err = cbor.AsText(v); err != nil {
			return nil, err
		}
	}
	if v, ok := m.GetUint(4); ok {
		if p.AttachmentManifest, err = cbor.AsBytes(v); err != nil {
			return nil, err
		}
	}
	if v, ok := m.GetUint(5); ok {
		if p.ReplyTo, err = cbor.AsBytes(v); err != nil {
			return nil, err
		}
	}
	if v, ok := m.GetUint(7); ok {
		if p.SenderAccountID, err = cbor.AsBytes(v); err != nil {
			return nil, err
		}
	}
	if v, ok := m.GetUint(8); ok {
		if p.SenderDeviceID, err = cbor.AsBytes(v); err != nil {
			return nil, err
		}
	}
	if v, ok := m.GetUint(9); ok {
		if p.RecipientAccountID, err = cbor.AsBytes(v); err != nil {
			return nil, err
		}
	}
	if v, ok := m.GetUint(10); ok {
		if p.RecipientDeviceID, err = cbor.AsBytes(v); err != nil {
			return nil, err
		}
	}
	if v, ok := m.GetUint(11); ok {
		if p.MessageID, err = cbor.AsBytes(v); err != nil {
			return nil, err
		}
	}
	if pv, pok := m.GetUint(12); pok {
		if p.LastResort, err = cbor.AsUint(pv); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// ---------------------------------------------------------------------------
// Device manifest (account-root-signed)
// ---------------------------------------------------------------------------

// Manifest is the account-root-signed device manifest (specification §5.7).
type Manifest struct {
	ProtocolVersion       uint64
	AccountID             []byte
	DeviceID              []byte
	SigningFingerprint    []byte
	EncryptionFingerprint []byte
	CreatedAt             uint64
	Epoch                 uint64
	Status                uint64
	ValidFrom             uint64
	ValidUntil            uint64
	Label                 string
}

// EncodeManifest serialises the manifest payload (before COSE signing).
func EncodeManifest(mf *Manifest) ([]byte, error) {
	pairs := []cbor.KV{
		{Key: uint64(0), Val: mf.ProtocolVersion},
		{Key: uint64(1), Val: mf.AccountID},
		{Key: uint64(2), Val: mf.DeviceID},
		{Key: uint64(3), Val: mf.SigningFingerprint},
		{Key: uint64(4), Val: mf.EncryptionFingerprint},
		{Key: uint64(5), Val: mf.CreatedAt},
		{Key: uint64(6), Val: mf.Epoch},
		{Key: uint64(7), Val: mf.Status},
		{Key: uint64(8), Val: mf.ValidFrom},
		{Key: uint64(9), Val: mf.ValidUntil},
	}
	if mf.Label != "" {
		pairs = append(pairs, cbor.KV{Key: uint64(10), Val: mf.Label})
	}
	return cbor.Encode(cbor.NewMap(pairs...))
}

// ParseManifest decodes a manifest payload.
func ParseManifest(payload []byte) (*Manifest, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, err
	}
	mf := &Manifest{}
	if mf.ProtocolVersion, err = emGetUint(m, 0); err != nil {
		return nil, err
	}
	if mf.ProtocolVersion != 1 {
		return nil, errors.New("protocol: unsupported manifest version")
	}
	if mf.AccountID, err = emGetBytes(m, 1); err != nil {
		return nil, err
	}
	if len(mf.AccountID) != cryptox.FingerprintSize {
		return nil, errors.New("protocol: manifest account id must be 48 octets")
	}
	if mf.DeviceID, err = emGetBytes(m, 2); err != nil {
		return nil, err
	}
	if mf.SigningFingerprint, err = emGetBytes(m, 3); err != nil {
		return nil, err
	}
	if mf.EncryptionFingerprint, err = emGetBytes(m, 4); err != nil {
		return nil, err
	}
	if mf.CreatedAt, err = emGetUint(m, 5); err != nil {
		return nil, err
	}
	if mf.Epoch, err = emGetUint(m, 6); err != nil {
		return nil, err
	}
	if mf.Status, err = emGetUint(m, 7); err != nil {
		return nil, err
	}
	if mf.Status > DeviceStatusExpired {
		return nil, errors.New("protocol: unknown manifest status")
	}
	if mf.ValidFrom, err = emGetUint(m, 8); err != nil {
		return nil, err
	}
	if mf.ValidUntil, err = emGetUint(m, 9); err != nil {
		return nil, err
	}
	if lv, ok := m.GetUint(10); ok {
		if mf.Label, err = cbor.AsText(lv); err != nil {
			return nil, err
		}
	}
	return mf, nil
}

// ---------------------------------------------------------------------------
// Server descriptor (server-root-signed)
// ---------------------------------------------------------------------------

// Descriptor is the root-signed server descriptor (specification §7.3).
// Extensions (label 9) is the array of registered extension identifiers the
// server implements (specification §30.1); the base profile ships none.
type Descriptor struct {
	ProtocolVersion       uint64
	ServerID              []byte
	RootSPKI              []byte
	ServiceSigningSPKI    []byte
	ServiceEncryptionSPKI []byte
	Sequence              uint64
	IssuedAt              uint64
	ExpiresAt             uint64
	BaseURL               string
	Extensions            []uint64
	Profile               *ProfilePolicy // label 10; nil = DefaultProfilePolicy
	// VAPID public key (label 11, base64url of the 65-byte uncompressed
	// P-256 point) when this relay sends web-push wake-ups (§20); empty
	// when it offers none. Older clients ignore the label.
	VAPIDPublicKey string
	// Capabilities (label 12): optional relay services, as uint64 codes.
	// 1..63 are fixed by the specification series, 64 upward are
	// extension-assigned. An absent or empty array means no optional
	// capabilities. Older clients ignore the label. Code 1 is reserved for
	// the Note-to-Self sync service; codes are assigned as features land.
	Capabilities []uint64
}

// Capability codes (SPECIFICATION-1.1 §1.4).
const (
	CapNoteToSelfSync   = 1
	CapDeviceRevocation = 2
	CapPrimaryRelay     = 3
)

// EncodeDescriptor serialises the descriptor payload (before COSE signing).
func EncodeDescriptor(d *Descriptor) ([]byte, error) {
	exts := make([]any, 0, len(d.Extensions))
	for _, e := range d.Extensions {
		exts = append(exts, e)
	}
	pairs := []cbor.KV{
		{Key: uint64(0), Val: d.ProtocolVersion},
		{Key: uint64(1), Val: d.ServerID},
		{Key: uint64(2), Val: d.RootSPKI},
		{Key: uint64(3), Val: d.ServiceSigningSPKI},
		{Key: uint64(4), Val: d.ServiceEncryptionSPKI},
		{Key: uint64(5), Val: d.Sequence},
		{Key: uint64(6), Val: d.IssuedAt},
		{Key: uint64(7), Val: d.ExpiresAt},
		{Key: uint64(8), Val: d.BaseURL},
		{Key: uint64(9), Val: exts},
	}
	if d.Profile != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(10), Val: encodeProfilePolicy(d.Profile)})
	}
	if d.VAPIDPublicKey != "" {
		pairs = append(pairs, cbor.KV{Key: uint64(11), Val: d.VAPIDPublicKey})
	}
	if len(d.Capabilities) > 0 {
		caps := make([]any, 0, len(d.Capabilities))
		for _, c := range d.Capabilities {
			caps = append(caps, c)
		}
		pairs = append(pairs, cbor.KV{Key: uint64(12), Val: caps})
	}
	return cbor.Encode(cbor.NewMap(pairs...))
}

// ParseDescriptor decodes a descriptor payload.
func ParseDescriptor(payload []byte) (*Descriptor, error) {
	v, err := cbor.Decode(payload)
	if err != nil {
		return nil, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, err
	}
	d := &Descriptor{}
	if d.ProtocolVersion, err = emGetUint(m, 0); err != nil {
		return nil, err
	}
	if d.ProtocolVersion != 1 {
		return nil, errors.New("protocol: unsupported descriptor version")
	}
	if d.ServerID, err = emGetBytes(m, 1); err != nil {
		return nil, err
	}
	if d.RootSPKI, err = emGetBytes(m, 2); err != nil {
		return nil, err
	}
	if d.ServiceSigningSPKI, err = emGetBytes(m, 3); err != nil {
		return nil, err
	}
	if d.ServiceEncryptionSPKI, err = emGetBytes(m, 4); err != nil {
		return nil, err
	}
	if d.Sequence, err = emGetUint(m, 5); err != nil {
		return nil, err
	}
	if d.IssuedAt, err = emGetUint(m, 6); err != nil {
		return nil, err
	}
	if d.ExpiresAt, err = emGetUint(m, 7); err != nil {
		return nil, err
	}
	if bv, ok := m.GetUint(8); !ok {
		return nil, errors.New("protocol: descriptor missing base URL")
	} else if d.BaseURL, err = cbor.AsText(bv); err != nil {
		return nil, err
	}
	if ev, ok := m.GetUint(9); ok {
		arr, err := cbor.AsArray(ev)
		if err != nil {
			return nil, errors.New("protocol: extensions must be an array")
		}
		for _, e := range arr {
			id, err := cbor.AsUint(e)
			if err != nil {
				return nil, errors.New("protocol: extension ids must be unsigned")
			}
			d.Extensions = append(d.Extensions, id)
		}
	}
	if pv, ok := m.GetUint(10); ok {
		if d.Profile, err = parseProfilePolicy(pv); err != nil {
			return nil, err
		}
	}
	if cv, ok := m.GetUint(12); ok {
		arr, err := cbor.AsArray(cv)
		if err != nil {
			return nil, errors.New("protocol: descriptor capabilities must be an array")
		}
		for _, c := range arr {
			id, err := cbor.AsUint(c)
			if err != nil {
				return nil, errors.New("protocol: capability codes must be unsigned")
			}
			d.Capabilities = append(d.Capabilities, id)
		}
	}
	if vv, ok := m.GetUint(11); ok {
		if d.VAPIDPublicKey, err = cbor.AsText(vv); err != nil {
			return nil, err
		}
	}
	return d, nil
}

// ProfilePolicyOf returns the effective profile policy of a descriptor.
func (d *Descriptor) ProfilePolicyOf() *ProfilePolicy {
	if d.Profile != nil {
		return d.Profile
	}
	p := DefaultProfilePolicy
	return &p
}

// HasCapability reports whether the descriptor advertises the capability
// code (§2.2 label 12).
func (d *Descriptor) HasCapability(code uint64) bool {
	for _, c := range d.Capabilities {
		if c == code {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Device manifest (account-root-signed)
// ---------------------------------------------------------------------------
