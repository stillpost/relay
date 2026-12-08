// Package envelope implements the universal SPT envelope (specification
// §9): a COSE_Sign1-signed deterministic-CBOR map carrying the envelope
// routing metadata and the DER CMS AuthEnvelopedData payload.
//
// The outer-map integer labels are fixed by §9.4. Envelope construction
// follows the mandatory order of §9.2: the CMS object is produced by the
// caller (encrypted to the intended application recipient) and is only
// then embedded in the signed outer map, so a relay can verify the outer
// signature and route without ever seeing the peer CMS plaintext path.
package envelope

import (
	"crypto/mldsa"
	"errors"
	"fmt"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cose"
	"stillpost/server/internal/cryptox"
)

// Envelope classes (§9.5). Assignments are fixed.
type Class uint64

const (
	ClassControlRequest          Class = 1
	ClassControlResponse         Class = 2
	ClassPeerMessage             Class = 3
	ClassDeliveryAcknowledgement Class = 4
	ClassAttachmentControl       Class = 5
	ClassCallSignal              Class = 6
	ClassFederationControl       Class = 7
	ClassPresenceControl         Class = 8
)

func (c Class) Valid() bool {
	return c >= ClassControlRequest && c <= ClassPresenceControl
}

func (c Class) String() string {
	switch c {
	case ClassControlRequest:
		return "CONTROL_REQUEST"
	case ClassControlResponse:
		return "CONTROL_RESPONSE"
	case ClassPeerMessage:
		return "PEER_MESSAGE"
	case ClassDeliveryAcknowledgement:
		return "DELIVERY_ACKNOWLEDGEMENT"
	case ClassAttachmentControl:
		return "ATTACHMENT_CONTROL"
	case ClassCallSignal:
		return "CALL_SIGNAL"
	case ClassFederationControl:
		return "FEDERATION_CONTROL"
	case ClassPresenceControl:
		return "PRESENCE_CONTROL"
	}
	return fmt.Sprintf("CLASS_%d", uint64(c))
}

// Outer-envelope integer labels (§9.4).
const (
	labelVersion            = 0
	labelClass              = 1
	labelMessageID          = 2
	labelRequestID          = 3
	labelSenderAccountID    = 4
	labelSenderDeviceID     = 5
	labelSenderServerID     = 6
	labelRecipientAccountID = 7
	labelRecipientDeviceID  = 8
	labelRecipientServerID  = 9
	labelSequence           = 10
	labelCreatedAt          = 11
	labelExpiresAt          = 12
	labelCMSDER             = 13
)

const protocolVersion uint64 = 1

// Envelope is the decoded outer-envelope map.
type Envelope struct {
	Class              Class
	MessageID          []byte
	RequestID          []byte
	SenderAccountID    []byte
	SenderDeviceID     []byte
	SenderServerID     []byte
	RecipientAccountID []byte
	RecipientDeviceID  []byte
	RecipientServerID  []byte
	Sequence           *uint64
	CreatedAt          uint64
	ExpiresAt          uint64
	CMS                []byte
}

// IsDeviceAuthored reports whether the sender principal is a device.
func (e *Envelope) IsDeviceAuthored() bool {
	return e.SenderAccountID != nil && e.SenderDeviceID != nil
}

// IsServerAuthored reports whether the sender principal is a server.
func (e *Envelope) IsServerAuthored() bool { return e.SenderServerID != nil }

func (e *Envelope) validate() error {
	if !e.Class.Valid() {
		return fmt.Errorf("envelope: invalid class %d", uint64(e.Class))
	}
	if len(e.MessageID) != 16 {
		return errors.New("envelope: message_id must be 16 octets")
	}
	if len(e.RequestID) != 0 && len(e.RequestID) != 16 {
		return errors.New("envelope: request_id must be 16 octets")
	}
	if e.ExpiresAt <= e.CreatedAt {
		return errors.New("envelope: expires_at must be after created_at")
	}
	deviceForm := e.SenderAccountID != nil || e.SenderDeviceID != nil
	serverForm := e.SenderServerID != nil
	if deviceForm == serverForm {
		return errors.New("envelope: exactly one sender principal form must be present")
	}
	// A partial device sender (account without device or the reverse),
	// or a server sender carrying stray device labels, must not pass.
	if deviceForm && !(e.SenderAccountID != nil && e.SenderDeviceID != nil) {
		return errors.New("envelope: a device sender requires both account and device IDs")
	}
	if deviceForm {
		if len(e.SenderAccountID) != cryptox.FingerprintSize || len(e.SenderDeviceID) != 16 {
			return errors.New("envelope: device sender fields have wrong length")
		}
	} else if len(e.SenderServerID) != cryptox.FingerprintSize {
		return errors.New("envelope: sender_server_id must be 48 octets")
	}
	hasRecipient := e.RecipientAccountID != nil || e.RecipientDeviceID != nil || e.RecipientServerID != nil
	if !hasRecipient {
		return errors.New("envelope: a recipient tuple must be present")
	}
	// Recipient forms: account(+device) and account(+server) are both
	// legitimate — the latter names an account hosted at another relay.
	if e.RecipientAccountID != nil && len(e.RecipientAccountID) != cryptox.FingerprintSize {
		return errors.New("envelope: recipient_account_id must be 48 octets")
	}
	if e.RecipientDeviceID != nil {
		if len(e.RecipientDeviceID) != 16 {
			return errors.New("envelope: recipient_device_id must be 16 octets")
		}
		if e.RecipientAccountID == nil {
			return errors.New("envelope: recipient device requires the recipient account")
		}
	}
	if e.RecipientServerID != nil && len(e.RecipientServerID) != cryptox.FingerprintSize {
		return errors.New("envelope: recipient_server_id must be 48 octets")
	}
	if len(e.CMS) == 0 {
		return errors.New("envelope: cms_der must be present")
	}
	return nil
}

func (e *Envelope) toMap() (*cbor.Map, error) {
	if err := e.validate(); err != nil {
		return nil, err
	}
	pairs := []cbor.KV{
		{Key: uint64(labelVersion), Val: protocolVersion},
		{Key: uint64(labelClass), Val: uint64(e.Class)},
		{Key: uint64(labelMessageID), Val: e.MessageID},
		{Key: uint64(labelCreatedAt), Val: e.CreatedAt},
		{Key: uint64(labelExpiresAt), Val: e.ExpiresAt},
		{Key: uint64(labelCMSDER), Val: e.CMS},
	}
	if len(e.RequestID) != 0 {
		pairs = append(pairs, cbor.KV{Key: uint64(labelRequestID), Val: e.RequestID})
	}
	if e.SenderAccountID != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(labelSenderAccountID), Val: e.SenderAccountID})
	}
	if e.SenderDeviceID != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(labelSenderDeviceID), Val: e.SenderDeviceID})
	}
	if e.SenderServerID != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(labelSenderServerID), Val: e.SenderServerID})
	}
	if e.RecipientAccountID != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(labelRecipientAccountID), Val: e.RecipientAccountID})
	}
	if e.RecipientDeviceID != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(labelRecipientDeviceID), Val: e.RecipientDeviceID})
	}
	if e.RecipientServerID != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(labelRecipientServerID), Val: e.RecipientServerID})
	}
	if e.Sequence != nil {
		pairs = append(pairs, cbor.KV{Key: uint64(labelSequence), Val: *e.Sequence})
	}
	return cbor.NewMap(pairs...), nil
}

// Build seals the envelope: it embeds the pre-encrypted CMS payload in the
// outer map and signs the whole map with sk. The COSE kid is the SHA-384
// fingerprint of the signer SPKI.
func Build(e *Envelope, cmsDER []byte, sk *mldsa.PrivateKey) ([]byte, error) {
	e.CMS = cmsDER
	m, err := e.toMap()
	if err != nil {
		return nil, err
	}
	payload, err := cbor.Encode(m)
	if err != nil {
		return nil, err
	}
	kid := cryptox.Fingerprint(cryptox.MLDSASPKI(sk.PublicKey()))
	return cose.Sign(sk, kid, payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
}

// Open parses a serialized envelope without verifying the signature and
// returns both the envelope and the underlying COSE_Sign1 for later
// verification once the sender key is resolved.
func Open(blob []byte) (*Envelope, *cose.Sign1, error) {
	s, err := cose.Parse(blob)
	if err != nil {
		return nil, nil, err
	}
	v, err := cbor.Decode(s.Payload)
	if err != nil {
		return nil, nil, fmt.Errorf("envelope: outer map: %w", err)
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, nil, err
	}
	e := &Envelope{}
	haveVersion := false
	for _, kv := range m.Pairs {
		label, err := cbor.AsUint(kv.Key)
		if err != nil {
			return nil, nil, errors.New("envelope: map labels must be unsigned integers")
		}
		switch label {
		case labelVersion:
			ver, err := cbor.AsUint(kv.Val)
			if err != nil || ver != protocolVersion {
				return nil, nil, errors.New("envelope: unsupported protocol version")
			}
			haveVersion = true
		case labelClass:
			cls, err := cbor.AsUint(kv.Val)
			if err != nil {
				return nil, nil, errors.New("envelope: class must be an unsigned integer")
			}
			e.Class = Class(cls)
		case labelMessageID:
			if e.MessageID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelRequestID:
			if e.RequestID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelSenderAccountID:
			if e.SenderAccountID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelSenderDeviceID:
			if e.SenderDeviceID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelSenderServerID:
			if e.SenderServerID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelRecipientAccountID:
			if e.RecipientAccountID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelRecipientDeviceID:
			if e.RecipientDeviceID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelRecipientServerID:
			if e.RecipientServerID, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelSequence:
			seq, err := cbor.AsUint(kv.Val)
			if err != nil {
				return nil, nil, errors.New("envelope: sequence must be an unsigned integer")
			}
			e.Sequence = &seq
		case labelCreatedAt:
			if e.CreatedAt, err = cbor.AsUint(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelExpiresAt:
			if e.ExpiresAt, err = cbor.AsUint(kv.Val); err != nil {
				return nil, nil, err
			}
		case labelCMSDER:
			if e.CMS, err = cbor.AsBytes(kv.Val); err != nil {
				return nil, nil, err
			}
		default:
			// Unknown labels are absent from the SPT/1 registry; no label is
			// marked critical in v1, but the profile requires rejection of
			// unknown outer labels to keep encoding deterministic.
			return nil, nil, fmt.Errorf("envelope: unknown outer label %d", label)
		}
	}
	if !haveVersion {
		return nil, nil, errors.New("envelope: version and class are required")
	}
	if err := e.validate(); err != nil {
		return nil, nil, err
	}
	return e, s, nil
}

// Verify checks the COSE signature of a parsed envelope.
func Verify(s *cose.Sign1, pk *mldsa.PublicKey) error {
	return s.Verify(pk, []byte(cryptox.ExternalAAD), cryptox.ContentType)
}
