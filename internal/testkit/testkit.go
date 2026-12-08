// Package testkit builds full SPT/1 client-side material for tests and
// conformance fixtures: account identities, manifests, prekey records,
// control and peer envelopes. It is the "second independent
// implementation" side of the Phase 0 exit gate (product plan §10):
// fixtures produced through this kit must be accepted by the server, and
// server-produced fixtures must verify here.
package testkit

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"fmt"
	"time"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cms"
	"stillpost/server/internal/cose"
	"stillpost/server/internal/cryptox"
	"stillpost/server/internal/envelope"
	"stillpost/server/internal/identity"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/serverkeys"
)

// Identity is a complete SPT client identity: account-root and device
// keypairs (specification §5), plus the tracked private halves of the
// one-time prekeys it has published.
type Identity struct {
	RootSeed       []byte
	Root           *mldsa.PrivateKey
	RootSPKI       []byte
	AccountID      []byte
	DeviceID       []byte
	SigningSPKI    []byte
	SigningKID     []byte
	EncryptionSPKI []byte
	EncryptionSKI  []byte
	Sign           *mldsa.PrivateKey
	Enc            *mlkem.DecapsulationKey1024

	prekeys map[string]*mlkem.DecapsulationKey1024 // prekey SKI -> DK
}

// NewIdentity generates a fresh account root and device keypairs locally.
func NewIdentity() (*Identity, error) {
	id := &Identity{prekeys: map[string]*mlkem.DecapsulationKey1024{}}
	var err error
	if id.RootSeed, err = cryptox.NewMLDSA87Seed(); err != nil {
		return nil, err
	}
	if id.Root, err = cryptox.MLDSA87FromSeed(id.RootSeed); err != nil {
		return nil, err
	}
	if id.DeviceID, err = identity.NewID128(); err != nil {
		return nil, err
	}
	signSeed, err := cryptox.NewMLDSA87Seed()
	if err != nil {
		return nil, err
	}
	if id.Sign, err = cryptox.MLDSA87FromSeed(signSeed); err != nil {
		return nil, err
	}
	encSeed, err := cryptox.NewMLKEM1024Seed()
	if err != nil {
		return nil, err
	}
	if id.Enc, err = cryptox.MLKEM1024FromSeed(encSeed); err != nil {
		return nil, err
	}
	id.RootSPKI = cryptox.MLDSASPKI(id.Root.PublicKey())
	id.AccountID = cryptox.AccountID(id.RootSPKI)
	id.SigningSPKI = cryptox.MLDSASPKI(id.Sign.PublicKey())
	id.SigningKID = cryptox.Fingerprint(id.SigningSPKI)
	id.EncryptionSPKI = cryptox.MLKEMSPKI(id.Enc.EncapsulationKey())
	id.EncryptionSKI = cryptox.Fingerprint(id.EncryptionSPKI)
	return id, nil
}

// Manifest builds the account-root-signed device manifest
// (specification §5.7).
func (id *Identity) Manifest(epoch, now uint64, validFor time.Duration) ([]byte, error) {
	mf := &protocol.Manifest{
		ProtocolVersion:       1,
		AccountID:             id.AccountID,
		DeviceID:              id.DeviceID,
		SigningFingerprint:    id.SigningKID,
		EncryptionFingerprint: id.EncryptionSKI,
		CreatedAt:             now,
		Epoch:                 epoch,
		Status:                protocol.DeviceStatusActive,
		ValidFrom:             now,
		ValidUntil:            now + uint64(validFor.Seconds()),
	}
	payload, err := protocol.EncodeManifest(mf)
	if err != nil {
		return nil, err
	}
	return cose.Sign(id.Root, id.SigningKIDOfRoot(), payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
}

func (id *Identity) SigningKIDOfRoot() []byte { return cryptox.Fingerprint(id.RootSPKI) }

// NewPrekey generates one one-time prekey, signs its record, and tracks
// the private half for later decryption (specification §13.1).
func (id *Identity) NewPrekey(now uint64, ttl time.Duration) (recordCOSE []byte, err error) {
	seed, err := cryptox.NewMLKEM1024Seed()
	if err != nil {
		return nil, err
	}
	dk, err := cryptox.MLKEM1024FromSeed(seed)
	if err != nil {
		return nil, err
	}
	prekeyID, err := identity.NewID128()
	if err != nil {
		return nil, err
	}
	spub := cryptox.MLKEMSPKI(dk.EncapsulationKey())
	ski := cryptox.Fingerprint(spub)
	id.prekeys[string(ski)] = dk
	rec := &protocol.PrekeyRecord{
		AccountID: id.AccountID,
		DeviceID:  id.DeviceID,
		PrekeyID:  prekeyID,
		SPKI:      spub,
		CreatedAt: now,
		ExpiresAt: now + uint64(ttl.Seconds()),
	}
	payload, err := protocol.EncodePrekeyRecord(rec)
	if err != nil {
		return nil, err
	}
	return cose.Sign(id.Sign, id.SigningKID, payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
}

// ServerInfo is the client-side view of a server, learned from its public
// descriptor.
type ServerInfo struct {
	ServerID              []byte
	ServiceSigningSPKI    []byte
	ServiceEncryptionSPKI []byte
	ServiceEncryptionEK   *mlkem.EncapsulationKey1024
	ServiceEncryptionSKI  []byte
}

// ServerInfoFromDescriptor extracts the client view from a server
// descriptor COSE object, verifying the descriptor's self-consistency
// (root-signed, unexpired, well-formed service keys) before use.
func ServerInfoFromDescriptor(descriptorCOSE []byte, now time.Time) (*ServerInfo, error) {
	d, err := serverkeys.VerifyDescriptorSelf(descriptorCOSE, now)
	if err != nil {
		return nil, err
	}
	ek, err := cryptox.ParseMLKEMSPKI(d.ServiceEncryptionSPKI)
	if err != nil {
		return nil, err
	}
	return &ServerInfo{
		ServerID:              d.ServerID,
		ServiceSigningSPKI:    d.ServiceSigningSPKI,
		ServiceEncryptionSPKI: d.ServiceEncryptionSPKI,
		ServiceEncryptionEK:   ek,
		ServiceEncryptionSKI:  cryptox.Fingerprint(d.ServiceEncryptionSPKI),
	}, nil
}

func rand16() ([]byte, error) { return identity.NewID128() }

// BuildControl builds a signed, server-encrypted CONTROL_REQUEST envelope.
func BuildControl(id *Identity, op uint64, body *cbor.Map, srv *ServerInfo, now uint64, ttl time.Duration) ([]byte, error) {
	payload, err := protocol.EncodeControl(op, body)
	if err != nil {
		return nil, err
	}
	cmsDER, err := cms.Encrypt(payload, srv.ServiceEncryptionSKI, srv.ServiceEncryptionEK)
	if err != nil {
		return nil, err
	}
	msgID, err := rand16()
	if err != nil {
		return nil, err
	}
	reqID, err := rand16()
	if err != nil {
		return nil, err
	}
	env := &envelope.Envelope{
		Class:             envelope.ClassControlRequest,
		MessageID:         msgID,
		RequestID:         reqID,
		SenderAccountID:   id.AccountID,
		SenderDeviceID:    id.DeviceID,
		RecipientServerID: srv.ServerID,
		CreatedAt:         now,
		ExpiresAt:         now + uint64(ttl.Seconds()),
	}
	return envelope.Build(env, cmsDER, id.Sign)
}

// OpenControlResponse verifies and decrypts a CONTROL_RESPONSE envelope
// addressed to the identity's device. It returns the semantic status and
// body, failing closed on any verification error.
func OpenControlResponse(blob []byte, id *Identity, srv *ServerInfo) (status uint64, body *cbor.Map, err error) {
	env, s1, err := envelope.Open(blob)
	if err != nil {
		return 0, nil, err
	}
	if env.Class != envelope.ClassControlResponse ||
		string(env.SenderServerID) != string(srv.ServerID) ||
		string(env.RecipientAccountID) != string(id.AccountID) ||
		string(env.RecipientDeviceID) != string(id.DeviceID) {
		return 0, nil, fmt.Errorf("testkit: response envelope is not addressed as expected")
	}
	signPub, err := cryptox.ParseMLDSASPKI(srv.ServiceSigningSPKI)
	if err != nil {
		return 0, nil, err
	}
	if err := envelope.Verify(s1, signPub); err != nil {
		return 0, nil, fmt.Errorf("testkit: response signature invalid: %w", err)
	}
	payload, err := cms.Decrypt(env.CMS, id.EncryptionSKI, id.Enc)
	if err != nil {
		return 0, nil, fmt.Errorf("testkit: response undecryptable: %w", err)
	}
	return protocol.ParseControl(payload)
}

// BuildPeerMessage encrypts payload to the recipient device's one-time
// prekey and wraps it in a signed PEER_MESSAGE envelope. recipientServerID
// may be nil for local delivery.
func BuildPeerMessage(id *Identity, recipientAccount, recipientDevice, recipientServer, prekeySPKI []byte,
	payload []byte, now, expires uint64) ([]byte, error) {
	return BuildRouted(envelope.ClassPeerMessage, id, recipientAccount, recipientDevice, recipientServer, prekeySPKI, payload, now, expires)
}

// BuildRouted builds a routed envelope of the given class (PEER_MESSAGE or
// CALL_SIGNAL) encrypted to a recipient key.
func BuildRouted(class envelope.Class, id *Identity, recipientAccount, recipientDevice, recipientServer, prekeySPKI []byte,
	payload []byte, now, expires uint64) ([]byte, error) {

	ek, err := cryptox.ParseMLKEMSPKI(prekeySPKI)
	if err != nil {
		return nil, err
	}
	cmsDER, err := cms.Encrypt(payload, cryptox.Fingerprint(prekeySPKI), ek)
	if err != nil {
		return nil, err
	}
	msgID, err := rand16()
	if err != nil {
		return nil, err
	}
	env := &envelope.Envelope{
		Class:              class,
		MessageID:          msgID,
		SenderAccountID:    id.AccountID,
		SenderDeviceID:     id.DeviceID,
		RecipientAccountID: recipientAccount,
		RecipientDeviceID:  recipientDevice,
		RecipientServerID:  recipientServer,
		CreatedAt:          now,
		ExpiresAt:          expires,
	}
	return envelope.Build(env, cmsDER, id.Sign)
}

// OpenPeerMessage verifies and decrypts a PEER_MESSAGE envelope addressed
// to the identity's device, using the tracked private prekey halves. It
// fails closed on any verification error and never exposes plaintext
// before the signature check.
func OpenPeerMessage(blob []byte, id *Identity, senderSigningSPKI []byte) (payload []byte, env *envelope.Envelope, err error) {
	env, s1, err := envelope.Open(blob)
	if err != nil {
		return nil, nil, err
	}
	if env.Class != envelope.ClassPeerMessage {
		return nil, nil, fmt.Errorf("testkit: not a peer message")
	}
	senderPub, err := cryptox.ParseMLDSASPKI(senderSigningSPKI)
	if err != nil {
		return nil, nil, err
	}
	if err := envelope.Verify(s1, senderPub); err != nil {
		return nil, nil, fmt.Errorf("testkit: peer signature invalid: %w", err)
	}
	if string(env.RecipientAccountID) != string(id.AccountID) ||
		string(env.RecipientDeviceID) != string(id.DeviceID) {
		return nil, nil, fmt.Errorf("testkit: peer message addressed elsewhere")
	}
	// The recipient SKI identifies which one-time prekey was used; the
	// prekey private half is local state only the true recipient holds.
	for ski, dk := range id.prekeys {
		if payload, err = cms.Decrypt(env.CMS, []byte(ski), dk); err == nil {
			return payload, env, nil
		}
	}
	return nil, nil, fmt.Errorf("testkit: no tracked prekey decrypts this message")
}

var _ = fmt.Sprintf // keep fmt for future deterministic-variant helpers

// ---------------------------------------------------------------------------
// SPT/1.1 helpers: second devices, manifest sets, flagged prekeys.
// ---------------------------------------------------------------------------

// SecondDevice derives another device of the same account: fresh device
// keys, same root and account ID — the complete-manifest model of
// SPT/1.1 §5.1.
func (id *Identity) SecondDevice() (*Identity, error) {
	d, err := NewIdentity()
	if err != nil {
		return nil, err
	}
	d.Root = id.Root
	d.RootSPKI = id.RootSPKI
	d.AccountID = id.AccountID
	return d, nil
}

// ManifestFor signs a manifest for any device of this account with an
// explicit status (SPT/1.1 §5.1): 0 active, 1 revoked, 2 expired.
func (id *Identity) ManifestFor(dev *Identity, epoch, now, status uint64, validFor time.Duration) ([]byte, error) {
	mf := &protocol.Manifest{
		ProtocolVersion:       1,
		AccountID:             id.AccountID,
		DeviceID:              dev.DeviceID,
		SigningFingerprint:    dev.SigningKID,
		EncryptionFingerprint: dev.EncryptionSKI,
		CreatedAt:             now,
		Epoch:                 epoch,
		Status:                status,
		ValidFrom:             now,
		ValidUntil:            now + uint64(validFor.Seconds()),
	}
	payload, err := protocol.EncodeManifest(mf)
	if err != nil {
		return nil, err
	}
	return cose.Sign(id.Root, id.SigningKIDOfRoot(), payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
}

// ManifestSet builds a MANIFEST_UPDATE body (§5.1): the complete set of
// root-signed manifests, one per device, all at one epoch.
func (id *Identity) ManifestSet(epoch, now uint64, validFor time.Duration, devices []*Identity, statuses []uint64) (*cbor.Map, error) {
	if len(devices) != len(statuses) {
		return nil, fmt.Errorf("testkit: devices and statuses differ in length")
	}
	var set []any
	for i, dev := range devices {
		c, err := id.ManifestFor(dev, epoch, now, statuses[i], validFor)
		if err != nil {
			return nil, err
		}
		set = append(set, c)
	}
	return cbor.NewMap(cbor.KV{Key: uint64(0), Val: set}), nil
}

// NewPrekeyFlagged generates the flagged reusable last-resort prekey
// (§7.1, record label 6) and tracks its private half for decryption.
func (id *Identity) NewPrekeyFlagged(now uint64, ttl time.Duration) ([]byte, error) {
	return id.newPrekey(now, ttl, true)
}

// newPrekey is the shared prekey generator; lastResort sets record
// label 6.
func (id *Identity) newPrekey(now uint64, ttl time.Duration, lastResort bool) ([]byte, error) {
	seed, err := cryptox.NewMLKEM1024Seed()
	if err != nil {
		return nil, err
	}
	dk, err := cryptox.MLKEM1024FromSeed(seed)
	if err != nil {
		return nil, err
	}
	prekeyID, err := identity.NewID128()
	if err != nil {
		return nil, err
	}
	spub := cryptox.MLKEMSPKI(dk.EncapsulationKey())
	ski := cryptox.Fingerprint(spub)
	id.prekeys[string(ski)] = dk
	rec := &protocol.PrekeyRecord{
		AccountID: id.AccountID,
		DeviceID:  id.DeviceID,
		PrekeyID:  prekeyID,
		SPKI:      spub,
		CreatedAt: now,
		ExpiresAt: now + uint64(ttl.Seconds()),
	}
	if lastResort {
		rec.LastResort = 1
	}
	payload, err := protocol.EncodePrekeyRecord(rec)
	if err != nil {
		return nil, err
	}
	return cose.Sign(id.Sign, id.SigningKID, payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
}

// DeviceAdd builds a DEVICE_ADD body for this device joining an existing
// account (§5.7/SPT/1.1 §5.1): root-signed manifest at the account's next
// epoch, plus prekey records.
func (id *Identity) DeviceAdd(now, epoch uint64, prekeys int) (*cbor.Map, error) {
	manifest, err := id.ManifestFor(id, epoch, now, protocol.DeviceStatusActive, 30*24*time.Hour)
	if err != nil {
		return nil, err
	}
	var recs [][]byte
	for i := 0; i < prekeys; i++ {
		rec, err := id.NewPrekey(now, 14*24*time.Hour)
		if err != nil {
			return nil, err
		}
		recs = append(recs, rec)
	}
	return protocol.EncodeDeviceAdd(&protocol.DeviceAddRequest{
		ManifestCOSE:   manifest,
		SigningSPKI:    id.SigningSPKI,
		EncryptionSPKI: id.EncryptionSPKI,
		Prekeys:        recs,
	})
}
