// Package conformance produces and verifies the SPT/1 cross-implementation
// fixture file (product plan §10, Phase 0 exit gate: "two independent test
// programs can create, sign, encrypt, decrypt, and verify the same fixture
// bytes; invalid fixtures are rejected").
//
// The Go relay and the Rust core each generate a file with the schema
// below, and each verifies the other's. Key material is carried in FIPS
// seed form (32-byte ML-DSA xi, 64-byte ML-KEM d||z), so no private-key
// format conversion is involved. All binary fields are lowercase hex.
//
//	{
//	  "generator": "go" | "rust",
//	  "a", "b": {root_seed, sign_seed, enc_seed, root_spki, account_id,
//	             signing_spki, encryption_spki},
//	  "b_prekey": {seed, spki, ski},
//	  "conversation_id": ...,
//	  "manifest_a": COSE (A's root-signed manifest for A's device),
//	  "manifest_a_device_id": ...,
//	  "peer_text": "...",
//	  "peer_envelope": PEER_MESSAGE A -> B, encrypted to b_prekey,
//	  "peer_envelope_tampered": signature byte flipped (must fail verify),
//	  "envelope_unknown_label": validly signed, outer label 99 (must fail open),
//	  "envelope_wrong_aad": signed under a different external AAD (must fail verify),
//	  "cbor_vector": deterministic encoding of {13:h'01', 0:1, 7:"x", -7:3}
//	}
package conformance

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cms"
	"stillpost/server/internal/cose"
	"stillpost/server/internal/cryptox"
	"stillpost/server/internal/envelope"
	"stillpost/server/internal/identity"
	"stillpost/server/internal/protocol"
)

const PeerText = "Stillpost SPT/1 conformance: the relay must never read this."

// Fixed creation/expiry for fixtures; verifiers do not apply clock policy.
const (
	fixtureCreated = 1796040000 // 2026-11-30T12:00:00Z
	fixtureExpires = fixtureCreated + 600
)

type Party struct {
	RootSeed       string `json:"root_seed"`
	SignSeed       string `json:"sign_seed"`
	EncSeed        string `json:"enc_seed"`
	RootSPKI       string `json:"root_spki"`
	AccountID      string `json:"account_id"`
	SigningSPKI    string `json:"signing_spki"`
	EncryptionSPKI string `json:"encryption_spki"`
}

type Prekey struct {
	Seed string `json:"seed"`
	SPKI string `json:"spki"`
	SKI  string `json:"ski"`
}

type File struct {
	Generator            string `json:"generator"`
	A                    Party  `json:"a"`
	B                    Party  `json:"b"`
	BPrekey              Prekey `json:"b_prekey"`
	ConversationID       string `json:"conversation_id"`
	ManifestA            string `json:"manifest_a"`
	ManifestADeviceID    string `json:"manifest_a_device_id"`
	PeerText             string `json:"peer_text"`
	PeerEnvelope         string `json:"peer_envelope"`
	PeerEnvelopeTampered string `json:"peer_envelope_tampered"`
	EnvelopeUnknownLabel string `json:"envelope_unknown_label"`
	EnvelopeWrongAAD     string `json:"envelope_wrong_aad"`
	CBORVector           string `json:"cbor_vector"`
	ProfileA             string `json:"profile_a"`
	ProfileAEnvelopeAAD  string `json:"profile_a_envelope_aad"`
	RelayPrimary         RelayPrimaryVectors `json:"relay_primary"`
	Extras
}

// RelayPrimaryVectors (SPECIFICATION-1.1 §9.4): the rejected forms of the
// relay.primary value and the reader-side split of the accepted one.
type RelayPrimaryVectors struct {
	Bad   []string      `json:"bad"`
	Split RelayPrimarySplit `json:"split"`
}

type RelayPrimarySplit struct {
	ServerID string `json:"server_id"`
	Host     string `json:"host"`
}

type keys struct {
	root, sign *mldsa.PrivateKey
	enc        *mlkem.DecapsulationKey1024
}

func partyKeys(p Party) (*keys, error) {
	rs, err := hex.DecodeString(p.RootSeed)
	if err != nil {
		return nil, err
	}
	ss, err := hex.DecodeString(p.SignSeed)
	if err != nil {
		return nil, err
	}
	es, err := hex.DecodeString(p.EncSeed)
	if err != nil {
		return nil, err
	}
	k := &keys{}
	if k.root, err = cryptox.MLDSA87FromSeed(rs); err != nil {
		return nil, err
	}
	if k.sign, err = cryptox.MLDSA87FromSeed(ss); err != nil {
		return nil, err
	}
	if k.enc, err = cryptox.MLKEM1024FromSeed(es); err != nil {
		return nil, err
	}
	return k, nil
}

func newParty() (Party, *keys, error) {
	rs, err := cryptox.NewMLDSA87Seed()
	if err != nil {
		return Party{}, nil, err
	}
	ss, err := cryptox.NewMLDSA87Seed()
	if err != nil {
		return Party{}, nil, err
	}
	es, err := cryptox.NewMLKEM1024Seed()
	if err != nil {
		return Party{}, nil, err
	}
	p := Party{RootSeed: hex.EncodeToString(rs), SignSeed: hex.EncodeToString(ss), EncSeed: hex.EncodeToString(es)}
	k, err := partyKeys(p)
	if err != nil {
		return Party{}, nil, err
	}
	root := cryptox.MLDSASPKI(k.root.PublicKey())
	p.RootSPKI = hex.EncodeToString(root)
	p.AccountID = hex.EncodeToString(cryptox.AccountID(root))
	p.SigningSPKI = hex.EncodeToString(cryptox.MLDSASPKI(k.sign.PublicKey()))
	p.EncryptionSPKI = hex.EncodeToString(cryptox.MLKEMSPKI(k.enc.EncapsulationKey()))
	return p, k, nil
}

// CBORVector is the fixed deterministic-encoding vector.
func CBORVector() ([]byte, error) {
	return cbor.Encode(cbor.NewMap(
		cbor.KV{Key: uint64(13), Val: []byte{1}},
		cbor.KV{Key: uint64(0), Val: uint64(1)},
		cbor.KV{Key: uint64(7), Val: "x"},
		cbor.KV{Key: int64(-7), Val: uint64(3)},
	))
}

// Generate produces a fresh Go-generated fixture file.
func Generate() (*File, error) {
	a, ak, err := newParty()
	if err != nil {
		return nil, err
	}
	b, _, err := newParty()
	if err != nil {
		return nil, err
	}
	pkSeed, err := cryptox.NewMLKEM1024Seed()
	if err != nil {
		return nil, err
	}
	pkDK, err := cryptox.MLKEM1024FromSeed(pkSeed)
	if err != nil {
		return nil, err
	}
	pkSPKI := cryptox.MLKEMSPKI(pkDK.EncapsulationKey())
	pkSKI := cryptox.Fingerprint(pkSPKI)

	aID, _ := hex.DecodeString(a.AccountID)
	bID, _ := hex.DecodeString(b.AccountID)
	conv, err := cryptox.ConversationID(aID, bID)
	if err != nil {
		return nil, err
	}

	// A's root-signed manifest for A's device.
	devA, err := identity.NewID128()
	if err != nil {
		return nil, err
	}
	signSPKI, _ := hex.DecodeString(a.SigningSPKI)
	encSPKI, _ := hex.DecodeString(a.EncryptionSPKI)
	mfPayload, err := protocol.EncodeManifest(&protocol.Manifest{
		ProtocolVersion: 1, AccountID: aID, DeviceID: devA,
		SigningFingerprint: cryptox.Fingerprint(signSPKI), EncryptionFingerprint: cryptox.Fingerprint(encSPKI),
		CreatedAt: fixtureCreated, Epoch: 1, Status: protocol.DeviceStatusActive,
		ValidFrom: fixtureCreated, ValidUntil: fixtureCreated + 7*86400,
	})
	if err != nil {
		return nil, err
	}
	rootSPKI, _ := hex.DecodeString(a.RootSPKI)
	manifest, err := cose.Sign(ak.root, cryptox.Fingerprint(rootSPKI), mfPayload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
	if err != nil {
		return nil, err
	}

	// Peer envelope A -> B, encrypted to B's one-time prekey.
	peerPayload, err := protocol.EncodePeerMessage(&protocol.PeerMessage{
		ConversationID: conv, ContentType: protocol.PeerContentText, CreatedAt: fixtureCreated, Text: PeerText,
	})
	if err != nil {
		return nil, err
	}
	cmsDER, err := cms.Encrypt(peerPayload, pkSKI, pkDK.EncapsulationKey())
	if err != nil {
		return nil, err
	}
	msgID, err := identity.NewID128()
	if err != nil {
		return nil, err
	}
	devB, err := identity.NewID128()
	if err != nil {
		return nil, err
	}
	env := &envelope.Envelope{
		Class: envelope.ClassPeerMessage, MessageID: msgID,
		SenderAccountID: aID, SenderDeviceID: devA,
		RecipientAccountID: bID, RecipientDeviceID: devB,
		CreatedAt: fixtureCreated, ExpiresAt: fixtureExpires,
	}
	peer, err := envelope.Build(env, cmsDER, ak.sign)
	if err != nil {
		return nil, err
	}

	// Negative vectors.
	tampered := append([]byte(nil), peer...)
	tampered[len(tampered)-1] ^= 0x01 // last byte is inside the signature
	s1, err := cose.Parse(peer)
	if err != nil {
		return nil, err
	}
	kid := cryptox.Fingerprint(signSPKI)
	outer, err := cbor.Decode(s1.Payload)
	if err != nil {
		return nil, err
	}
	om, _ := cbor.AsMap(outer)
	om.Pairs = append(om.Pairs, cbor.KV{Key: uint64(99), Val: uint64(1)})
	unknownPayload, err := cbor.Encode(om)
	if err != nil {
		return nil, err
	}
	unknown, err := cose.Sign(ak.sign, kid, unknownPayload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
	if err != nil {
		return nil, err
	}
	wrongAAD, err := cose.Sign(ak.sign, kid, s1.Payload, []byte("Stillpost SPT/1 Wrong"), cryptox.ContentType)
	if err != nil {
		return nil, err
	}
	cv, err := CBORVector()
	if err != nil {
		return nil, err
	}
	profPayload, err := protocol.EncodeProfile(&protocol.Profile{
		Version: 1, AccountID: aID, Sequence: 3, IssuedAt: fixtureCreated, Records: ProfileRecords(),
	})
	if err != nil {
		return nil, err
	}
	profile, err := cose.Sign(ak.root, cryptox.Fingerprint(rootSPKI), profPayload, []byte(cryptox.ProfileAAD), cryptox.ContentType)
	if err != nil {
		return nil, err
	}
	profileBad, err := cose.Sign(ak.root, cryptox.Fingerprint(rootSPKI), profPayload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
	if err != nil {
		return nil, err
	}

	extras, err := generateExtras(a, ak)
	if err != nil {
		return nil, err
	}
	return &File{
		Extras:              extras,
		ProfileA:            hex.EncodeToString(profile),
		ProfileAEnvelopeAAD: hex.EncodeToString(profileBad),
		RelayPrimary:        relayPrimaryVectors(),
		Generator:           "go", A: a, B: b,
		BPrekey:              Prekey{Seed: hex.EncodeToString(pkSeed), SPKI: hex.EncodeToString(pkSPKI), SKI: hex.EncodeToString(pkSKI)},
		ConversationID:       hex.EncodeToString(conv),
		ManifestA:            hex.EncodeToString(manifest),
		ManifestADeviceID:    hex.EncodeToString(devA),
		PeerText:             PeerText,
		PeerEnvelope:         hex.EncodeToString(peer),
		PeerEnvelopeTampered: hex.EncodeToString(tampered),
		EnvelopeUnknownLabel: hex.EncodeToString(unknown),
		EnvelopeWrongAAD:     hex.EncodeToString(wrongAAD),
		CBORVector:           hex.EncodeToString(cv),
	}, nil
}

// ProfileName is the expected display name in the profile vector: non-ASCII
// and NFC, so both validators' normalisation checks are exercised.
const ProfileName = "Zoë Ångström"

// ProfileRecords is the record set of the profile vector (§31).
func ProfileRecords() map[string]any {
	return map[string]any{
		"name": ProfileName, "description": "Line one.\nLine two — ok.",
		"url": "https://example.org/z", "com.x": "zoe_a", "org.mastodon": "zoe@example.social",
		"relay.primary": RelayPrimaryServerID() + "@relay.example.org",
		"avatar": &protocol.ProfileAvatar{MediaType: "image/webp", Digest: cryptox.Fingerprint([]byte("avatar")), Length: 6},
	}
}

// RelayPrimaryServerID is the server id used in the §9 primary-relay
// vectors: the 96-hex fingerprint of the fixed bytes b"relay".
func RelayPrimaryServerID() string { return hex.EncodeToString(cryptox.Fingerprint([]byte("relay"))) }

// relayPrimaryVectors mirrors the Rust generator: the §9 rejected forms
// (same list, same order) and the reader-side split of the accepted value.
func relayPrimaryVectors() RelayPrimaryVectors {
	id := RelayPrimaryServerID()
	var v RelayPrimaryVectors
	v.Bad = []string{
		"relay.example.org",
		id[:94] + "@relay.example.org",
		id[:95] + "z@relay.example.org",
		id + "@",
		id + "@-bad-.example.org",
		id + "@relay..example.org",
		id + "@relay.example.org\u0007",
		id + id + "@relay.example.org",
	}
	v.Split.ServerID, v.Split.Host = id, "relay.example.org"
	return v
}

// relayPrimaryCheck (SPECIFICATION-1.1 §9.4): the accepted value appears in
// the verified record and splits on the first @; every rejected form is
// refused; the port form is accepted (1–5 digits, no range check — the
// reference validator's behaviour, pinned here).
func relayPrimaryCheck(p *protocol.Profile, v RelayPrimaryVectors) error {
	id := RelayPrimaryServerID()
	if p.Records["relay.primary"] != id+"@relay.example.org" {
		return errors.New("profile: relay.primary missing from the verified record")
	}
	if v.Split.ServerID != id || v.Split.Host != "relay.example.org" {
		return errors.New("profile: relay.primary split differs")
	}
	for _, bad := range v.Bad {
		if protocol.ValidProfileValue("relay.primary", bad) {
			return fmt.Errorf("profile: rejected form accepted: %q", bad)
		}
	}
	if !protocol.ValidProfileValue("relay.primary", id+"@relay.example.org:8443") {
		return errors.New("profile: port form rejected")
	}
	return nil
}

// verifyProfile checks the profile vectors: the valid record verifies under
// the profile AAD and passes the relay validator unchanged; the same payload
// signed under the envelope AAD must not verify.
func verifyProfile(f *File, rootPub *mldsa.PublicKey) error {
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	s1, err := cose.Parse(h(f.ProfileA))
	if err != nil {
		return err
	}
	if err := s1.Verify(rootPub, []byte(cryptox.ProfileAAD), cryptox.ContentType); err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	p, err := protocol.ParseProfile(s1.Payload)
	if err != nil {
		return fmt.Errorf("profile: %w", err)
	}
	if err := relayPrimaryCheck(p, f.RelayPrimary); err != nil {
		return err
	}
	if hex.EncodeToString(p.AccountID) != f.A.AccountID || p.Sequence != 3 || p.Records["name"] != ProfileName {
		return errors.New("profile: contents differ")
	}
	if reason, keys := protocol.ValidateProfile(p, len(s1.Payload), &protocol.ProfilePolicy{AnyKey: true, MaxBytes: 8192}); reason != "" {
		return fmt.Errorf("profile: relay validator rejects it: %s %v", reason, keys)
	}
	bad, err := cose.Parse(h(f.ProfileAEnvelopeAAD))
	if err != nil {
		return err
	}
	if bad.Verify(rootPub, []byte(cryptox.ProfileAAD), cryptox.ContentType) == nil {
		return errors.New("profile: envelope-AAD signature verified as a profile")
	}
	return nil
}

// Verify checks every positive and negative vector in a fixture file,
// regardless of which implementation produced it.
func Verify(raw []byte) error {
	var f File
	if err := json.Unmarshal(raw, &f); err != nil {
		return err
	}
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }

	// 1. Identity derivations from seeds.
	for name, p := range map[string]Party{"a": f.A, "b": f.B} {
		k, err := partyKeys(p)
		if err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		root := cryptox.MLDSASPKI(k.root.PublicKey())
		if hex.EncodeToString(root) != p.RootSPKI {
			return fmt.Errorf("%s: root SPKI derived from seed differs", name)
		}
		if hex.EncodeToString(cryptox.AccountID(root)) != p.AccountID {
			return fmt.Errorf("%s: account ID differs", name)
		}
		if hex.EncodeToString(cryptox.MLDSASPKI(k.sign.PublicKey())) != p.SigningSPKI {
			return fmt.Errorf("%s: signing SPKI differs", name)
		}
		if hex.EncodeToString(cryptox.MLKEMSPKI(k.enc.EncapsulationKey())) != p.EncryptionSPKI {
			return fmt.Errorf("%s: encryption SPKI differs", name)
		}
	}
	pkDK, err := cryptox.MLKEM1024FromSeed(h(f.BPrekey.Seed))
	if err != nil {
		return err
	}
	pkSPKI := cryptox.MLKEMSPKI(pkDK.EncapsulationKey())
	if hex.EncodeToString(pkSPKI) != f.BPrekey.SPKI || hex.EncodeToString(cryptox.Fingerprint(pkSPKI)) != f.BPrekey.SKI {
		return errors.New("prekey: derived SPKI/SKI differs")
	}
	conv, err := cryptox.ConversationID(h(f.A.AccountID), h(f.B.AccountID))
	if err != nil || hex.EncodeToString(conv) != f.ConversationID {
		return errors.New("conversation ID differs")
	}

	// 2. Deterministic CBOR.
	cv, err := CBORVector()
	if err != nil || hex.EncodeToString(cv) != f.CBORVector {
		return fmt.Errorf("cbor vector differs: ours %x theirs %s", cv, f.CBORVector)
	}

	// 3. Manifest: root-signed, binds A's device keys.
	rootPub, err := cryptox.ParseMLDSASPKI(h(f.A.RootSPKI))
	if err != nil {
		return err
	}
	if err := verifyProfile(&f, rootPub); err != nil {
		return err
	}
	ms, err := cose.Parse(h(f.ManifestA))
	if err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	if err := ms.Verify(rootPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
		return fmt.Errorf("manifest: %w", err)
	}
	mf, err := protocol.ParseManifest(ms.Payload)
	if err != nil {
		return err
	}
	if hex.EncodeToString(mf.AccountID) != f.A.AccountID || hex.EncodeToString(mf.DeviceID) != f.ManifestADeviceID ||
		hex.EncodeToString(mf.SigningFingerprint) != hex.EncodeToString(cryptox.Fingerprint(h(f.A.SigningSPKI))) ||
		hex.EncodeToString(mf.EncryptionFingerprint) != hex.EncodeToString(cryptox.Fingerprint(h(f.A.EncryptionSPKI))) {
		return errors.New("manifest: bindings differ")
	}

	// 4. Peer envelope: open, verify with A's device key, decrypt with B's prekey.
	signPub, err := cryptox.ParseMLDSASPKI(h(f.A.SigningSPKI))
	if err != nil {
		return err
	}
	env, s1, err := envelope.Open(h(f.PeerEnvelope))
	if err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	if env.Class != envelope.ClassPeerMessage || hex.EncodeToString(env.SenderAccountID) != f.A.AccountID ||
		hex.EncodeToString(env.RecipientAccountID) != f.B.AccountID {
		return errors.New("peer: routing fields differ")
	}
	if kid, err := s1.Kid(); err != nil || hex.EncodeToString(kid) != hex.EncodeToString(cryptox.Fingerprint(h(f.A.SigningSPKI))) {
		return errors.New("peer: kid is not the sender signing-key fingerprint")
	}
	if err := envelope.Verify(s1, signPub); err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	pt, err := cms.Decrypt(env.CMS, h(f.BPrekey.SKI), pkDK)
	if err != nil {
		return fmt.Errorf("peer: %w", err)
	}
	pm, err := protocol.ParsePeerMessage(pt)
	if err != nil {
		return err
	}
	if pm.Text != f.PeerText || hex.EncodeToString(pm.ConversationID) != f.ConversationID {
		return errors.New("peer: decrypted content differs")
	}
	// The recipient's long-term key must NOT open a prekey-addressed message.
	bk, _ := partyKeys(f.B)
	if _, err := cms.Decrypt(env.CMS, nil, bk.enc); err == nil {
		return errors.New("peer: long-term key decrypted a prekey-addressed message")
	}

	if err := verifyExtras(f.Extras); err != nil {
		return err
	}

	// 5. Negative vectors must be rejected.
	if _, s, err := envelope.Open(h(f.PeerEnvelopeTampered)); err == nil {
		if envelope.Verify(s, signPub) == nil {
			return errors.New("negative: tampered signature verified")
		}
	}
	if _, _, err := envelope.Open(h(f.EnvelopeUnknownLabel)); err == nil {
		return errors.New("negative: unknown outer label accepted")
	}
	if _, s, err := envelope.Open(h(f.EnvelopeWrongAAD)); err == nil {
		if envelope.Verify(s, signPub) == nil {
			return errors.New("negative: wrong-AAD signature verified")
		}
	}
	return nil
}
