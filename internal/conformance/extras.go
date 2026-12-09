package conformance

// Vectors for the extension and media formats that the original envelope
// fixture did not cover: attachments (§14), the KEKRecipientInfo CMS form
// (§32.1.6) and group-call signals sealed under a call-derived key (§16.7,
// §16.8). Each implementation generates these and verifies the other's.

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"bytes"
	"time"

	"golang.org/x/crypto/argon2"

	"stillpost/server/internal/attachment"
	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cms"
	"stillpost/server/internal/cose"
	"stillpost/server/internal/cryptox"
	"stillpost/server/internal/pad"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/serverkeys"
)

type AttachmentCase struct {
	FileID       string   `json:"file_id"`
	Size         uint64   `json:"size"`
	Digest       string   `json:"digest"`
	ManifestHash string   `json:"manifest_hash"`
	SealedSHA256 []string `json:"sealed_sha256"`
}

type AttachmentVector struct {
	FileKey     string           `json:"file_key"`
	NoncePrefix string           `json:"nonce_prefix"`
	Name        string           `json:"name"`
	MediaType   string           `json:"media_type"`
	ExpiresAt   uint64           `json:"expires_at"`
	Cases       []AttachmentCase `json:"cases"`
}

type KEKVector struct {
	KEK       string `json:"kek"`
	KeyID     string `json:"key_id"`
	Plaintext string `json:"plaintext"`
	Blob      string `json:"blob"`
}

type CallVector struct {
	Secret      string `json:"secret"`
	CallID      string `json:"call_id"`
	SignalKey   string `json:"signal_key"`
	SignalCBOR  string `json:"signal_cbor"`
	GroupID     string `json:"group_id"`
	GroupCallID string `json:"group_call_id"`
	Blob        string `json:"blob"`
}

type Extras struct {
	Attachment     *AttachmentVector  `json:"attachment,omitempty"`
	KEK            *KEKVector         `json:"kek_cms,omitempty"`
	CallSignal     *CallVector        `json:"call_signal,omitempty"`
	Descriptor     *DescriptorVector  `json:"descriptor,omitempty"`
	ControlFraming *ControlVector     `json:"control_framing,omitempty"`
	HandleProbe    *HandleProbeVector `json:"handle_probe,omitempty"`
	Backup         *BackupVector      `json:"backup,omitempty"`
	SPT1_1         *SPT1_1Vector      `json:"spt1_1,omitempty"`
	Pad            *PadVector         `json:"pad,omitempty"`
}

// PadVector covers the SPT/1.1 §10 metadata-padding shapes: the ladder,
// a padded TEXT content (byte-identical across implementations), and
// padded attachment last chunks.
type PadVector struct {
	Ladder  []uint64        `json:"ladder"`
	Buckets []PadBucketCase `json:"buckets"`
	Content PadContent      `json:"content"`
	Chunks  []PadChunk      `json:"chunks"`
}

type PadBucketCase struct {
	In  uint64  `json:"in"`
	Out *uint64 `json:"out"`
}

type PadContent struct {
	BareLen uint64 `json:"bare_len"`
	Bucket  uint64 `json:"bucket"`
	PadLen  uint64 `json:"pad_len"`
	Encoded string `json:"encoded"`
}

type PadChunk struct {
	Size         uint64  `json:"size"`
	PaddedSize   *uint64 `json:"padded_size"`
	ManifestHash string  `json:"manifest_hash"`
	Tail         uint64  `json:"tail"`
	SealedLast   string  `json:"sealed_last"`
}

// SPT1_1Vector covers the SPT/1.1 wire shapes: the complete root-signed
// manifest set of MANIFEST_UPDATE (§5.1), the flagged last-resort prekey
// record (§7.1, label 6), and a peer message marked with label 12 (§7.2).
type SPT1_1Vector struct {
	ManifestUpdate struct {
		Epoch      uint64   `json:"epoch"`
		ValidUntil uint64   `json:"valid_until"`
		RootSPKI   string   `json:"root_spki"`
		Manifests  []string `json:"manifests"`
		Statuses   []uint64 `json:"statuses"`
	} `json:"manifest_update"`
	PrekeyFlag struct {
		Flagged     string `json:"flagged"`
		Ordinary    string `json:"ordinary"`
		SigningSPKI string `json:"signing_spki"`
	} `json:"prekey_flag"`
	PeerMessageLastResort string          `json:"peer_message_last_resort"`
	Sync                  *SyncVector     `json:"sync,omitempty"`
	Services              *ServicesVector `json:"services,omitempty"`
	Discovery             []DiscoveryCase `json:"discovery,omitempty"`
}

// DiscoveryCase covers one SPT/1.1 §13.4 record-parse case. Out is nil
// when the record set must parse to nothing.
type DiscoveryCase struct {
	Name    string        `json:"name"`
	Records []string      `json:"records"`
	Out     *DiscoveryOut `json:"out"`
}

// DiscoveryOut is the parse outcome: the claimed root fingerprint plus
// whichever role keys the record carried.
type DiscoveryOut struct {
	Root     string  `json:"root"`
	Endpoint *string `json:"endpoint"`
	Serves   *string `json:"serves"`
	Label    *string `json:"label"`
}

// ServicesVector covers the §12 relay-service wire shapes as CBOR
// constants (the resume token itself is relay-internal and client-
// opaque, so only its octet-string shape is fixed).
type ServicesVector struct {
	QuotaResponse     string `json:"quota_response"`
	RateLimitedBody   string `json:"rate_limited_body"`
	SubscribeRequest  string `json:"subscribe_request"`
	SubscribeResponse string `json:"subscribe_response"`
}

// The plaintext of attachment vectors is a rule, not data, so a vector
// file stays small: byte j of the file is (j*31 + 7) mod 251.
func pattern(size uint64) []byte {
	b := make([]byte, size)
	for j := range b {
		b[j] = byte((uint64(j)*31 + 7) % 251)
	}
	return b
}

var attachmentSizes = []uint64{0, 100, attachment.ChunkSize, 2*attachment.ChunkSize + 321}

func rnd(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

func (v *AttachmentVector) manifest(c AttachmentCase) (*attachment.Manifest, error) {
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	return &attachment.Manifest{
		FileID: h(c.FileID), FileKey: h(v.FileKey), NoncePrefix: h(v.NoncePrefix), Size: c.Size,
		Digest: h(c.Digest), Name: v.Name, MediaType: v.MediaType, ExpiresAt: v.ExpiresAt,
	}, nil
}

func genAttachment() (*AttachmentVector, error) {
	v := &AttachmentVector{FileKey: hex.EncodeToString(rnd(32)), NoncePrefix: hex.EncodeToString(rnd(8)), Name: "grüße-ø.bin", MediaType: "application/octet-stream", ExpiresAt: fixtureCreated + 7*86400}
	for _, size := range attachmentSizes {
		pt := pattern(size)
		d := sha512.Sum384(pt)
		c := AttachmentCase{FileID: hex.EncodeToString(rnd(16)), Size: size, Digest: hex.EncodeToString(d[:])}
		m, _ := v.manifest(c)
		mh, err := m.Hash()
		if err != nil {
			return nil, err
		}
		c.ManifestHash = hex.EncodeToString(mh)
		for i := uint64(0); i < attachment.ChunksFor(size); i++ {
			lo := i * attachment.ChunkSize
			hi := min(lo+attachment.ChunkSize, size)
			sealed, err := m.Seal(i, pt[lo:hi])
			if err != nil {
				return nil, err
			}
			s := sha256.Sum256(sealed)
			c.SealedSHA256 = append(c.SealedSHA256, hex.EncodeToString(s[:]))
		}
		v.Cases = append(v.Cases, c)
	}
	return v, nil
}

func verifyAttachment(v *AttachmentVector) error {
	if v == nil || len(v.Cases) != len(attachmentSizes) {
		return errors.New("attachment: vectors missing")
	}
	for n, c := range v.Cases {
		if c.Size != attachmentSizes[n] {
			return fmt.Errorf("attachment case %d: unexpected size", n)
		}
		pt := pattern(c.Size)
		d := sha512.Sum384(pt)
		if hex.EncodeToString(d[:]) != c.Digest {
			return fmt.Errorf("attachment case %d: plaintext digest differs", n)
		}
		m, _ := v.manifest(c)
		mh, err := m.Hash()
		if err != nil || hex.EncodeToString(mh) != c.ManifestHash {
			return fmt.Errorf("attachment case %d: manifest hash differs", n)
		}
		if uint64(len(c.SealedSHA256)) != attachment.ChunksFor(c.Size) {
			return fmt.Errorf("attachment case %d: chunk count differs", n)
		}
		for i := uint64(0); i < attachment.ChunksFor(c.Size); i++ {
			lo := i * attachment.ChunkSize
			hi := min(lo+attachment.ChunkSize, c.Size)
			// AES-GCM with a derived nonce is deterministic: the peer's
			// chunk is reproduced bit for bit, or the construction differs.
			sealed, err := m.Seal(i, pt[lo:hi])
			if err != nil {
				return err
			}
			s := sha256.Sum256(sealed)
			if hex.EncodeToString(s[:]) != c.SealedSHA256[i] {
				return fmt.Errorf("attachment case %d chunk %d: sealed bytes differ (nonce, AAD or key construction)", n, i)
			}
			if got, err := m.Open(i, sealed); err != nil || string(got) != string(pt[lo:hi]) {
				return fmt.Errorf("attachment case %d chunk %d: does not open", n, i)
			}
		}
		// Negative: a chunk is bound to its position and to the manifest.
		if c.Size > attachment.ChunkSize {
			s0, _ := m.Seal(0, pt[:attachment.ChunkSize])
			if _, err := m.Open(1, s0); err == nil {
				return fmt.Errorf("attachment case %d: chunk 0 opened as chunk 1", n)
			}
		}
		other := *m
		other.Name = m.Name + "!"
		s0, _ := m.Seal(0, pt[:min(c.Size, attachment.ChunkSize)])
		if _, err := other.Open(0, s0); err == nil {
			return fmt.Errorf("attachment case %d: chunk opened under another manifest", n)
		}
		bad := append([]byte{}, s0...)
		bad[len(bad)-1] ^= 1
		if _, err := m.Open(0, bad); err == nil {
			return fmt.Errorf("attachment case %d: tampered chunk opened", n)
		}
	}
	return nil
}

func genKEK() (*KEKVector, error) {
	kek, keyID, pt := rnd(32), rnd(16), []byte("Stillpost SPT/1 KEKRecipientInfo conformance")
	blob, err := cms.EncryptKEK(pt, keyID, kek)
	if err != nil {
		return nil, err
	}
	return &KEKVector{KEK: hex.EncodeToString(kek), KeyID: hex.EncodeToString(keyID), Plaintext: hex.EncodeToString(pt), Blob: hex.EncodeToString(blob)}, nil
}

func verifyKEK(v *KEKVector) error {
	if v == nil {
		return errors.New("kek: vector missing")
	}
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	blob := h(v.Blob)
	id, err := cms.KEKKeyID(blob)
	if err != nil || hex.EncodeToString(id) != v.KeyID {
		return errors.New("kek: key identifier differs")
	}
	pt, err := cms.DecryptKEK(blob, h(v.KEK))
	if err != nil || hex.EncodeToString(pt) != v.Plaintext {
		return fmt.Errorf("kek: does not open: %v", err)
	}
	if _, err := cms.DecryptKEK(blob, rnd(32)); err == nil {
		return errors.New("kek: opened under the wrong key")
	}
	bad := append([]byte{}, blob...)
	bad[len(bad)-1] ^= 1
	if _, err := cms.DecryptKEK(bad, h(v.KEK)); err == nil {
		return errors.New("kek: tampered blob opened")
	}
	if _, err := cms.Decrypt(blob, nil, nil); err == nil {
		return errors.New("kek: a KEK blob opened as a KEM blob")
	}
	return nil
}

// CallSignalKey derives the key that seals every call signal after the offer.
func CallSignalKey(secret []byte) ([]byte, error) {
	return hkdf.Key(sha256.New, secret, nil, "Stillpost SPT/1 call signal key", 32)
}

func callBody(callID, gid, gcid []byte, accounts, devices [2][]byte) ([]byte, error) {
	roster := []any{
		cbor.NewMap(cbor.KV{Key: uint64(0), Val: accounts[0]}, cbor.KV{Key: uint64(1), Val: devices[0]}),
		cbor.NewMap(cbor.KV{Key: uint64(0), Val: accounts[1]}, cbor.KV{Key: uint64(1), Val: devices[1]}),
	}
	return cbor.Encode(cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: callID},
		cbor.KV{Key: uint64(1), Val: uint64(6)}, // ROSTER
		cbor.KV{Key: uint64(3), Val: cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(1)}, cbor.KV{Key: uint64(1), Val: uint64(1)}, cbor.KV{Key: uint64(2), Val: uint64(1)})},
		cbor.KV{Key: uint64(5), Val: uint64(fixtureCreated)},
		cbor.KV{Key: uint64(6), Val: gid},
		cbor.KV{Key: uint64(7), Val: gcid},
		cbor.KV{Key: uint64(8), Val: roster},
	))
}

func genCall() (*CallVector, error) {
	secret, callID, gid, gcid := rnd(32), rnd(16), rnd(48), rnd(16)
	body, err := callBody(callID, gid, gcid, [2][]byte{rnd(48), rnd(48)}, [2][]byte{rnd(16), rnd(16)})
	if err != nil {
		return nil, err
	}
	key, err := CallSignalKey(secret)
	if err != nil {
		return nil, err
	}
	blob, err := cms.EncryptKEK(body, callID, key)
	if err != nil {
		return nil, err
	}
	e := hex.EncodeToString
	return &CallVector{Secret: e(secret), CallID: e(callID), SignalKey: e(key), SignalCBOR: e(body), GroupID: e(gid), GroupCallID: e(gcid), Blob: e(blob)}, nil
}

func verifyCall(v *CallVector) error {
	if v == nil {
		return errors.New("call: vector missing")
	}
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	key, err := CallSignalKey(h(v.Secret))
	if err != nil || hex.EncodeToString(key) != v.SignalKey {
		return errors.New("call: signal key derivation differs")
	}
	blob := h(v.Blob)
	if id, err := cms.KEKKeyID(blob); err != nil || hex.EncodeToString(id) != v.CallID {
		return errors.New("call: key identifier is not the call ID")
	}
	body, err := cms.DecryptKEK(blob, key)
	if err != nil || hex.EncodeToString(body) != v.SignalCBOR {
		return fmt.Errorf("call: signal does not open: %v", err)
	}
	node, err := cbor.Decode(body)
	if err != nil {
		return err
	}
	m, err := cbor.AsMap(node)
	if err != nil {
		return err
	}
	for label, want := range map[uint64]string{0: v.CallID, 6: v.GroupID, 7: v.GroupCallID} {
		x, ok := m.GetUint(label)
		if !ok {
			return fmt.Errorf("call: label %d missing", label)
		}
		b, err := cbor.AsBytes(x)
		if err != nil || hex.EncodeToString(b) != want {
			return fmt.Errorf("call: label %d differs", label)
		}
	}
	x, _ := m.GetUint(8)
	roster, err := cbor.AsArray(x)
	if err != nil || len(roster) != 2 {
		return errors.New("call: roster must hold two devices")
	}
	// Negative: another call's secret must not open it.
	other, _ := CallSignalKey(rnd(32))
	if _, err := cms.DecryptKEK(blob, other); err == nil {
		return errors.New("call: opened under another call's key")
	}
	return nil
}

func generateExtras(p Party, k *keys) (Extras, error) {
	var x Extras
	var err error
	if x.Attachment, err = genAttachment(); err != nil {
		return x, err
	}
	if x.KEK, err = genKEK(); err != nil {
		return x, err
	}
	if x.CallSignal, err = genCall(); err != nil {
		return x, err
	}
	if x.Descriptor, err = genDescriptor(p, k); err != nil {
		return x, err
	}
	if x.ControlFraming, err = genControlFraming(p); err != nil {
		return x, err
	}
	x.HandleProbe, err = genHandleProbe(p)
	if err != nil {
		return x, err
	}
	if x.Backup, err = genBackup(); err != nil {
		return x, err
	}
	if x.SPT1_1, err = genSPT1_1(p, k); err != nil {
		return x, err
	}
	x.Pad, err = genPad()
	return x, err
}

func verifyExtras(x Extras) error {
	if err := verifyAttachment(x.Attachment); err != nil {
		return err
	}
	if err := verifyPad(x.Pad); err != nil {
		return err
	}
	if err := verifyKEK(x.KEK); err != nil {
		return err
	}
	if err := verifyCall(x.CallSignal); err != nil {
		return err
	}
	if err := verifyDescriptor(x.Descriptor); err != nil {
		return err
	}
	if err := verifyControlFraming(x.ControlFraming); err != nil {
		return err
	}
	if err := verifyHandleProbe(x.HandleProbe); err != nil {
		return err
	}
	if err := verifyBackup(x.Backup); err != nil {
		return err
	}
	return verifySPT1_1(x.SPT1_1)
}

// ---------------------------------------------------------------------------
// Descriptor, control-framing, and handle-probe vectors (Appendix C).
// ---------------------------------------------------------------------------

// DescriptorVector carries a root-signed relay descriptor COSE (§7.3) built
// from the fixture party's root key, for both implementations to verify.
// The 1.1 capability fields (SPECIFICATION-1.1 §1.4) are optional so older
// fixtures without them still verify.
type DescriptorVector struct {
	DescriptorCOSE  string   `json:"descriptor_cose"`
	ServerID        string   `json:"server_id"`
	BaseURL         string   `json:"base_url"`
	CapsCOSE        string   `json:"capabilities_cose,omitempty"`
	Caps            []uint64 `json:"capabilities,omitempty"`
	CapsUnknownCOSE string   `json:"capabilities_unknown_cose,omitempty"`
	CapsUnknown     []uint64 `json:"capabilities_unknown,omitempty"`
}

// ControlVector carries the control wrapper around a REGISTER request body
// (Appendix C.1, C.2), byte-identical across implementations.
type ControlVector struct {
	RegisterRequest string `json:"register_request"`
	Op              uint64 `json:"op"`
}

// HandleProbeVector carries a HANDLE_CHECK request body (§8.2).
type HandleProbeVector struct {
	Request string `json:"request"`
	Handle  string `json:"handle"`
}

const fixtureBaseURL = "https://relay.example.test"

func genDescriptor(p Party, k *keys) (*DescriptorVector, error) {
	rootSPKI, _ := hex.DecodeString(p.RootSPKI)
	serverID := cryptox.ServerID(rootSPKI)
	signSPKI, _ := hex.DecodeString(p.SigningSPKI)
	encSPKI, _ := hex.DecodeString(p.EncryptionSPKI)
	mk := func(caps []uint64) ([]byte, error) {
		payload, err := protocol.EncodeDescriptor(&protocol.Descriptor{
			ProtocolVersion: 1, ServerID: serverID, RootSPKI: rootSPKI,
			ServiceSigningSPKI: signSPKI, ServiceEncryptionSPKI: encSPKI,
			Sequence: 1, IssuedAt: fixtureCreated, ExpiresAt: fixtureCreated + 7*86400,
			BaseURL: fixtureBaseURL, Extensions: []uint64{}, Capabilities: caps,
		})
		if err != nil {
			return nil, err
		}
		kid := cryptox.Fingerprint(rootSPKI)
		return cose.Sign(k.root, kid, payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
	}
	plain, err := mk(nil)
	if err != nil {
		return nil, err
	}
	caps, err := mk([]uint64{1, 2, 3})
	if err != nil {
		return nil, err
	}
	unknown, err := mk([]uint64{1, 2, 3, 99, 200})
	if err != nil {
		return nil, err
	}
	if _, err := serverkeys.VerifyDescriptorSelf(plain, time.Unix(fixtureCreated+60, 0)); err != nil {
		return nil, err
	}
	return &DescriptorVector{
		DescriptorCOSE: hex.EncodeToString(plain), ServerID: hex.EncodeToString(serverID), BaseURL: fixtureBaseURL,
		CapsCOSE: hex.EncodeToString(caps), Caps: []uint64{1, 2, 3},
		CapsUnknownCOSE: hex.EncodeToString(unknown), CapsUnknown: []uint64{1, 2, 3, 99, 200},
	}, nil
}

func verifyDescriptor(v *DescriptorVector) error {
	if v == nil {
		return errors.New("descriptor vector missing")
	}
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	d, err := serverkeys.VerifyDescriptorSelf(h(v.DescriptorCOSE), time.Unix(fixtureCreated+60, 0))
	if err != nil {
		return err
	}
	if d.BaseURL != v.BaseURL || !bytes.Equal(d.ServerID, h(v.ServerID)) {
		return errors.New("descriptor: fields do not match the vector")
	}
	// SPECIFICATION-1.1 §1.4: capability vectors, when present.
	verifyCaps := func(cc string, want []uint64) error {
		dd, err := serverkeys.VerifyDescriptorSelf(h(cc), time.Unix(fixtureCreated+60, 0))
		if err != nil {
			return err
		}
		if !slices.Equal(dd.Capabilities, want) {
			return errors.New("descriptor: capability codes do not match the vector")
		}
		return nil
	}
	if v.CapsCOSE != "" {
		if err := verifyCaps(v.CapsCOSE, v.Caps); err != nil {
			return err
		}
	}
	if v.CapsUnknownCOSE != "" {
		if err := verifyCaps(v.CapsUnknownCOSE, v.CapsUnknown); err != nil {
			return err
		}
	}
	return nil
}

func genControlFraming(p Party) (*ControlVector, error) {
	rootSPKI, _ := hex.DecodeString(p.RootSPKI)
	signSPKI, _ := hex.DecodeString(p.SigningSPKI)
	encSPKI, _ := hex.DecodeString(p.EncryptionSPKI)
	devID := bytes.Repeat([]byte{0xA5}, 16)
	mf, err := protocol.EncodeManifest(&protocol.Manifest{
		ProtocolVersion: 1, AccountID: []byte{}, DeviceID: devID,
		SigningFingerprint: cryptox.Fingerprint(signSPKI), EncryptionFingerprint: cryptox.Fingerprint(encSPKI),
		CreatedAt: fixtureCreated, Epoch: 1, Status: protocol.DeviceStatusActive,
		ValidFrom: fixtureCreated, ValidUntil: fixtureCreated + 7*86400,
	})
	if err != nil {
		return nil, err
	}
	body, err := protocol.EncodeRegister(&protocol.RegisterRequest{
		Username: "fixture", RootSPKI: rootSPKI, DeviceID: devID,
		SigningSPKI: signSPKI, EncryptionSPKI: encSPKI, ManifestCOSE: mf,
	})
	if err != nil {
		return nil, err
	}
	wire, err := protocol.EncodeControl(protocol.OpRegister, body)
	if err != nil {
		return nil, err
	}
	op, b, err := protocol.ParseControl(wire)
	if err != nil || op != protocol.OpRegister {
		return nil, fmt.Errorf("control: parse failed: %v", err)
	}
	if b == nil {
		return nil, errors.New("control: body missing")
	}
	return &ControlVector{RegisterRequest: hex.EncodeToString(wire), Op: protocol.OpRegister}, nil
}

func verifyControlFraming(v *ControlVector) error {
	if v == nil {
		return errors.New("control-framing vector missing")
	}
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	op, _, err := protocol.ParseControl(h(v.RegisterRequest))
	if err != nil {
		return err
	}
	if op != v.Op || op != protocol.OpRegister {
		return errors.New("control: op code mismatch")
	}
	return nil
}

func genHandleProbe(p Party) (*HandleProbeVector, error) {
	encSPKI, _ := hex.DecodeString(p.EncryptionSPKI)
	body, err := protocol.EncodeHandleCheck(encSPKI, "fixture-handle")
	if err != nil {
		return nil, err
	}
	wire, err := protocol.EncodeControl(protocol.OpHandleCheck, body)
	if err != nil {
		return nil, err
	}
	if op, hb, err := protocol.ParseControl(wire); err != nil {
		return nil, err
	} else if op != protocol.OpHandleCheck {
		return nil, errors.New("handle probe: wrong op code")
	} else if spki, handle, err := protocol.ParseHandleCheck(hb); err != nil || handle != "fixture-handle" || !bytes.Equal(spki, encSPKI) {
		return nil, fmt.Errorf("handle probe: parse failed: %v", err)
	}
	return &HandleProbeVector{Request: hex.EncodeToString(wire), Handle: "fixture-handle"}, nil
}

func verifyHandleProbe(v *HandleProbeVector) error {
	if v == nil {
		return errors.New("handle-probe vector missing")
	}
	h := func(s string) []byte { b, _ := hex.DecodeString(s); return b }
	op, hb, err := protocol.ParseControl(h(v.Request))
	if err != nil {
		return err
	}
	if op != protocol.OpHandleCheck {
		return errors.New("handle probe: wrong op code")
	}
	spki, handle, err := protocol.ParseHandleCheck(hb)
	if err != nil {
		return err
	}
	if handle != v.Handle || len(spki) == 0 {
		return errors.New("handle probe: fields do not match the vector")
	}
	return nil
}

// ---------------------------------------------------------------------------
// SPT-012 backup container vectors (SPECIFICATION-1.1 §4.8). The container
// KATs use fixed salt/nonce so both implementations produce byte-identical
// envelopes; the fixture phrase for entropy 0xAB*32 is a pinned constant
// carried identically on both sides.
// ---------------------------------------------------------------------------

const backupFixturePhrase = "produce front turtle firm rival still push install " +
	"produce front turtle firm rival still push install " +
	"produce front turtle firm rival still push infant"

const (
	backupMagic          = "SPBC"
	backupFmt            = uint64(1)
	backupProfileSeed    = uint64(1)
	backupProfilePass    = uint64(2)
	backupKDFArgon2id    = uint64(1)
	backupKDFHKDF        = uint64(2)
	backupAEAD           = uint64(1)
	backupSeedInfo       = "Stillpost SPT/1.1 container seed-profile"
	backupPassphraseInfo = "Stillpost SPT/1.1 container passphrase-profile"
	backupPassphrase     = "correct horse battery staple"
	backupArgon2M        = uint32(65536)
	backupArgon2T        = uint32(3)
	backupArgon2P        = uint8(1)
	backupSaltLen        = 16
	backupNonceLen       = 12
)

type BackupVector struct {
	Entropy             string         `json:"entropy"`
	Phrase              string         `json:"phrase"`
	Passphrase          string         `json:"passphrase"`
	ContainerSeed       string         `json:"container_seed"`
	ContainerPassphrase string         `json:"container_passphrase"`
	Payload             map[string]any `json:"payload"`
	Created             uint64         `json:"created"`
	Generation          uint64         `json:"generation"`
}

func backupEntropy() []byte { return bytes.Repeat([]byte{0xAB}, 32) }

// backupPayloadJSON mirrors the Rust generator's fixture byte for byte
// (§4.5): text keys throughout; byte-shaped values are lowercase-hex text.
func backupPayloadJSON() map[string]any {
	ab := func(n int, b byte) string { return hex.EncodeToString(bytes.Repeat([]byte{b}, n)) }
	return map[string]any{
		"state_version": 1,
		"account":       map[string]any{"account_id": ab(48, 0xA1), "root_spki": ab(44, 0xA2), "manifest_epoch": 7},
		"contacts": []any{map[string]any{
			"account_id": ab(48, 0xB1), "root_spki": ab(44, 0xB2),
			"addresses": map[string]any{"relay.example.test": "sam"},
			"nickname":  "Sam", "verified": 1, "blocked": 0,
		}},
		"settings": map[string]any{"appearance.theme": "mocha", "compression.target_kib": 512},
		"conversations_meta": []any{map[string]any{
			"address": "sam@relay.example.test", "kind": 1, "ttl": 86400, "pinned": 1, "last_read": 42,
		}},
		"groups": []any{},
	}
}

func backupPayloadCBOR() (*cbor.Map, error) {
	// Byte-shaped values are lowercase-hex text inside the container payload
	// (SPECIFICATION-1.1 §4.5): the payload bridge is JSON-shaped, so raw
	// bytes are never carried.
	ab := func(n int, b byte) string { return hex.EncodeToString(bytes.Repeat([]byte{b}, n)) }
	return cbor.NewMap(
		cbor.KV{Key: "state_version", Val: uint64(1)},
		cbor.KV{Key: "account", Val: cbor.NewMap(
			cbor.KV{Key: "account_id", Val: ab(48, 0xA1)},
			cbor.KV{Key: "root_spki", Val: ab(44, 0xA2)},
			cbor.KV{Key: "manifest_epoch", Val: uint64(7)},
		)},
		cbor.KV{Key: "contacts", Val: []any{cbor.NewMap(
			cbor.KV{Key: "account_id", Val: ab(48, 0xB1)},
			cbor.KV{Key: "root_spki", Val: ab(44, 0xB2)},
			cbor.KV{Key: "addresses", Val: cbor.NewMap(cbor.KV{Key: "relay.example.test", Val: "sam"})},
			cbor.KV{Key: "nickname", Val: "Sam"},
			cbor.KV{Key: "verified", Val: uint64(1)},
			cbor.KV{Key: "blocked", Val: uint64(0)},
		)}},
		cbor.KV{Key: "settings", Val: cbor.NewMap(
			cbor.KV{Key: "appearance.theme", Val: "mocha"},
			cbor.KV{Key: "compression.target_kib", Val: uint64(512)},
		)},
		cbor.KV{Key: "conversations_meta", Val: []any{cbor.NewMap(
			cbor.KV{Key: "address", Val: "sam@relay.example.test"},
			cbor.KV{Key: "kind", Val: uint64(1)},
			cbor.KV{Key: "ttl", Val: uint64(86400)},
			cbor.KV{Key: "pinned", Val: uint64(1)},
			cbor.KV{Key: "last_read", Val: uint64(42)},
		)}},
		cbor.KV{Key: "groups", Val: []any{}},
	), nil
}

func backupCEK(profile uint64, secret, salt []byte) ([]byte, error) {
	switch profile {
	case backupProfileSeed:
		return hkdf.Key(sha256.New, secret, salt, backupSeedInfo, 32)
	case backupProfilePass:
		ikm := argon2.IDKey(secret, salt, backupArgon2T, backupArgon2M, backupArgon2P, 32)
		return hkdf.Key(sha256.New, ikm, salt, backupPassphraseInfo, 32)
	}
	return nil, errors.New("backup: unknown profile")
}

func backupSeal(profile uint64, secret, salt, nonce, plaintext []byte, created uint64, generation *uint64) ([]byte, error) {
	cek, err := backupCEK(profile, secret, salt)
	if err != nil {
		return nil, err
	}
	kdfID := backupKDFHKDF
	kv := []cbor.KV{{Key: uint64(0), Val: kdfID}}
	if profile == backupProfilePass {
		kv = []cbor.KV{
			{Key: uint64(0), Val: backupKDFArgon2id},
			{Key: uint64(1), Val: uint64(backupArgon2M)},
			{Key: uint64(2), Val: uint64(backupArgon2T)},
			{Key: uint64(3), Val: uint64(backupArgon2P)},
		}
	}
	header := cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: backupFmt},
		cbor.KV{Key: uint64(1), Val: profile},
		cbor.KV{Key: uint64(2), Val: cbor.NewMap(kv...)},
		cbor.KV{Key: uint64(3), Val: salt},
		cbor.KV{Key: uint64(4), Val: nonce},
		cbor.KV{Key: uint64(5), Val: backupAEAD},
		cbor.KV{Key: uint64(6), Val: created},
	)
	if generation != nil {
		header.Pairs = append(header.Pairs, cbor.KV{Key: uint64(7), Val: *generation})
	}
	headerBytes, err := cbor.Encode(header)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, append([]byte(backupMagic), headerBytes...))
	out := append([]byte(backupMagic), headerBytes...)
	return append(out, ct...), nil
}

func genBackup() (*BackupVector, error) {
	entropy := backupEntropy()
	salt := bytes.Repeat([]byte{0x11}, backupSaltLen)
	nonce := bytes.Repeat([]byte{0x22}, backupNonceLen)
	payload, err := backupPayloadCBOR()
	if err != nil {
		return nil, err
	}
	payloadBytes, err := cbor.Encode(payload)
	if err != nil {
		return nil, err
	}
	gen := uint64(3)
	cSeed, err := backupSeal(backupProfileSeed, entropy, salt, nonce, payloadBytes, fixtureCreated, &gen)
	if err != nil {
		return nil, err
	}
	cPass, err := backupSeal(backupProfilePass, []byte(backupPassphrase), salt, nonce, payloadBytes, fixtureCreated, nil)
	if err != nil {
		return nil, err
	}
	return &BackupVector{
		Entropy: hex.EncodeToString(entropy), Phrase: backupFixturePhrase, Passphrase: backupPassphrase,
		ContainerSeed: hex.EncodeToString(cSeed), ContainerPassphrase: hex.EncodeToString(cPass),
		Payload: backupPayloadJSON(), Created: fixtureCreated, Generation: 3,
	}, nil
}

// backupOpen decodes one container envelope with the given secret and
// returns the payload map. Everything shared with the wire path stays in
// the internal cbor package; the container itself is client-side, so the
// relay verifies it here rather than through serverkeys.
func backupOpen(containerHex string, secret []byte) (*cbor.Map, error) {
	raw, err := hex.DecodeString(containerHex)
	if err != nil {
		return nil, err
	}
	if len(raw) < 4+2 || string(raw[:4]) != backupMagic {
		return nil, errors.New("backup: not a Stillpost backup container")
	}
	headerVal, used, err := cbor.DecodePrefix(raw[4:])
	if err != nil {
		return nil, err
	}
	header, err := cbor.AsMap(headerVal)
	if err != nil {
		return nil, err
	}
	getBytes := func(label uint64) ([]byte, error) {
		v, ok := header.GetUint(label)
		if !ok {
			return nil, errors.New("backup: header missing label")
		}
		return cbor.AsBytes(v)
	}
	getUint := func(label uint64) (uint64, error) {
		v, ok := header.GetUint(label)
		if !ok {
			return 0, errors.New("backup: header missing label")
		}
		return cbor.AsUint(v)
	}
	fmt_, err := getUint(0)
	if err != nil {
		return nil, err
	}
	if fmt_ != backupFmt {
		return nil, errors.New("backup: unsupported container format")
	}
	profile, err := getUint(1)
	if err != nil {
		return nil, err
	}
	salt, err := getBytes(3)
	if err != nil {
		return nil, err
	}
	nonce, err := getBytes(4)
	if err != nil {
		return nil, err
	}
	aead, err := getUint(5)
	if err != nil {
		return nil, err
	}
	if aead != backupAEAD || len(salt) != backupSaltLen || len(nonce) != backupNonceLen {
		return nil, errors.New("backup: header aead or salt/nonce invalid")
	}
	cek, err := backupCEK(profile, secret, salt)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	pt, err := gcm.Open(nil, nonce, raw[4+used:], raw[:4+used])
	if err != nil {
		return nil, errors.New("backup: wrong key, or the container is corrupt")
	}
	payloadVal, err := cbor.Decode(pt)
	if err != nil {
		return nil, err
	}
	return cbor.AsMap(payloadVal)
}

// backupSpotChecks compares the decoded payload against the vector's JSON
// payload at representative spots (full JSON↔CBOR mirroring is not the
// point of a container KAT; the fields are).
func backupSpotChecks(payload *cbor.Map, want map[string]any) error {
	sv, ok := payload.Get("state_version")
	if !ok {
		return errors.New("backup: payload missing state_version")
	}
	if n, err := cbor.AsUint(sv); err != nil || n != 1 {
		return errors.New("backup: payload state_version mismatch")
	}
	av, ok := payload.Get("account")
	if !ok {
		return errors.New("backup: payload missing account")
	}
	am, err := cbor.AsMap(av)
	if err != nil {
		return err
	}
	idv, _ := am.Get("account_id")
	aid, err := cbor.AsText(idv)
	if err != nil {
		return err
	}
	wantAccount, _ := want["account"].(map[string]any)
	if aid != wantAccount["account_id"] {
		return errors.New("backup: payload account_id mismatch")
	}
	return nil
}

func verifyBackup(v *BackupVector) error {
	if v == nil {
		return errors.New("backup vector missing")
	}
	entropy := backupEntropy()
	if v.Phrase != backupFixturePhrase {
		return errors.New("backup: phrase does not match the fixture")
	}
	if v.Entropy != hex.EncodeToString(entropy) {
		return errors.New("backup: entropy does not match the fixture")
	}
	if err := backupSpotChecks(mustOpen(v.ContainerSeed, entropy), v.Payload); err != nil {
		return err
	}
	if err := backupSpotChecks(mustOpen(v.ContainerPassphrase, []byte(backupPassphrase)), v.Payload); err != nil {
		return err
	}
	// Negatives: wrong secrets and a tampered header byte.
	if _, err := backupOpen(v.ContainerSeed, bytes.Repeat([]byte{1}, 32)); err == nil {
		return errors.New("backup: wrong seed must fail")
	}
	if _, err := backupOpen(v.ContainerPassphrase, []byte("nope")); err == nil {
		return errors.New("backup: wrong passphrase must fail")
	}
	raw, _ := hex.DecodeString(v.ContainerSeed)
	raw[6] ^= 0x01
	if _, err := backupOpen(hex.EncodeToString(raw), entropy); err == nil {
		return errors.New("backup: tampered header must fail")
	}
	return nil
}

func mustOpen(containerHex string, secret []byte) *cbor.Map {
	m, err := backupOpen(containerHex, secret)
	if err != nil {
		panic(err)
	}
	return m
}

// ---------------------------------------------------------------------------
// SPT/1.1 vectors: MANIFEST_UPDATE set, flagged prekey record, flagged
// peer message (sections 5-7).
// ---------------------------------------------------------------------------

func genSPT1_1(p Party, k *keys) (*SPT1_1Vector, error) {
	const epoch = 9
	const validUntil = fixtureCreated + 30*86400
	aID, _ := hex.DecodeString(p.AccountID)
	signSPKI, _ := hex.DecodeString(p.SigningSPKI)
	encSPKI, _ := hex.DecodeString(p.EncryptionSPKI)
	rootSPKI, _ := hex.DecodeString(p.RootSPKI)
	dev1 := bytes.Repeat([]byte{0xA1}, 16)
	dev2 := bytes.Repeat([]byte{0xA2}, 16)
	rootKID := cryptox.Fingerprint(rootSPKI)
	signKID := cryptox.Fingerprint(signSPKI)

	mk := func(device []byte, status uint64) (string, error) {
		payload, err := protocol.EncodeManifest(&protocol.Manifest{
			ProtocolVersion: 1, AccountID: aID, DeviceID: device,
			SigningFingerprint: cryptox.Fingerprint(signSPKI), EncryptionFingerprint: cryptox.Fingerprint(encSPKI),
			CreatedAt: fixtureCreated, Epoch: epoch, Status: status,
			ValidFrom: fixtureCreated, ValidUntil: validUntil,
		})
		if err != nil {
			return "", err
		}
		c, err := cose.Sign(k.root, rootKID, payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(c), nil
	}
	m1, err := mk(dev1, protocol.DeviceStatusActive)
	if err != nil {
		return nil, err
	}
	m2, err := mk(dev2, protocol.DeviceStatusRevoked)
	if err != nil {
		return nil, err
	}

	mkPrekey := func(lastResort uint64, ttl uint64) (string, error) {
		prekeyID := bytes.Repeat([]byte{0xA3}, 16)
		spki, _ := hex.DecodeString(p.EncryptionSPKI)
		payload, err := protocol.EncodePrekeyRecord(&protocol.PrekeyRecord{
			AccountID: aID, DeviceID: dev1, PrekeyID: prekeyID, SPKI: spki,
			CreatedAt: fixtureCreated, ExpiresAt: fixtureCreated + ttl, LastResort: lastResort,
		})
		if err != nil {
			return "", err
		}
		c, err := cose.Sign(k.sign, signKID, payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(c), nil
	}
	flagged, err := mkPrekey(1, 90*86400)
	if err != nil {
		return nil, err
	}
	ordinary, err := mkPrekey(0, 7*86400)
	if err != nil {
		return nil, err
	}

	conv, err := cryptox.ConversationID(aID, bytes.Repeat([]byte{0xB2}, 48))
	if err != nil {
		return nil, err
	}
	pm, err := protocol.EncodePeerMessage(&protocol.PeerMessage{
		ConversationID: conv, ContentType: protocol.PeerContentText,
		CreatedAt: fixtureCreated, Text: "last-resort", LastResort: 1,
	})
	if err != nil {
		return nil, err
	}

	v := &SPT1_1Vector{}
	v.ManifestUpdate.Epoch = epoch
	v.ManifestUpdate.ValidUntil = validUntil
	v.ManifestUpdate.RootSPKI = p.RootSPKI
	v.ManifestUpdate.Manifests = []string{m1, m2}
	v.ManifestUpdate.Statuses = []uint64{protocol.DeviceStatusActive, protocol.DeviceStatusRevoked}
	v.PrekeyFlag.Flagged = flagged
	v.PrekeyFlag.Ordinary = ordinary
	v.PrekeyFlag.SigningSPKI = p.SigningSPKI
	v.PeerMessageLastResort = hex.EncodeToString(pm)
	sync, err := genSyncVector()
	if err != nil {
		return nil, err
	}
	v.Sync = sync
	v.Services = genServices()
	v.Discovery = genDiscovery()
	return v, nil
}

// The §13 discovery record parser, mirrored from the Rust core so both
// implementations agree on the string work (§13.4). The lookup itself is
// platform code; only this parsing is fixed.
func parseDiscovery(records []string) *DiscoveryOut {
	for _, raw := range records {
		if d := parseDiscoveryOne(raw); d != nil {
			return d
		}
	}
	return nil
}

func parseDiscoveryOne(raw string) *DiscoveryOut {
	root, endpoint, serves, label := "", "", "", ""
	var rootSet, endpointSet, servesSet, labelSet, first bool = false, false, false, false, true
	for _, pair := range strings.Fields(raw) {
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			return nil
		}
		if first {
			if k != "v" || v != "spt1" {
				return nil
			}
			first = false
			continue
		}
		switch k {
		case "root":
			v = strings.ToLower(v)
			if len(v) != 96 || !allHex(v) || rootSet {
				return nil
			}
			root, rootSet = v, true
		case "endpoint":
			if !validOrigin(v) || endpointSet {
				return nil
			}
			endpoint, endpointSet = v, true
		case "serves":
			if !validHost(v) || servesSet {
				return nil
			}
			serves, servesSet = v, true
		case "label":
			if v == "" || len(v) > 64 || !allGraphic(v) || labelSet {
				return nil
			}
			label, labelSet = v, true
		}
	}
	if !rootSet || first || (endpointSet && servesSet) {
		return nil
	}
	out := &DiscoveryOut{Root: root}
	if endpointSet {
		out.Endpoint = &endpoint
	}
	if servesSet {
		out.Serves = &serves
	}
	if labelSet {
		out.Label = &label
	}
	return out
}

func allHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9') && !(c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// allGraphic is Rust's `char::is_ascii_graphic` (0x21..=0x7e), not the
// wider "printable" idea: a label is ASCII only. Accepting non-ASCII here
// made Go accept records Rust refuses (§13.4 interop).
func allGraphic(s string) bool {
	for _, r := range s {
		if r < 0x21 || r > 0x7e {
			return false
		}
	}
	return true
}

// asciiEqualFold is Rust's `eq_ignore_ascii_case`: byte-for-byte length,
// ASCII case folding only. strings.EqualFold also folds non-ASCII
// (`httpſ` -> `https`, Kelvin K -> k), which Rust refuses.
func asciiEqualFold(s, t string) bool {
	if len(s) != len(t) {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != t[i] {
			return false
		}
	}
	return true
}

func validOrigin(v string) bool {
	scheme, rest, ok := strings.Cut(v, "://")
	if !ok || !asciiEqualFold(scheme, "https") {
		return false
	}
	return validHostPort(rest)
}

func validHostPort(v string) bool {
	h, p, ok := strings.Cut(v, ":")
	// Rust's rsplit_once takes the LAST colon; mirror it.
	if i := strings.LastIndex(v, ":"); i >= 0 {
		h, p = v[:i], v[i+1:]
		if p == "" || len(p) > 5 || !allDigits(p) || !validHost(h) {
			return false
		}
		return true
	}
	_ = h
	_ = p
	_ = ok
	return validHost(v)
}

func allDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func validHost(v string) bool {
	if v == "" || len(v) > 253 {
		return false
	}
	for _, label := range strings.Split(v, ".") {
		if label == "" || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

const discoveryRoot = "402eb96376a4d1d95e94fab89ad88cae8c4f30a7cbac077696bcae89cbba39f1e8cf7f79c05a7801d7395c4fa83845af"

// verifyDiscovery re-parses each §13.4 case with the local parser and
// compares against the vector's recorded outcome.
func verifyDiscovery(cases []DiscoveryCase) error {
	for _, c := range cases {
		got := parseDiscovery(c.Records)
		switch {
		case got == nil && c.Out == nil:
			// both refuse: fine
		case got != nil && c.Out != nil:
			if got.Root != c.Out.Root ||
				strEq(got.Endpoint, c.Out.Endpoint) != nil ||
				strEq(got.Serves, c.Out.Serves) != nil ||
				strEq(got.Label, c.Out.Label) != nil {
				return fmt.Errorf("discovery: case %s parse mismatch", c.Name)
			}
		default:
			return fmt.Errorf("discovery: case %s presence mismatch", c.Name)
		}
	}
	return nil
}

// strEq reports nil when both pointers agree (both nil, or same value);
// otherwise a mismatch error for the field name.
func strEq(got, want *string) error {
	switch {
	case got == nil && want == nil:
		return nil
	case got != nil && want != nil && *got == *want:
		return nil
	default:
		return errors.New("field mismatch")
	}
}

func genDiscovery() []DiscoveryCase {
	str := func(s string) *string { return &s }
	cases := []DiscoveryCase{
		{"forward", []string{"v=spt1 root=" + discoveryRoot + " endpoint=https://relay.example.org"}, &DiscoveryOut{Root: discoveryRoot, Endpoint: str("https://relay.example.org")}},
		{"forward_extra_keys", []string{"v=spt1 root=" + discoveryRoot + " endpoint=https://relay.example.org future=whatever"}, &DiscoveryOut{Root: discoveryRoot, Endpoint: str("https://relay.example.org")}},
		{"forward_root_upper", []string{"v=spt1 root=" + strings.ToUpper(discoveryRoot) + " endpoint=https://relay.example.org"}, &DiscoveryOut{Root: discoveryRoot, Endpoint: str("https://relay.example.org")}},
		{"reverse", []string{"v=spt1 root=" + discoveryRoot + " serves=example.org label=Stillpost"}, &DiscoveryOut{Root: discoveryRoot, Serves: str("example.org"), Label: str("Stillpost")}},
		{"reverse_no_label", []string{"v=spt1 root=" + discoveryRoot + " serves=example.org"}, &DiscoveryOut{Root: discoveryRoot, Serves: str("example.org")}},
		{"first_valid_wins", []string{"not a record", "v=spt1 root=" + discoveryRoot + " endpoint=https://relay.example.org"}, &DiscoveryOut{Root: discoveryRoot, Endpoint: str("https://relay.example.org")}},
		{"missing_version", []string{"root=" + discoveryRoot + " endpoint=https://relay.example.org"}, nil},
		{"unknown_version", []string{"v=spt2 root=" + discoveryRoot + " endpoint=https://relay.example.org"}, nil},
		{"bad_root", []string{"v=spt1 root=402e endpoint=https://relay.example.org"}, nil},
		{"missing_root", []string{"v=spt1 endpoint=https://relay.example.org"}, nil},
		{"both_roles", []string{"v=spt1 root=" + discoveryRoot + " endpoint=https://relay.example.org serves=example.org"}, nil},
		{"malformed_endpoint", []string{"v=spt1 root=" + discoveryRoot + " endpoint=relay.example.org"}, nil},
		{"bad_label", []string{"v=spt1 root=" + discoveryRoot + " serves=example.org label="}, nil},
		// Unicode edges: the label is ASCII graphic only and the scheme is
		// ASCII case-insensitive (§13.4). Both parsers must refuse these.
		{"label_non_ascii", []string{"v=spt1 root=" + discoveryRoot + " serves=example.org label=Stillpöst"}, nil},
		{"label_emoji", []string{"v=spt1 root=" + discoveryRoot + " serves=example.org label=Stillpost 🙂"}, nil},
		{"label_nbsp", []string{"v=spt1 root=" + discoveryRoot + " serves=example.org label=Stillpost\u00a0x"}, nil},
		{"endpoint_scheme_fold", []string{"v=spt1 root=" + discoveryRoot + " endpoint=httpſ://relay.example.org"}, nil},
		{"endpoint_scheme_non_ascii", []string{"v=spt1 root=" + discoveryRoot + " endpoint=ｈttps://relay.example.org"}, nil},
		{"serves_non_ascii", []string{"v=spt1 root=" + discoveryRoot + " serves=exämple.org"}, nil},
		{"no_records", []string{}, nil},
	}
	return cases
}

// SPT/1.1 §8 sync vectors (§8.9): the sync control bodies and responses,
// plus the seed-profile container round trip through the slot. The blob
// reuses the backup fixture's seed-profile container (generation 3, §4.8).
type SyncVector struct {
	Generation       uint64 `json:"generation"`
	Blob             string `json:"blob"`
	PutRequest       string `json:"put_request"`
	GetRequestLatest string `json:"get_request_latest"`
	GetRequestGen    string `json:"get_request_gen"`
	PutResponse      string `json:"put_response"`
	GetResponse      string `json:"get_response"`
	RegisterMinEpoch string `json:"register_min_epoch"`
}

func genSyncVector() (*SyncVector, error) {
	bv, err := genBackup()
	if err != nil {
		return nil, err
	}
	blob, err := hex.DecodeString(bv.ContainerSeed)
	if err != nil {
		return nil, err
	}
	gen := bv.Generation
	enc := func(m *cbor.Map) (string, error) {
		b, err := cbor.Encode(m)
		if err != nil {
			return "", err
		}
		return hex.EncodeToString(b), nil
	}
	out := &SyncVector{Generation: gen, Blob: bv.ContainerSeed}
	if out.PutRequest, err = enc(cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: gen},
		cbor.KV{Key: uint64(1), Val: blob},
	)); err != nil {
		return nil, err
	}
	if out.GetRequestLatest, err = enc(cbor.NewMap()); err != nil {
		return nil, err
	}
	if out.GetRequestGen, err = enc(cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(1)})); err != nil {
		return nil, err
	}
	if out.PutResponse, err = enc(cbor.NewMap(cbor.KV{Key: uint64(0), Val: gen})); err != nil {
		return nil, err
	}
	if out.GetResponse, err = enc(cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: gen},
		cbor.KV{Key: uint64(1), Val: blob},
	)); err != nil {
		return nil, err
	}
	if out.RegisterMinEpoch, err = enc(cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(12)})); err != nil {
		return nil, err
	}
	return out, nil
}

func verifySPT1_1(v *SPT1_1Vector) error {
	if v == nil {
		return errors.New("spt1_1: vector missing")
	}
	if err := verifyDiscovery(v.Discovery); err != nil {
		return err
	}
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			panic(err)
		}
		return b
	}
	rootPub, err := cryptox.ParseMLDSASPKI(h(v.ManifestUpdate.RootSPKI))
	if err != nil {
		return fmt.Errorf("spt1_1: root spki: %w", err)
	}
	if len(v.ManifestUpdate.Manifests) != 2 || len(v.ManifestUpdate.Statuses) != 2 {
		return errors.New("spt1_1: manifest set must hold two devices")
	}
	for i, mh := range v.ManifestUpdate.Manifests {
		ms, err := cose.Parse(h(mh))
		if err != nil {
			return fmt.Errorf("spt1_1: manifest %d: %w", i, err)
		}
		if err := ms.Verify(rootPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
			return fmt.Errorf("spt1_1: manifest %d: %w", i, err)
		}
		mf, err := protocol.ParseManifest(ms.Payload)
		if err != nil {
			return fmt.Errorf("spt1_1: manifest %d: %w", i, err)
		}
		if mf.Epoch != v.ManifestUpdate.Epoch || mf.ValidUntil != v.ManifestUpdate.ValidUntil {
			return fmt.Errorf("spt1_1: manifest %d fields differ from the vector", i)
		}
		if mf.Status != v.ManifestUpdate.Statuses[i] {
			return fmt.Errorf("spt1_1: manifest %d status differs", i)
		}
		if mf.Status == protocol.DeviceStatusActive && mf.DeviceID[0] != 0xA1 {
			return errors.New("spt1_1: active manifest must be device A1")
		}
		if mf.Status == protocol.DeviceStatusRevoked && mf.DeviceID[0] != 0xA2 {
			return errors.New("spt1_1: revoked manifest must be device A2")
		}
	}
	signPub, err := cryptox.ParseMLDSASPKI(h(v.PrekeyFlag.SigningSPKI))
	if err != nil {
		return fmt.Errorf("spt1_1: signing spki: %w", err)
	}
	for _, c := range []struct {
		name string
		raw  string
		want uint64
	}{{"flagged", v.PrekeyFlag.Flagged, 1}, {"ordinary", v.PrekeyFlag.Ordinary, 0}} {
		rs, err := cose.Parse(h(c.raw))
		if err != nil {
			return fmt.Errorf("spt1_1: prekey %s: %w", c.name, err)
		}
		if err := rs.Verify(signPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
			return fmt.Errorf("spt1_1: prekey %s: %w", c.name, err)
		}
		rec, err := protocol.ParsePrekeyRecord(rs.Payload)
		if err != nil {
			return fmt.Errorf("spt1_1: prekey %s: %w", c.name, err)
		}
		if rec.LastResort != c.want {
			return fmt.Errorf("spt1_1: prekey %s label 6 mismatch", c.name)
		}
	}
	pm, err := protocol.ParsePeerMessage(h(v.PeerMessageLastResort))
	if err != nil {
		return fmt.Errorf("spt1_1: peer message: %w", err)
	}
	if pm.LastResort != 1 {
		return errors.New("spt1_1: peer message label 12 must be 1")
	}
	if err := verifySyncVector(v.Sync); err != nil {
		return err
	}
	if err := verifyServices(v.Services); err != nil {
		return err
	}
	return nil
}

// verifySyncVector checks the §8 sync fixtures (§8.9): the control bodies
// and responses for SYNC_PUT/SYNC_GET, the REGISTER min-epoch body, and the
// seed-profile container round trip through the slot.
func verifySyncVector(v *SyncVector) error {
	if v == nil {
		return errors.New("spt1_1: sync vector missing")
	}
	if v.Generation == 0 || v.Blob == "" {
		return errors.New("spt1_1: sync generation/blob missing")
	}
	h := func(s string) []byte {
		b, err := hex.DecodeString(s)
		if err != nil {
			panic(err)
		}
		return b
	}
	dec := func(name, s string) (*cbor.Map, error) {
		raw, err := cbor.Decode(h(s))
		if err != nil {
			return nil, fmt.Errorf("spt1_1: sync %s: %w", name, err)
		}
		m, err := cbor.AsMap(raw)
		if err != nil {
			return nil, fmt.Errorf("spt1_1: sync %s: %w", name, err)
		}
		return m, nil
	}
	getUint := func(m *cbor.Map, label uint64) uint64 {
		val, ok := m.GetUint(label)
		if !ok {
			panic(fmt.Sprintf("spt1_1: sync label %d missing", label))
		}
		u, err := cbor.AsUint(val)
		if err != nil {
			panic(err)
		}
		return u
	}
	getBytes := func(m *cbor.Map, label uint64) []byte {
		val, ok := m.GetUint(label)
		if !ok {
			panic(fmt.Sprintf("spt1_1: sync label %d missing", label))
		}
		b, err := cbor.AsBytes(val)
		if err != nil {
			panic(err)
		}
		return b
	}
	put, err := dec("put_request", v.PutRequest)
	if err != nil {
		return err
	}
	if getUint(put, 0) != v.Generation || !bytes.Equal(getBytes(put, 1), h(v.Blob)) {
		return errors.New("spt1_1: sync put_request fields differ from the vector")
	}
	latest, err := dec("get_request_latest", v.GetRequestLatest)
	if err != nil {
		return err
	}
	if len(latest.Pairs) != 0 {
		return errors.New("spt1_1: sync get_request_latest must be empty")
	}
	getGen, err := dec("get_request_gen", v.GetRequestGen)
	if err != nil {
		return err
	}
	if getUint(getGen, 0) != 1 {
		return errors.New("spt1_1: sync get_request_gen must request generation 1")
	}
	putResp, err := dec("put_response", v.PutResponse)
	if err != nil {
		return err
	}
	if getUint(putResp, 0) != v.Generation {
		return errors.New("spt1_1: sync put_response generation differs")
	}
	getResp, err := dec("get_response", v.GetResponse)
	if err != nil {
		return err
	}
	if getUint(getResp, 0) != v.Generation || !bytes.Equal(getBytes(getResp, 1), h(v.Blob)) {
		return errors.New("spt1_1: sync get_response fields differ from the vector")
	}
	minEpoch, err := dec("register_min_epoch", v.RegisterMinEpoch)
	if err != nil {
		return err
	}
	if getUint(minEpoch, 0) == 0 {
		return errors.New("spt1_1: register_min_epoch body must carry a nonzero epoch")
	}
	header, err := backupOpen(v.Blob, backupEntropy())
	if err != nil {
		return fmt.Errorf("spt1_1: sync blob does not open with the seed: %w", err)
	}
	if header == nil {
		return errors.New("spt1_1: sync blob payload missing")
	}
	// The gen label lives in the (AEAD-protected) header; peek it from the
	// envelope and rely on backupOpen above for authentication.
	raw := h(v.Blob)
	headerVal, _, err := cbor.DecodePrefix(raw[4:])
	if err != nil {
		return fmt.Errorf("spt1_1: sync blob header: %w", err)
	}
	headerMap, err := cbor.AsMap(headerVal)
	if err != nil {
		return fmt.Errorf("spt1_1: sync blob header: %w", err)
	}
	genVal, ok := headerMap.GetUint(7)
	if !ok {
		return errors.New("spt1_1: sync blob header missing gen label 7")
	}
	if gen, err := cbor.AsUint(genVal); err != nil || gen != v.Generation {
		return errors.New("spt1_1: sync blob gen differs from the vector")
	}
	return nil
}

// padLadder is the first 32 ladder buckets (§10.1), exact integer
// arithmetic shared with the Rust generator.
func padLadder() []uint64 {
	ladder := make([]uint64, 0, 32)
	b := pad.PadBase
	for i := 0; i < 32; i++ {
		ladder = append(ladder, b)
		b = pad.NextBucket(b)
	}
	return ladder
}

func padPtr(v uint64) *uint64 { return &v }

// padVector mirrors the Rust §10 generator: the ladder, a deterministic
// padded TEXT content, and padded last chunks under a fixed manifest.
func genPad() (*PadVector, error) {
	v := &PadVector{Ladder: padLadder()}
	for _, len := range []uint64{1, 1023, 1024, 1025, 2000, 5000, 70000, 1_000_000, 5_000_000, 20_000_000, 30_000_000} {
		c := PadBucketCase{In: len}
		if b, ok := pad.Bucket(len); ok {
			c.Out = padPtr(b)
		}
		v.Buckets = append(v.Buckets, c)
	}
	conv := bytes.Repeat([]byte{7}, 48)
	pm := &protocol.PeerMessage{
		ConversationID:     conv,
		ContentType:        protocol.PeerContentText,
		CreatedAt:          fixtureCreated,
		Text:               "padding",
		SenderAccountID:    bytes.Repeat([]byte{1}, 48),
		SenderDeviceID:     bytes.Repeat([]byte{2}, 16),
		RecipientAccountID: bytes.Repeat([]byte{3}, 48),
		RecipientDeviceID:  bytes.Repeat([]byte{4}, 16),
		MessageID:          bytes.Repeat([]byte{5}, 16),
	}
	bare, err := protocol.EncodePeerMessage(pm)
	if err != nil {
		return nil, err
	}
	bucket, n, err := pad.For(uint64(len(bare)))
	if err != nil {
		return nil, err
	}
	pm.Pad = make([]byte, n)
	encoded, err := protocol.EncodePeerMessage(pm)
	if err != nil {
		return nil, err
	}
	v.Content = PadContent{BareLen: uint64(len(bare)), Bucket: bucket, PadLen: n, Encoded: hex.EncodeToString(encoded)}

	fileKey := bytes.Repeat([]byte{2}, 32)
	noncePrefix := bytes.Repeat([]byte{3}, 8)
	pattern := func(size uint64) []byte {
		pt := make([]byte, size)
		for i := range pt {
			pt[i] = byte(i % 251)
		}
		return pt
	}
	for _, size := range []uint64{500, 1_500_000, attachment.ChunkSize} {
		pt := pattern(size)
		d := sha512.Sum384(pt)
		count := attachment.ChunksFor(size)
		tail := size - attachment.ChunkSize*(count-1)
		target, _ := pad.Bucket(tail)
		if target > attachment.ChunkSize {
			target = attachment.ChunkSize
		}
		m := &attachment.Manifest{
			FileID: bytes.Repeat([]byte{1}, 16), FileKey: fileKey, NoncePrefix: noncePrefix,
			Size: size, Digest: d[:], Name: "padded.bin", MediaType: "application/octet-stream",
			ExpiresAt: fixtureCreated + 7*86400,
		}
		c := PadChunk{Size: size, Tail: tail}
		if target > tail {
			m.PaddedSize = attachment.ChunkSize*(count-1) + target
			c.PaddedSize = padPtr(m.PaddedSize)
		}
		mh, err := m.Hash()
		if err != nil {
			return nil, err
		}
		c.ManifestHash = hex.EncodeToString(mh)
		sealed, err := m.Seal(count-1, pt[size-tail:])
		if err != nil {
			return nil, err
		}
		c.SealedLast = hex.EncodeToString(sealed)
		v.Chunks = append(v.Chunks, c)
	}
	return v, nil
}

// verifyPad checks the §10 vectors: the ladder and bucket table match,
// the padded content is reproduced byte for byte (all-zero pad, bucket
// length), and the padded chunks seal identically and truncate to the
// true tail on open.
func verifyPad(v *PadVector) error {
	if v == nil {
		return errors.New("pad: vectors missing")
	}
	if !slices.Equal(v.Ladder, padLadder()) {
		return errors.New("pad: ladder differs")
	}
	for _, c := range v.Buckets {
		b, ok := pad.Bucket(c.In)
		if (c.Out == nil) != !ok || (ok && *c.Out != b) {
			return fmt.Errorf("pad: bucket for %d differs", c.In)
		}
	}
	conv := bytes.Repeat([]byte{7}, 48)
	pm := &protocol.PeerMessage{
		ConversationID:     conv,
		ContentType:        protocol.PeerContentText,
		CreatedAt:          fixtureCreated,
		Text:               "padding",
		SenderAccountID:    bytes.Repeat([]byte{1}, 48),
		SenderDeviceID:     bytes.Repeat([]byte{2}, 16),
		RecipientAccountID: bytes.Repeat([]byte{3}, 48),
		RecipientDeviceID:  bytes.Repeat([]byte{4}, 16),
		MessageID:          bytes.Repeat([]byte{5}, 16),
	}
	bare, err := protocol.EncodePeerMessage(pm)
	if err != nil {
		return err
	}
	if v.Content.BareLen != uint64(len(bare)) {
		return errors.New("pad: bare length differs")
	}
	bucket, n, err := pad.For(uint64(len(bare)))
	if err != nil {
		return err
	}
	if v.Content.Bucket != bucket || v.Content.PadLen != n {
		return errors.New("pad: bucket or pad length differs")
	}
	pm.Pad = make([]byte, n)
	encoded, err := protocol.EncodePeerMessage(pm)
	if err != nil {
		return err
	}
	if hex.EncodeToString(encoded) != v.Content.Encoded {
		return errors.New("pad: padded content bytes differ")
	}
	if uint64(len(encoded)) != bucket {
		return errors.New("pad: encoded content is not the bucket length")
	}
	fileKey := bytes.Repeat([]byte{2}, 32)
	noncePrefix := bytes.Repeat([]byte{3}, 8)
	for _, c := range v.Chunks {
		pt := make([]byte, c.Size)
		for i := range pt {
			pt[i] = byte(i % 251)
		}
		d := sha512.Sum384(pt)
		count := attachment.ChunksFor(c.Size)
		m := &attachment.Manifest{
			FileID: bytes.Repeat([]byte{1}, 16), FileKey: fileKey, NoncePrefix: noncePrefix,
			Size: c.Size, Digest: d[:], Name: "padded.bin", MediaType: "application/octet-stream",
			ExpiresAt: fixtureCreated + 7*86400, PaddedSize: 0,
		}
		if c.PaddedSize != nil {
			m.PaddedSize = *c.PaddedSize
		}
		mh, err := m.Hash()
		if err != nil {
			return err
		}
		if hex.EncodeToString(mh) != c.ManifestHash {
			return errors.New("pad: padded manifest hash differs")
		}
		sealed, err := m.Seal(count-1, pt[c.Size-c.Tail:])
		if err != nil {
			return err
		}
		if hex.EncodeToString(sealed) != c.SealedLast {
			return errors.New("pad: sealed last chunk differs")
		}
		got, err := m.Open(count-1, sealed)
		if err != nil {
			return err
		}
		if c.PaddedSize != nil && uint64(len(got)) != *c.PaddedSize-attachment.ChunkSize*(count-1) {
			return errors.New("pad: opened chunk is not the padded length")
		}
		// got is the padded last chunk: the true tail is its prefix.
		tail := got[:c.Tail]
		if !bytes.Equal(tail, pt[c.Size-c.Tail:]) {
			return errors.New("pad: opened tail differs")
		}
	}
	return nil
}

// genServices mirrors the Rust §12 generator: the registered wire shapes
// as CBOR constants.
func genServices() *ServicesVector {
	q, _ := cbor.Encode(cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(123456789)}, cbor.KV{Key: uint64(1), Val: uint64(68719476736)}))
	rl, _ := cbor.Encode(cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(120)}))
	sr, _ := cbor.Encode(cbor.NewMap(cbor.KV{Key: uint64(0), Val: bytes.Repeat([]byte{0}, 52)}))
	ss, _ := cbor.Encode(cbor.NewMap(cbor.KV{Key: uint64(0), Val: []any{}}, cbor.KV{Key: uint64(1), Val: uint64(42)}, cbor.KV{Key: uint64(2), Val: bytes.Repeat([]byte{0}, 52)}))
	return &ServicesVector{
		QuotaResponse:     hex.EncodeToString(q),
		RateLimitedBody:   hex.EncodeToString(rl),
		SubscribeRequest:  hex.EncodeToString(sr),
		SubscribeResponse: hex.EncodeToString(ss),
	}
}

// verifyServices checks the §12 shapes reproduce byte-identically.
func verifyServices(v *ServicesVector) error {
	if v == nil {
		return errors.New("spt1_1: services missing")
	}
	want := genServices()
	if v.QuotaResponse != want.QuotaResponse {
		return errors.New("spt1_1: quota_response differs")
	}
	if v.RateLimitedBody != want.RateLimitedBody {
		return errors.New("spt1_1: rate_limited_body differs")
	}
	if v.SubscribeRequest != want.SubscribeRequest {
		return errors.New("spt1_1: subscribe_request differs")
	}
	if v.SubscribeResponse != want.SubscribeResponse {
		return errors.New("spt1_1: subscribe_response differs")
	}
	return nil
}
