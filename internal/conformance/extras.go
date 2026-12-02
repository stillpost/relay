package conformance

// Vectors for the extension and media formats that the original envelope
// fixture did not cover: attachments (§14), the KEKRecipientInfo CMS form
// (§32.1.6) and group-call signals sealed under a call-derived key (§16.7,
// §16.8). Each implementation generates these and verifies the other's.

import (
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/stillpost/relay/internal/attachment"
	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/cms"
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
	Attachment *AttachmentVector `json:"attachment,omitempty"`
	KEK        *KEKVector        `json:"kek_cms,omitempty"`
	CallSignal *CallVector       `json:"call_signal,omitempty"`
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

func generateExtras() (Extras, error) {
	var x Extras
	var err error
	if x.Attachment, err = genAttachment(); err != nil {
		return x, err
	}
	if x.KEK, err = genKEK(); err != nil {
		return x, err
	}
	x.CallSignal, err = genCall()
	return x, err
}

func verifyExtras(x Extras) error {
	if err := verifyAttachment(x.Attachment); err != nil {
		return err
	}
	if err := verifyKEK(x.KEK); err != nil {
		return err
	}
	return verifyCall(x.CallSignal)
}
