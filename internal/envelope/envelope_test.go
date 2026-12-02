package envelope

import (
	"bytes"
	"crypto/mldsa"
	"testing"

	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/cose"
	"github.com/stillpost/relay/internal/cryptox"
	"github.com/stillpost/relay/internal/identity"
)

func newSigner(t *testing.T) (*mldsa.PrivateKey, []byte) {
	t.Helper()
	seed, err := cryptox.NewMLDSA87Seed()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := cryptox.MLDSA87FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	return sk, cryptox.MLDSASPKI(sk.PublicKey())
}

func newDeviceEnv(t *testing.T) *Envelope {
	t.Helper()
	acct := bytes.Repeat([]byte{7}, 48)
	dev, err := identity.NewID128()
	if err != nil {
		t.Fatal(err)
	}
	msgID, _ := identity.NewID128()
	return &Envelope{
		Class:              ClassPeerMessage,
		MessageID:          msgID,
		SenderAccountID:    acct,
		SenderDeviceID:     dev,
		RecipientAccountID: bytes.Repeat([]byte{9}, 48),
		RecipientDeviceID:  append([]byte(nil), dev...),
		CreatedAt:          1000,
		ExpiresAt:          1600,
		CMS:                []byte("cms-placeholder"),
	}
}

func TestBuildAndOpenRoundTrip(t *testing.T) {
	sk, spki := newSigner(t)
	env := newDeviceEnv(t)
	cms := []byte("fake-cms-der")
	blob, err := Build(env, cms, sk)
	if err != nil {
		t.Fatal(err)
	}
	got, s1, err := Open(blob)
	if err != nil {
		t.Fatal(err)
	}
	if got.Class != ClassPeerMessage ||
		!bytes.Equal(got.MessageID, env.MessageID) ||
		!bytes.Equal(got.SenderAccountID, env.SenderAccountID) ||
		!bytes.Equal(got.RecipientDeviceID, env.RecipientDeviceID) ||
		!bytes.Equal(got.CMS, cms) ||
		got.CreatedAt != 1000 || got.ExpiresAt != 1600 {
		t.Fatalf("round trip lost fields: %+v", got)
	}
	pk, err := cryptox.ParseMLDSASPKI(spki)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(s1, pk); err != nil {
		t.Fatal(err)
	}
}

func TestPresenceRules(t *testing.T) {
	sk, _ := newSigner(t)

	// Both sender forms present: reject.
	env := newDeviceEnv(t)
	env.SenderServerID = bytes.Repeat([]byte{3}, 48)
	if _, err := Build(env, []byte("x"), sk); err == nil {
		t.Fatal("dual sender forms accepted")
	}

	// No sender form: reject.
	env = newDeviceEnv(t)
	env.SenderAccountID = nil
	env.SenderDeviceID = nil
	if _, err := Build(env, []byte("x"), sk); err == nil {
		t.Fatal("missing sender accepted")
	}

	// Recipient device without account: reject.
	env = newDeviceEnv(t)
	env.RecipientAccountID = nil
	if _, err := Build(env, []byte("x"), sk); err == nil {
		t.Fatal("device recipient without account accepted")
	}

	// expires_at must follow created_at.
	env = newDeviceEnv(t)
	env.ExpiresAt = env.CreatedAt
	if _, err := Build(env, []byte("x"), sk); err == nil {
		t.Fatal("zero lifetime accepted")
	}

	// Bad message id length.
	env = newDeviceEnv(t)
	env.MessageID = []byte("short")
	if _, err := Build(env, []byte("x"), sk); err == nil {
		t.Fatal("short message id accepted")
	}

	// Unknown class.
	env = newDeviceEnv(t)
	env.Class = Class(9)
	if _, err := Build(env, []byte("x"), sk); err == nil {
		t.Fatal("unknown class accepted")
	}
}

func TestOpenRejectsUnknownOuterLabel(t *testing.T) {
	sk, spki := newSigner(t)
	env := newDeviceEnv(t)
	m, err := env.toMap()
	if err != nil {
		t.Fatal(err)
	}
	// Inject an unregistered label into the signed outer map directly.
	m.Pairs = append(m.Pairs, cbor.KV{Key: uint64(99), Val: uint64(1)})
	payload, err := cbor.Encode(m)
	if err != nil {
		t.Fatal(err)
	}
	blob, err := cose.Sign(sk, cryptox.Fingerprint(spki), payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := Open(blob); err == nil {
		t.Fatal("unknown outer label accepted")
	}
}
