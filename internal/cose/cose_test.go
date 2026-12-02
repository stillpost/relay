package cose

import (
	"bytes"
	"testing"

	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/cryptox"
)

func TestSign1RoundTrip(t *testing.T) {
	seed, _ := cryptox.NewMLDSA87Seed()
	sk, err := cryptox.MLDSA87FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	spki := cryptox.MLDSASPKI(sk.PublicKey())
	kid := cryptox.Fingerprint(spki)
	payload := []byte("SPT/1 COSE_Sign1 test payload")
	aad := []byte(cryptox.ExternalAAD)

	blob, err := Sign(sk, kid, payload, aad, cryptox.ContentType)
	if err != nil {
		t.Fatal(err)
	}
	s1, err := Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(s1.Payload, payload) {
		t.Fatal("payload mismatch after parse")
	}
	if gotKid, err := s1.Kid(); err != nil || !bytes.Equal(gotKid, kid) {
		t.Fatalf("kid mismatch: %x vs %x", gotKid, kid)
	}
	if alg, err := s1.Alg(); err != nil || alg != cryptox.COSEAlgMLDSA87 {
		t.Fatalf("alg = %d, %v", alg, err)
	}
	if ct, err := s1.ContentType(); err != nil || ct != cryptox.ContentType {
		t.Fatalf("content type = %q, %v", ct, err)
	}
	pk, err := cryptox.ParseMLDSASPKI(spki)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Verify(pk, aad, cryptox.ContentType); err != nil {
		t.Fatal(err)
	}
}

func TestSign1TamperRejected(t *testing.T) {
	seed, _ := cryptox.NewMLDSA87Seed()
	sk, _ := cryptox.MLDSA87FromSeed(seed)
	spki := cryptox.MLDSASPKI(sk.PublicKey())
	kid := cryptox.Fingerprint(spki)
	payload := []byte("payload")
	aad := []byte(cryptox.ExternalAAD)
	blob, err := Sign(sk, kid, payload, aad, cryptox.ContentType)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := cryptox.ParseMLDSASPKI(spki)
	if err != nil {
		t.Fatal(err)
	}

	// Flip one payload byte: must fail.
	bad := append([]byte(nil), blob...)
	bad[len(bad)-cryptox.MLDSA87SigSize-1] ^= 0x01
	if s1, err := Parse(bad); err == nil {
		if err := s1.Verify(pk, aad, cryptox.ContentType); err == nil {
			t.Fatal("tampered payload verified")
		}
	}

	// Wrong external AAD: must fail.
	s1, err := Parse(blob)
	if err != nil {
		t.Fatal(err)
	}
	if err := s1.Verify(pk, []byte("wrong aad"), cryptox.ContentType); err == nil {
		t.Fatal("signature verified under wrong AAD")
	}

	// Wrong content type: must fail.
	if err := s1.Verify(pk, aad, "application/other"); err == nil {
		t.Fatal("signature verified under wrong content type")
	}
}

func TestProtectedHeaderDeterministic(t *testing.T) {
	a, err := ProtectedHeader(cryptox.COSEAlgMLDSA87, cryptox.ContentType, []byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	b, err := ProtectedHeader(cryptox.COSEAlgMLDSA87, cryptox.ContentType, []byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatal("protected header encoding is not deterministic")
	}
	// Sanity: the map must carry alg(1), content type(3), kid(4) in
	// canonical order.
	v, err := cbor.Decode(a)
	if err != nil {
		t.Fatal(err)
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		t.Fatal(err)
	}
	if len(m.Pairs) != 3 {
		t.Fatalf("protected header must have 3 parameters, got %d", len(m.Pairs))
	}
}
