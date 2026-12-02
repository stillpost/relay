package cryptox

import (
	"bytes"
	"encoding/hex"
	"testing"

	"github.com/stillpost/relay/internal/der"
)

// RFC 3394 §4.1: wrap 128 bits of key data with a 128-bit KEK.
func TestAESKeyWrapRFC3394_128(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F")
	key, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF")
	want, _ := hex.DecodeString("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")
	got, err := AESKeyWrap(kek, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("wrap mismatch:\n got  %x\n want %x", got, want)
	}
	back, err := AESKeyUnwrap(kek, got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, key) {
		t.Fatalf("unwrap mismatch: %x", back)
	}
}

// RFC 3394 §4.6: wrap 256 bits of key data with a 256-bit KEK. This is the
// exact shape used by the CMS profile (32-octet CEK under a 256-bit KEK).
func TestAESKeyWrapRFC3394_256(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
	key, _ := hex.DecodeString("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
	want, _ := hex.DecodeString("28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21")
	got, err := AESKeyWrap(kek, key)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("wrap mismatch:\n got  %x\n want %x", got, want)
	}
	back, err := AESKeyUnwrap(kek, got)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(back, key) {
		t.Fatal("unwrap mismatch")
	}
}

func TestAESKeyUnwrapIntegrity(t *testing.T) {
	kek, _ := hex.DecodeString("000102030405060708090A0B0C0D0E0F")
	wrapped, _ := hex.DecodeString("1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")
	wrapped[0] ^= 0x01
	if _, err := AESKeyUnwrap(kek, wrapped); err == nil {
		t.Fatal("corrupted wrapped key accepted")
	}
}

func TestMLDSASPKIRoundTrip(t *testing.T) {
	seed, err := NewMLDSA87Seed()
	if err != nil {
		t.Fatal(err)
	}
	sk, err := MLDSA87FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	spki := MLDSASPKI(sk.PublicKey())
	if len(spki) <= MLDSA87PubSize {
		t.Fatalf("ML-DSA-87 SPKI must wrap the %d-byte key, got %d total", MLDSA87PubSize, len(spki))
	}
	pk, err := ParseMLDSASPKI(spki)
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("SPT/1 profile check")
	sig, err := Sign(sk, msg)
	if err != nil {
		t.Fatal(err)
	}
	if len(sig) != MLDSA87SigSize {
		t.Fatalf("signature size %d, want %d", len(sig), MLDSA87SigSize)
	}
	if err := Verify(pk, msg, sig); err != nil {
		t.Fatal(err)
	}
	if err := Verify(pk, append(msg, '!'), sig); err == nil {
		t.Fatal("modified message verified")
	}
}

func TestMLKEMSPKIRoundTrip(t *testing.T) {
	seed, err := NewMLKEM1024Seed()
	if err != nil {
		t.Fatal(err)
	}
	dk, err := MLKEM1024FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	spki := MLKEMSPKI(dk.EncapsulationKey())
	if len(spki) <= MLKEM1024PubSize {
		t.Fatalf("SPKI must wrap the %d-byte key, got %d total", MLKEM1024PubSize, len(spki))
	}
	ek, err := ParseMLKEMSPKI(spki)
	if err != nil {
		t.Fatal(err)
	}
	shared, ct := ek.Encapsulate()
	got, err := dk.Decapsulate(ct)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(shared, got) {
		t.Fatal("shared secrets differ")
	}
}

func TestConversationIDSymmetric(t *testing.T) {
	a := bytes.Repeat([]byte{0x0a}, 48)
	b := bytes.Repeat([]byte{0x0b}, 48)
	ab, err := ConversationID(a, b)
	if err != nil {
		t.Fatal(err)
	}
	ba, err := ConversationID(b, a)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ab, ba) {
		t.Fatal("conversation ID must be order-independent")
	}
	if len(ab) != FingerprintSize {
		t.Fatalf("conversation ID must be 48 octets, got %d", len(ab))
	}
}

func TestKEMOtherInfoShape(t *testing.T) {
	wrap := der.Seq(der.OID(OidAES256Wrap))
	oi := KEMOtherInfo(wrap, 32)
	// CMSORIforKEMOtherInfo ::= SEQUENCE { wrap AlgID, kekLength INTEGER }
	nodes, err := der.ParseAll(oi)
	if err != nil || len(nodes) != 1 {
		t.Fatalf("otherInfo must be one SEQUENCE")
	}
	kids, err := nodes[0].ExpectSeq()
	if err != nil || len(kids) != 2 {
		t.Fatalf("otherInfo must have wrap and kekLength, got %d", len(kids))
	}
	if !kids[0].IsAlgID(OidAES256Wrap) {
		t.Fatal("otherInfo wrap OID mismatch")
	}
	if v, err := kids[1].Uint(); err != nil || v != 32 {
		t.Fatalf("kekLength = %d, %v", v, err)
	}
}
