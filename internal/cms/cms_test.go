package cms

import (
	"bytes"
	"crypto/mlkem"
	"testing"

	"github.com/stillpost/relay/internal/cryptox"
)

func newRecipient(t *testing.T) (spki, ski []byte, dk *mlkem.DecapsulationKey1024) {
	t.Helper()
	seed, err := cryptox.NewMLKEM1024Seed()
	if err != nil {
		t.Fatal(err)
	}
	dkReal, err := cryptox.MLKEM1024FromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	spki = cryptox.MLKEMSPKI(dkReal.EncapsulationKey())
	return spki, cryptox.Fingerprint(spki), dkReal
}

func TestAuthEnvelopedDataRoundTrip(t *testing.T) {
	spki, ski, dk := newRecipient(t)
	ek, err := cryptox.ParseMLKEMSPKI(spki)
	if err != nil {
		t.Fatal(err)
	}
	plaintext := []byte("SPT/1 control payload: the relay must never see this")
	blob, err := Encrypt(plaintext, ski, ek)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decrypt(blob, ski, dk)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("plaintext mismatch: %q", got)
	}
}

func TestDecryptFailsClosed(t *testing.T) {
	spki, ski, dk := newRecipient(t)
	ek, _ := cryptox.ParseMLKEMSPKI(spki)
	blob, err := Encrypt([]byte("secret"), ski, ek)
	if err != nil {
		t.Fatal(err)
	}

	// Wrong recipient key.
	_, _, otherDK := newRecipient(t)
	if _, err := Decrypt(blob, ski, otherDK); err == nil {
		t.Fatal("decrypted with the wrong recipient key")
	}

	// SKI mismatch.
	if _, err := Decrypt(blob, bytes.Repeat([]byte{0}, 48), dk); err == nil {
		t.Fatal("SKI mismatch accepted")
	}

	// Tampered ciphertext: flip one byte near the end (GCM tag area).
	bad := append([]byte(nil), blob...)
	bad[len(bad)-1] ^= 0x01
	if _, err := Decrypt(bad, ski, dk); err == nil {
		t.Fatal("tampered DER accepted")
	}

	// Tampered KEM ciphertext: flip a byte in the middle (kemct region).
	bad2 := append([]byte(nil), blob...)
	bad2[len(bad2)/2] ^= 0x01
	if _, err := Decrypt(bad2, ski, dk); err == nil {
		t.Fatal("tampered kemct accepted")
	}
}

func TestEncryptIsNonDeterministic(t *testing.T) {
	spki, ski, dk := newRecipient(t)
	_ = dk
	ek, _ := cryptox.ParseMLKEMSPKI(spki)
	a, err := Encrypt([]byte("same plaintext"), ski, ek)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encrypt([]byte("same plaintext"), ski, ek)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) {
		t.Fatal("two encryptions of the same plaintext produced identical bytes")
	}
}
