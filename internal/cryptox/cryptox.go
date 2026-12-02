// Package cryptox implements the SPT/1 cryptographic profile on top of the
// Go standard library: ML-DSA-87 signatures (FIPS 204), ML-KEM-1024
// encapsulation (FIPS 203), SHA-384 fingerprints, HKDF-SHA-256 per the CMS
// KEM profile (RFC 9936 / RFC 9629), AES-256 key wrap (RFC 3394), and
// AES-256-GCM.
//
// Wire-visible profile constants are defined here and only here. No other
// package may hand-edit them.
//
// Deviation note (tracked for SPT-002/016 review): the specification forbids
// hand-rolled AES key wrap. The Go standard library ships no RFC 3394
// implementation, so this package provides one that is pinned to the RFC's
// official known-answer vectors in aeskw_test.go. Replacing it with a vetted
// library once one is selected (product plan §14) is a drop-in change.
package cryptox

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"io"

	"github.com/stillpost/relay/internal/der"
)

// SPT/1 wire constants (specification §4.7, §7, §24).
const (
	// ContentType is the COSE protected-header content type for every SPT
	// envelope.
	ContentType = "application/stillpost-spt1+cbor"
	// ExternalAAD is the fixed COSE external AAD byte string.
	ExternalAAD = "Stillpost SPT/1 Envelope"
	// ProfileAAD is the external AAD for account profile records (§31.2).
	ProfileAAD = "Stillpost SPT/1 profile"
	// ConversationDomainSep is the fixed conversation-ID domain string.
	ConversationDomainSep = "Stillpost SPT/1 conversation"
)

// Algorithm identifiers (DER, dotted form).
const (
	OidMLDSA87    = "2.16.840.1.101.3.4.3.19"    // RFC 9881
	OidMLKEM1024  = "2.16.840.1.101.3.4.4.3"     // RFC 9935
	OidAES256GCM  = "2.16.840.1.101.3.4.1.46"    // RFC 5084
	OidAES256Wrap = "2.16.840.1.101.3.4.1.45"    // RFC 3394
	OidHKDFSHA256 = "1.2.840.113549.1.9.16.3.28" // RFC 8619
	OidData       = "1.2.840.113549.1.7.1"       // CMS id-data
	OidORIKem     = "1.2.840.113549.1.9.16.13.3" // RFC 9629 id-ori-kem
)

// COSEAlgMLDSA87 is the IANA-registered COSE algorithm identifier for
// ML-DSA-87 (RFC 9964).
const COSEAlgMLDSA87 int64 = -50

// Raw key sizes (FIPS 203 / FIPS 204, confirmed by RFC 9936 / RFC 9964).
const (
	MLKEM1024PubSize  = 1568
	MLKEM1024SeedSize = 64
	MLDSA87PubSize    = 2592
	MLDSA87SeedSize   = 32
	MLDSA87SigSize    = 4627
)

// SHA-384 fingerprints and identity derivation.
const (
	FingerprintSize = 48
)

var ErrSignatureInvalid = errors.New("cryptox: ML-DSA signature invalid")

// ---------------------------------------------------------------------------
// ML-DSA-87
// ---------------------------------------------------------------------------

// NewMLDSA87Seed returns a fresh 32-byte signing seed.
func NewMLDSA87Seed() ([]byte, error) {
	seed := make([]byte, MLDSA87SeedSize)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// MLDSA87FromSeed reconstructs an ML-DSA-87 private key from its 32-byte
// seed.
func MLDSA87FromSeed(seed []byte) (*mldsa.PrivateKey, error) {
	if len(seed) != MLDSA87SeedSize {
		return nil, errors.New("cryptox: ML-DSA seed must be 32 bytes")
	}
	return mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
}

// MLDSASPKI builds the DER SubjectPublicKeyInfo for an ML-DSA-87 public key
// per RFC 9881: algorithm OID, parameters absent, raw 2592-byte key in the
// subjectPublicKey BIT STRING.
func MLDSASPKI(pk *mldsa.PublicKey) []byte {
	return der.Seq(
		der.Seq(der.OID(OidMLDSA87)),
		der.BitString(pk.Bytes()),
	)
}

// ParseMLDSASPKI strictly parses an ML-DSA-87 SubjectPublicKeyInfo.
func ParseMLDSASPKI(spki []byte) (*mldsa.PublicKey, error) {
	n, rest, err := der.Parse(spki)
	if err != nil {
		return nil, fmt.Errorf("cryptox: bad SPKI: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("cryptox: trailing bytes after SPKI")
	}
	kids, err := n.ExpectSeq()
	if err != nil {
		return nil, errors.New("cryptox: SPKI is not a SEQUENCE")
	}
	if len(kids) != 2 {
		return nil, errors.New("cryptox: SPKI must have two elements")
	}
	if !kids[0].IsAlgID(OidMLDSA87) {
		return nil, errors.New("cryptox: SPKI algorithm is not ML-DSA-87")
	}
	if kids[1].Class != 0 || kids[1].Tag != 0x03 || kids[1].Constructed {
		return nil, errors.New("cryptox: subjectPublicKey must be a BIT STRING")
	}
	if len(kids[1].Content) == 0 || kids[1].Content[0] != 0x00 {
		return nil, errors.New("cryptox: BIT STRING must have zero unused bits")
	}
	raw := kids[1].Content[1:]
	if len(raw) != MLDSA87PubSize {
		return nil, fmt.Errorf("cryptox: ML-DSA-87 public key must be %d bytes, got %d", MLDSA87PubSize, len(raw))
	}
	return mldsa.NewPublicKey(mldsa.MLDSA87(), raw)
}

// Sign signs msg with the empty context string mandated by RFC 9964 and
// SPT/1 §3.3.
func Sign(sk *mldsa.PrivateKey, msg []byte) ([]byte, error) {
	return sk.Sign(nil, msg, &mldsa.Options{Context: ""})
}

// Verify checks an ML-DSA-87 signature with the empty context string.
func Verify(pk *mldsa.PublicKey, msg, sig []byte) error {
	if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: ""}); err != nil {
		return ErrSignatureInvalid
	}
	return nil
}

// ---------------------------------------------------------------------------
// ML-KEM-1024
// ---------------------------------------------------------------------------

// NewMLKEM1024Seed returns a fresh 64-byte decapsulation seed.
func NewMLKEM1024Seed() ([]byte, error) {
	seed := make([]byte, MLKEM1024SeedSize)
	if _, err := io.ReadFull(rand.Reader, seed); err != nil {
		return nil, err
	}
	return seed, nil
}

// MLKEM1024FromSeed reconstructs an ML-KEM-1024 decapsulation key from its
// 64-byte seed.
func MLKEM1024FromSeed(seed []byte) (*mlkem.DecapsulationKey1024, error) {
	if len(seed) != MLKEM1024SeedSize {
		return nil, errors.New("cryptox: ML-KEM seed must be 64 bytes")
	}
	return mlkem.NewDecapsulationKey1024(seed)
}

// MLKEMSPKI builds the DER SubjectPublicKeyInfo for an ML-KEM-1024
// encapsulation key per RFC 9935.
func MLKEMSPKI(ek *mlkem.EncapsulationKey1024) []byte {
	return der.Seq(
		der.Seq(der.OID(OidMLKEM1024)),
		der.BitString(ek.Bytes()),
	)
}

// ParseMLKEMSPKI strictly parses an ML-KEM-1024 SubjectPublicKeyInfo.
func ParseMLKEMSPKI(spki []byte) (*mlkem.EncapsulationKey1024, error) {
	n, rest, err := der.Parse(spki)
	if err != nil {
		return nil, fmt.Errorf("cryptox: bad SPKI: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("cryptox: trailing bytes after SPKI")
	}
	kids, err := n.ExpectSeq()
	if err != nil {
		return nil, errors.New("cryptox: SPKI is not a SEQUENCE")
	}
	if len(kids) != 2 {
		return nil, errors.New("cryptox: SPKI must have two elements")
	}
	if !kids[0].IsAlgID(OidMLKEM1024) {
		return nil, errors.New("cryptox: SPKI algorithm is not ML-KEM-1024")
	}
	if kids[1].Class != 0 || kids[1].Tag != 0x03 || kids[1].Constructed {
		return nil, errors.New("cryptox: subjectPublicKey must be a BIT STRING")
	}
	if len(kids[1].Content) == 0 || kids[1].Content[0] != 0x00 {
		return nil, errors.New("cryptox: BIT STRING must have zero unused bits")
	}
	raw := kids[1].Content[1:]
	if len(raw) != MLKEM1024PubSize {
		return nil, fmt.Errorf("cryptox: ML-KEM-1024 public key must be %d bytes, got %d", MLKEM1024PubSize, len(raw))
	}
	return mlkem.NewEncapsulationKey1024(raw)
}

// ---------------------------------------------------------------------------
// Fingerprints and identities
// ---------------------------------------------------------------------------

// Fingerprint is the SHA-384 fingerprint of a canonical DER
// SubjectPublicKeyInfo (specification §5.8).
func Fingerprint(spki []byte) []byte {
	h := sha512.Sum384(spki)
	return h[:]
}

// AccountID derives the 48-octet account identity from the account-root
// SPKI (specification §4.1).
func AccountID(rootSPKI []byte) []byte { return Fingerprint(rootSPKI) }

// ServerID derives the 48-octet server identity from the server-root SPKI
// (specification §7.2).
func ServerID(rootSPKI []byte) []byte { return Fingerprint(rootSPKI) }

// ConversationID derives the conversation identity for two accounts
// (specification §4.6): SHA-384 over the fixed domain string, a zero
// delimiter, and the two account IDs in lexicographic order.
func ConversationID(accountA, accountB []byte) ([]byte, error) {
	if len(accountA) != FingerprintSize || len(accountB) != FingerprintSize {
		return nil, errors.New("cryptox: account IDs must be 48 octets")
	}
	lo, hi := accountA, accountB
	if string(hi) < string(lo) {
		lo, hi = hi, lo
	}
	buf := make([]byte, 0, len(ConversationDomainSep)+1+96)
	buf = append(buf, ConversationDomainSep...)
	buf = append(buf, 0x00)
	buf = append(buf, lo...)
	buf = append(buf, hi...)
	h := sha512.Sum384(buf)
	return h[:], nil
}

// ---------------------------------------------------------------------------
// AES-256 key wrap (RFC 3394)
// ---------------------------------------------------------------------------

var kwIV = []byte{0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6, 0xA6}

// AESKeyWrap wraps key (a multiple of 8 bytes, 16..) under kek (16, 24, or
// 32 bytes) per RFC 3394 §2.2.1.
func AESKeyWrap(kek, key []byte) ([]byte, error) {
	if len(kek) != 16 && len(kek) != 24 && len(kek) != 32 {
		return nil, errors.New("cryptox: KEK must be 128, 192, or 256 bits")
	}
	if len(key) < 16 || len(key)%8 != 0 {
		return nil, errors.New("cryptox: key data must be a multiple of 64 bits, at least 128 bits")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(key) / 8
	a := make([]byte, 8)
	copy(a, kwIV)
	// Work on copies: the caller's key buffer must not be mutated.
	r := make([][]byte, n)
	for i := 0; i < n; i++ {
		r[i] = append([]byte(nil), key[i*8:(i+1)*8]...)
	}
	buf := make([]byte, 16)
	for j := 0; j < 6; j++ {
		for i := 0; i < n; i++ {
			copy(buf[:8], a)
			copy(buf[8:], r[i])
			block.Encrypt(buf, buf)
			copy(a, buf[:8])
			t := uint64(n*j + i + 1)
			for k := 0; k < 8; k++ {
				a[7-k] ^= byte(t >> (8 * uint(k)))
			}
			copy(r[i], buf[8:])
		}
	}
	out := make([]byte, 0, 8*(n+1))
	out = append(out, a...)
	for i := 0; i < n; i++ {
		out = append(out, r[i]...)
	}
	return out, nil
}

// AESKeyUnwrap inverts AESKeyWrap per RFC 3394 §2.2.2, checking the
// integrity IV.
func AESKeyUnwrap(kek, wrapped []byte) ([]byte, error) {
	if len(kek) != 16 && len(kek) != 24 && len(kek) != 32 {
		return nil, errors.New("cryptox: KEK must be 128, 192, or 256 bits")
	}
	if len(wrapped) < 24 || len(wrapped)%8 != 0 {
		return nil, errors.New("cryptox: wrapped key must be a multiple of 64 bits, at least 128 bits")
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, err
	}
	n := len(wrapped)/8 - 1
	a := make([]byte, 8)
	copy(a, wrapped[:8])
	r := make([][]byte, n)
	for i := 0; i < n; i++ {
		r[i] = append([]byte(nil), wrapped[(i+1)*8:(i+2)*8]...)
	}
	buf := make([]byte, 16)
	for j := 5; j >= 0; j-- {
		for i := n - 1; i >= 0; i-- {
			t := uint64(n*j + i + 1)
			tmp := make([]byte, 8)
			copy(tmp, a)
			for k := 0; k < 8; k++ {
				tmp[7-k] ^= byte(t >> (8 * uint(k)))
			}
			copy(buf[:8], tmp)
			copy(buf[8:], r[i])
			block.Decrypt(buf, buf)
			copy(a, buf[:8])
			copy(r[i], buf[8:])
		}
	}
	for i := 0; i < 8; i++ {
		if a[i] != kwIV[i] {
			return nil, errors.New("cryptox: AES key unwrap integrity check failed")
		}
	}
	out := make([]byte, 0, 8*n)
	for i := 0; i < n; i++ {
		out = append(out, r[i]...)
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// CMS KEM key derivation (RFC 9629 §5, RFC 9936 §2.2.1)
// ---------------------------------------------------------------------------

// KEMOtherInfo builds the DER CMSORIforKEMOtherInfo structure:
//
//	CMSORIforKEMOtherInfo ::= SEQUENCE {
//	    wrap KeyEncryptionAlgorithmIdentifier,
//	    kekLength INTEGER (1..65535),
//	    ukm [0] EXPLICIT UserKeyingMaterial OPTIONAL }
//
// The SPT/1 profile omits ukm (RFC 9936: its secure use does not depend on
// one).
func KEMOtherInfo(wrapAlgID []byte, kekLength int) []byte {
	return der.Seq(wrapAlgID, der.Int(uint64(kekLength)))
}

// DeriveKEK derives the key-encryption key from a KEM shared secret using
// HKDF-SHA-256 with an empty salt (RFC 9936 §2.2.1) and the
// CMSORIforKEMOtherInfo encoding as info.
func DeriveKEK(sharedSecret, otherInfo []byte, kekLength int) ([]byte, error) {
	if kekLength <= 0 || kekLength > 255 {
		return nil, errors.New("cryptox: KEK length out of range")
	}
	return hkdf.Key(sha256.New, sharedSecret, nil, string(otherInfo), kekLength)
}

// ---------------------------------------------------------------------------
// AES-256-GCM (RFC 5084 profile: 12-byte nonce, 16-byte tag)
// ---------------------------------------------------------------------------

// AESGCMEncrypt seals plaintext under key/nonce with optional AAD and splits
// ciphertext and 16-byte tag.
func AESGCMEncrypt(key, nonce, plaintext, aad []byte) (ct, tag []byte, err error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, nil, err
	}
	if len(nonce) != g.NonceSize() {
		return nil, nil, errors.New("cryptox: nonce must be 12 octets")
	}
	sealed := g.Seal(nil, nonce, plaintext, aad)
	split := len(sealed) - g.Overhead()
	return sealed[:split], sealed[split:], nil
}

// AESGCMDecrypt opens ciphertext+tag under key/nonce with optional AAD.
func AESGCMDecrypt(key, nonce, ct, tag, aad []byte) ([]byte, error) {
	g, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != g.NonceSize() {
		return nil, errors.New("cryptox: nonce must be 12 octets")
	}
	if len(tag) != g.Overhead() {
		return nil, errors.New("cryptox: tag must be 16 octets")
	}
	return g.Open(nil, nonce, append(append([]byte(nil), ct...), tag...), aad)
}

func newGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
