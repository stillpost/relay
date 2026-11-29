// Package webauthn implements the server-side WebAuthn validation subset
// required by PHX/1 §8: challenge freshness, origin and RP ID binding,
// user-presence/user-verification flags, and cryptographic verification of
// assertion signatures for ES256 and Ed25519 credential keys.
//
// Profile status (tracked for PHX-004 hardening): attestation statement
// signatures are accepted but not verified under the baseline "none"
// attestation policy; assertion sign counts are enforced monotonically.
// Full attestation-statement verification is a follow-up.
package webauthn

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"

	"penthouse/server/internal/cbor"
)

// Flag bits in authenticatorData.
const (
	flagUP = 0x01 // user present
	flagUV = 0x04 // user verified
	flagAT = 0x40 // attested credential data present
)

// ClientDataHash is SHA-256 over the raw clientDataJSON bytes.
func ClientDataHash(raw []byte) []byte {
	h := sha256.Sum256(raw)
	return h[:]
}

type clientData struct {
	Type      string `json:"type"`
	Challenge string `json:"challenge"`
	Origin    string `json:"origin"`
}

// ParseAttestationObject decodes the CBOR attestationObject
// {"fmt", "attStmt", "authData"}.
func ParseAttestationObject(attObj []byte) (fmtName string, attStmt *cbor.Map, authData []byte, err error) {
	v, err := cbor.Decode(attObj)
	if err != nil {
		return "", nil, nil, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return "", nil, nil, err
	}
	fv, ok := m.Get("fmt")
	if !ok {
		return "", nil, nil, errors.New("webauthn: attestation missing fmt")
	}
	if fmtName, err = cbor.AsText(fv); err != nil {
		return "", nil, nil, err
	}
	av, ok := m.Get("attStmt")
	if !ok {
		return "", nil, nil, errors.New("webauthn: attestation missing attStmt")
	}
	if attStmt, err = cbor.AsMap(av); err != nil {
		return "", nil, nil, err
	}
	dv, ok := m.Get("authData")
	if !ok {
		return "", nil, nil, errors.New("webauthn: attestation missing authData")
	}
	if authData, err = cbor.AsBytes(dv); err != nil {
		return "", nil, nil, err
	}
	return fmtName, attStmt, authData, nil
}

// AttestedCredential is the extracted credential from registration.
type AttestedCredential struct {
	CredentialID []byte
	PublicKey    crypto.PublicKey
	Alg          int64
}

// AuthData is a parsed authenticatorData structure.
type AuthData struct {
	RPIDHash  []byte
	Flags     byte
	SignCount uint32
	Cred      *AttestedCredential
}

// ParseAuthData parses authenticatorData. requireAttested controls whether
// the attested credential data (registration form) must be present.
func ParseAuthData(authData []byte, requireAttested bool) (*AuthData, error) {
	if len(authData) < 37 {
		return nil, errors.New("webauthn: authenticatorData too short")
	}
	ad := &AuthData{
		RPIDHash:  append([]byte(nil), authData[:32]...),
		Flags:     authData[32],
		SignCount: uint32(authData[33])<<24 | uint32(authData[34])<<16 | uint32(authData[35])<<8 | uint32(authData[36]),
	}
	if requireAttested {
		if ad.Flags&flagAT == 0 {
			return nil, errors.New("webauthn: attested credential data absent")
		}
		rest := authData[37:]
		if len(rest) < 18 {
			return nil, errors.New("webauthn: attested credential data truncated")
		}
		credIDLen := int(rest[16])<<8 | int(rest[17])
		if len(rest) < 18+credIDLen {
			return nil, errors.New("webauthn: credential id truncated")
		}
		credID := rest[18 : 18+credIDLen]
		pubRaw := rest[18+credIDLen:]
		pub, alg, err := ParseCOSEPublicKey(pubRaw)
		if err != nil {
			return nil, err
		}
		ad.Cred = &AttestedCredential{CredentialID: credID, PublicKey: pub, Alg: alg}
	} else if ad.Flags&flagAT != 0 {
		return nil, errors.New("webauthn: unexpected attested credential data in assertion")
	}
	return ad, nil
}

// ParseCOSEPublicKey decodes a COSE_Key (EC2 P-256 / OKP Ed25519 only).
func ParseCOSEPublicKey(blob []byte) (crypto.PublicKey, int64, error) {
	v, _, err := cbor.DecodePrefix(blob)
	if err != nil {
		return nil, 0, err
	}
	m, err := cbor.AsMap(v)
	if err != nil {
		return nil, 0, err
	}
	ktyV, ok := m.Get(uint64(1))
	if !ok {
		return nil, 0, errors.New("webauthn: COSE key missing kty")
	}
	kty, err := cbor.AsUint(ktyV)
	if err != nil {
		return nil, 0, err
	}
	algV, ok := m.Get(uint64(3))
	if !ok {
		return nil, 0, errors.New("webauthn: COSE key missing alg")
	}
	algI, ok := algV.(int64)
	if !ok {
		return nil, 0, errors.New("webauthn: COSE alg must be a negative label")
	}
	switch kty {
	case 2: // EC2
		if algI != -7 {
			return nil, 0, errors.New("webauthn: only ES256 EC2 keys are accepted")
		}
		crvV, ok := m.Get(int64(-1))
		if !ok {
			return nil, 0, errors.New("webauthn: EC2 key missing crv")
		}
		crv, err := cbor.AsUint(crvV)
		if err != nil || crv != 1 {
			return nil, 0, errors.New("webauthn: only P-256 EC2 keys are accepted")
		}
		xV, ok := m.Get(int64(-2))
		if !ok {
			return nil, 0, errors.New("webauthn: EC2 key missing x")
		}
		x, err := cbor.AsBytes(xV)
		if err != nil || len(x) != 32 {
			return nil, 0, errors.New("webauthn: EC2 x must be 32 octets")
		}
		yV, ok := m.Get(int64(-3))
		if !ok {
			return nil, 0, errors.New("webauthn: EC2 key missing y")
		}
		y, err := cbor.AsBytes(yV)
		if err != nil || len(y) != 32 {
			return nil, 0, errors.New("webauthn: EC2 y must be 32 octets")
		}
		pub := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}
		if !pub.IsOnCurve(pub.X, pub.Y) {
			return nil, 0, errors.New("webauthn: EC2 point is not on P-256")
		}
		return pub, algI, nil
	case 1: // OKP
		if algI != -8 {
			return nil, 0, errors.New("webauthn: only EdDSA OKP keys are accepted")
		}
		crvV, ok := m.Get(int64(-1))
		if !ok {
			return nil, 0, errors.New("webauthn: OKP key missing crv")
		}
		crv, err := cbor.AsUint(crvV)
		if err != nil || crv != 6 {
			return nil, 0, errors.New("webauthn: only Ed25519 OKP keys are accepted")
		}
		xV, ok := m.Get(int64(-2))
		if !ok {
			return nil, 0, errors.New("webauthn: OKP key missing x")
		}
		x, err := cbor.AsBytes(xV)
		if err != nil || len(x) != ed25519.PublicKeySize {
			return nil, 0, errors.New("webauthn: Ed25519 public key must be 32 octets")
		}
		return ed25519.PublicKey(append([]byte(nil), x...)), algI, nil
	}
	return nil, 0, errors.New("webauthn: unsupported COSE kty")
}

// MarshalPublicKey serialises a credential public key to PKIX PEM for
// storage.
func MarshalPublicKey(pub crypto.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pemEncode(der), nil
}

// ParsePublicKey restores a credential public key from PKIX PEM.
func ParsePublicKey(pemBytes []byte) (crypto.PublicKey, error) {
	der, err := pemDecode(pemBytes)
	if err != nil {
		return nil, err
	}
	return x509.ParsePKIXPublicKey(der)
}

// VerifyRegistration checks the WebAuthn registration ceremony: RP ID hash,
// user presence, and (per policy) user verification. The challenge and
// origin checks against clientDataJSON are performed by the caller, which
// owns the challenge store.
func VerifyRegistration(rpID string, authData []byte, requireUV bool) (*AuthData, error) {
	ad, err := ParseAuthData(authData, true)
	if err != nil {
		return nil, err
	}
	want := sha256.Sum256([]byte(rpID))
	if string(ad.RPIDHash) != string(want[:]) {
		return nil, errors.New("webauthn: rpIdHash mismatch")
	}
	if ad.Flags&flagUP == 0 {
		return nil, errors.New("webauthn: user-present flag missing")
	}
	if requireUV && ad.Flags&flagUV == 0 {
		return nil, errors.New("webauthn: user-verification required but absent")
	}
	return ad, nil
}

// VerifyAssertion checks a WebAuthn assertion: RP ID hash, flags, the
// clientDataJSON type/challenge/origin, and the signature over
// authenticatorData || SHA-256(clientDataJSON). It returns the new sign
// count for clone detection.
func VerifyAssertion(pub crypto.PublicKey, rpID, origin string, expectedChallenge, authDataRaw, clientDataJSON, sig []byte, requireUV bool) (uint32, error) {
	ad, err := ParseAuthData(authDataRaw, false)
	if err != nil {
		return 0, err
	}
	want := sha256.Sum256([]byte(rpID))
	if string(ad.RPIDHash) != string(want[:]) {
		return 0, errors.New("webauthn: rpIdHash mismatch")
	}
	if ad.Flags&flagUP == 0 {
		return 0, errors.New("webauthn: user-present flag missing")
	}
	if requireUV && ad.Flags&flagUV == 0 {
		return 0, errors.New("webauthn: user-verification required but absent")
	}
	var cd clientData
	if err := json.Unmarshal(clientDataJSON, &cd); err != nil {
		return 0, errors.New("webauthn: clientDataJSON is not valid JSON")
	}
	if cd.Type != "webauthn.get" {
		return 0, errors.New("webauthn: clientData type is not webauthn.get")
	}
	gotChallenge, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil {
		return 0, errors.New("webauthn: clientData challenge is not base64url")
	}
	if string(gotChallenge) != string(expectedChallenge) {
		return 0, errors.New("webauthn: challenge mismatch")
	}
	if cd.Origin != origin {
		return 0, errors.New("webauthn: origin mismatch")
	}
	msg := append(append([]byte(nil), authDataRaw...), ClientDataHash(clientDataJSON)...)
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		digest := sha256.Sum256(msg)
		if !ecdsa.VerifyASN1(key, digest[:], sig) {
			return 0, errors.New("webauthn: assertion signature invalid")
		}
	case ed25519.PublicKey:
		if !ed25519.Verify(key, msg, sig) {
			return 0, errors.New("webauthn: assertion signature invalid")
		}
	default:
		return 0, fmt.Errorf("webauthn: unsupported credential key type %T", pub)
	}
	return ad.SignCount, nil
}

func pemEncode(der []byte) []byte {
	var out bytes.Buffer
	pem.Encode(&out, &pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return out.Bytes()
}

func pemDecode(pemBytes []byte) ([]byte, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("webauthn: bad PEM")
	}
	return block.Bytes, nil
}
