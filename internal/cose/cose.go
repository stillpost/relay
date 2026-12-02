// Package cose implements the COSE_Sign1 profile of SPT/1 (RFC 9052
// structures with the IANA-registered ML-DSA-87 algorithm from RFC 9964).
//
// The COSE_Sign1 object is emitted without the CBOR tag 18: the transport
// context (a single dedicated endpoint per direction) makes the tag
// redundant, as permitted by RFC 9052 §4.2. The signature is computed over
// the Sig_structure ["Signature1", body_protected, external_aad, payload]
// with the external AAD fixed by the SPT/1 profile.
package cose

import (
	"crypto/mldsa"
	"fmt"

	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/cryptox"
)

// Protected-header parameter labels (RFC 9052 §3.1).
const (
	LabelAlg         = 1
	LabelContentType = 3
	LabelKid         = 4
)

// Sign1 is a parsed COSE_Sign1 object.
type Sign1 struct {
	Protected   []byte
	Unprotected *cbor.Map
	Payload     []byte
	Signature   []byte
}

// ProtectedHeader builds the deterministic protected-header map required by
// the SPT/1 profile (§9.3): alg, content type, and kid.
func ProtectedHeader(alg int64, contentType string, kid []byte) ([]byte, error) {
	return cbor.Encode(cbor.NewMap(
		cbor.KV{Key: uint64(LabelAlg), Val: alg},
		cbor.KV{Key: uint64(LabelContentType), Val: contentType},
		cbor.KV{Key: uint64(LabelKid), Val: kid},
	))
}

// Sign builds and signs a COSE_Sign1 object.
func Sign(sk *mldsa.PrivateKey, kid, payload, externalAAD []byte, contentType string) ([]byte, error) {
	protected, err := ProtectedHeader(cryptox.COSEAlgMLDSA87, contentType, kid)
	if err != nil {
		return nil, err
	}
	sigInput, err := cbor.Encode([]any{"Signature1", protected, externalAAD, payload})
	if err != nil {
		return nil, err
	}
	sig, err := cryptox.Sign(sk, sigInput)
	if err != nil {
		return nil, fmt.Errorf("cose: sign failed: %w", err)
	}
	return cbor.Encode([]any{protected, cbor.NewMap(), payload, sig})
}

// Parse strictly decodes a COSE_Sign1 object without verifying it.
func Parse(blob []byte) (*Sign1, error) {
	v, err := cbor.Decode(blob)
	if err != nil {
		return nil, err
	}
	arr, err := cbor.AsArray(v)
	if err != nil {
		return nil, fmt.Errorf("cose: not a COSE array: %w", err)
	}
	if len(arr) != 4 {
		return nil, fmt.Errorf("cose: COSE_Sign1 must have 4 elements, got %d", len(arr))
	}
	protected, err := cbor.AsBytes(arr[0])
	if err != nil {
		return nil, fmt.Errorf("cose: protected header: %w", err)
	}
	unprotected, err := cbor.AsMap(arr[1])
	if err != nil {
		return nil, fmt.Errorf("cose: unprotected header: %w", err)
	}
	if len(unprotected.Pairs) != 0 {
		return nil, fmt.Errorf("cose: unprotected header must be empty in the SPT/1 profile")
	}
	payload, err := cbor.AsBytes(arr[2])
	if err != nil {
		return nil, fmt.Errorf("cose: payload: %w", err)
	}
	sig, err := cbor.AsBytes(arr[3])
	if err != nil {
		return nil, fmt.Errorf("cose: signature: %w", err)
	}
	return &Sign1{Protected: protected, Unprotected: unprotected, Payload: payload, Signature: sig}, nil
}

// Header decodes the protected-header map.
func (s *Sign1) Header() (*cbor.Map, error) {
	v, err := cbor.Decode(s.Protected)
	if err != nil {
		return nil, fmt.Errorf("cose: bad protected header: %w", err)
	}
	return cbor.AsMap(v)
}

// Alg returns the protected-header algorithm, requiring the registered
// ML-DSA-87 identifier.
func (s *Sign1) Alg() (int64, error) {
	h, err := s.Header()
	if err != nil {
		return 0, err
	}
	v, ok := h.GetUint(LabelAlg)
	if !ok {
		return 0, fmt.Errorf("cose: protected header missing alg")
	}
	alg, ok := v.(int64)
	if !ok {
		return 0, fmt.Errorf("cose: alg must be a negative integer label")
	}
	if alg != cryptox.COSEAlgMLDSA87 {
		return 0, fmt.Errorf("cose: alg %d is not the registered ML-DSA-87 identifier", alg)
	}
	return alg, nil
}

// ContentType returns the protected-header content type.
func (s *Sign1) ContentType() (string, error) {
	h, err := s.Header()
	if err != nil {
		return "", err
	}
	v, ok := h.GetUint(LabelContentType)
	if !ok {
		return "", fmt.Errorf("cose: protected header missing content type")
	}
	return cbor.AsText(v)
}

// Kid returns the protected-header key identifier.
func (s *Sign1) Kid() ([]byte, error) {
	h, err := s.Header()
	if err != nil {
		return nil, err
	}
	v, ok := h.GetUint(LabelKid)
	if !ok {
		return nil, fmt.Errorf("cose: protected header missing kid")
	}
	return cbor.AsBytes(v)
}

// Verify checks the signature and header profile. expectedContentType must
// be the SPT/1 content type; externalAAD is the profile AAD.
func (s *Sign1) Verify(pk *mldsa.PublicKey, externalAAD []byte, expectedContentType string) error {
	if _, err := s.Alg(); err != nil {
		return err
	}
	ct, err := s.ContentType()
	if err != nil {
		return err
	}
	if ct != expectedContentType {
		return fmt.Errorf("cose: content type %q is not %q", ct, expectedContentType)
	}
	sigInput, err := cbor.Encode([]any{"Signature1", s.Protected, externalAAD, s.Payload})
	if err != nil {
		return err
	}
	return cryptox.Verify(pk, sigInput, s.Signature)
}
