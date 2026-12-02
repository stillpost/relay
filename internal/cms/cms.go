// Package cms implements the SPT/1 CMS payload profile: AuthEnvelopedData
// (RFC 5083) with AES-256-GCM content encryption (RFC 5084) and a single
// ML-KEM-1024 recipient carried in KEMRecipientInfo (RFC 9629) using the
// ML-KEM conventions of RFC 9936.
//
// Structure emitted:
//
//	AuthEnvelopedData ::= SEQUENCE {
//	    version CMSVersion (0),
//	    recipientInfos SET OF { [4] IMPLICIT OtherRecipientInfo {
//	        oriType id-ori-kem, oriValue KEMRecipientInfo } },
//	    authEncryptedContentInfo EncryptedContentInfo,
//	    mac MessageAuthenticationCode }
//
//	KEMRecipientInfo ::= SEQUENCE {
//	    version (0), rid [0] subjectKeyIdentifier, kem id-alg-ml-kem-1024,
//	    kemct, kdf id-alg-hkdf-with-sha256, kekLength, wrap id-aes256-wrap,
//	    encryptedKey }
//
// authAttrs and unauthAttrs are omitted (the AEAD tag in mac is the only
// integrity mechanism, per RFC 5083). Per-recipient SKI is the SHA-384
// fingerprint of the recipient SPKI, per the SPT/1 profile.
package cms

import (
	"crypto/mlkem"
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/stillpost/relay/internal/cryptox"
	"github.com/stillpost/relay/internal/der"
)

const (
	kekLength    = 32
	contentKeySz = 32
	nonceSz      = 12
	tagSz        = 16
)

// Encrypt seals plaintext to the recipient's ML-KEM-1024 encapsulation key.
// recipientSKI is the profile key identifier (SHA-384 fingerprint of the
// recipient SPKI).
func Encrypt(plaintext, recipientSKI []byte, ek *mlkem.EncapsulationKey1024) ([]byte, error) {
	if len(recipientSKI) != cryptox.FingerprintSize {
		return nil, errors.New("cms: recipient SKI must be a 48-octet fingerprint")
	}
	cek := make([]byte, contentKeySz)
	if _, err := io.ReadFull(rand.Reader, cek); err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceSz)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct, tag, err := cryptox.AESGCMEncrypt(cek, nonce, plaintext, nil)
	if err != nil {
		return nil, err
	}
	shared, kemct := ek.Encapsulate()

	wrapAlg := der.Seq(der.OID(cryptox.OidAES256Wrap))
	otherInfo := cryptox.KEMOtherInfo(wrapAlg, kekLength)
	kek, err := cryptox.DeriveKEK(shared, otherInfo, kekLength)
	if err != nil {
		return nil, err
	}
	wrapped, err := cryptox.AESKeyWrap(kek, cek)
	if err != nil {
		return nil, err
	}

	kemri := der.Seq(
		der.Int(0),
		der.Ctx(0, false, recipientSKI),
		der.Seq(der.OID(cryptox.OidMLKEM1024)),
		der.OctetString(kemct),
		der.Seq(der.OID(cryptox.OidHKDFSHA256)),
		der.Int(kekLength),
		der.Seq(der.OID(cryptox.OidAES256Wrap)),
		der.OctetString(wrapped),
	)
	// OtherRecipientInfo arrives as [4] IMPLICIT over the SEQUENCE (RFC 5652
	// module tagging): the [4] content is the ORI's inner elements directly.
	oriInner := der.Raw(der.OID(cryptox.OidORIKem), kemri)
	recipients := der.Set(der.Ctx(4, true, oriInner))

	eci := der.Seq(
		der.OID(cryptox.OidData),
		der.Seq(
			der.OID(cryptox.OidAES256GCM),
			der.Seq(der.OctetString(nonce), der.Int(tagSz)),
		),
		der.Ctx(0, false, ct),
	)
	return der.Seq(
		der.Int(0),
		recipients,
		eci,
		der.OctetString(tag),
	), nil
}

// Decrypt parses an AuthEnvelopedData blob, decapsulates with dk, unwraps
// the content key, and verifies the AEAD tag. If expectSKI is non-empty it
// must match the recipient identifier.
func Decrypt(blob, expectSKI []byte, dk *mlkem.DecapsulationKey1024) ([]byte, error) {
	root, rest, err := der.Parse(blob)
	if err != nil {
		return nil, fmt.Errorf("cms: %w", err)
	}
	if len(rest) != 0 {
		return nil, der.ErrTrailing
	}
	kids, err := root.ExpectSeq()
	if err != nil {
		return nil, errors.New("cms: not a SEQUENCE")
	}
	if len(kids) != 4 {
		return nil, fmt.Errorf("cms: AuthEnvelopedData must have 4 elements, got %d", len(kids))
	}
	version, err := kids[0].Uint()
	if err != nil || version != 0 {
		return nil, errors.New("cms: version must be 0")
	}
	nonce, ct, mac, kemri, err := parseRecipientsAndContent(kids)
	if err != nil {
		return nil, err
	}
	if len(expectSKI) != 0 && string(kemri.ski) != string(expectSKI) {
		return nil, errors.New("cms: recipient identifier mismatch")
	}
	shared, err := dk.Decapsulate(kemri.kemct)
	if err != nil {
		return nil, fmt.Errorf("cms: decapsulation failed: %w", err)
	}
	if kemri.kekLength != kekLength {
		return nil, fmt.Errorf("cms: kekLength %d outside profile", kemri.kekLength)
	}
	otherInfo := cryptox.KEMOtherInfo(kemri.wrapRaw, int(kemri.kekLength))
	kek, err := cryptox.DeriveKEK(shared, otherInfo, int(kemri.kekLength))
	if err != nil {
		return nil, err
	}
	cek, err := cryptox.AESKeyUnwrap(kek, kemri.wrapped)
	if err != nil {
		return nil, errors.New("cms: key unwrap failed (wrong recipient or corrupted data)")
	}
	if len(mac) != tagSz {
		return nil, fmt.Errorf("cms: mac must be %d octets", tagSz)
	}
	return cryptox.AESGCMDecrypt(cek, nonce, ct, mac, nil)
}

type parsedKemri struct {
	ski       []byte
	kemct     []byte
	kekLength uint64
	wrapRaw   []byte
	wrapped   []byte
}

func parseRecipientsAndContent(kids []der.Node) (nonce, ct, mac []byte, k *parsedKemri, err error) {
	// recipientInfos: SET OF with exactly one [4]-tagged ORI.
	if kids[1].Class != 0 || kids[1].Tag != 0x11 || !kids[1].Constructed {
		return nil, nil, nil, nil, errors.New("cms: recipientInfos must be a SET")
	}
	ris, err := kids[1].Children()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(ris) != 1 {
		return nil, nil, nil, nil, errors.New("cms: exactly one recipient is permitted in the SPT/1 profile")
	}
	if ris[0].Class != 2 || ris[0].Tag != 4 || !ris[0].Constructed {
		return nil, nil, nil, nil, errors.New("cms: recipient must be an OtherRecipientInfo [4]")
	}
	oriKids, err := ris[0].Children()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(oriKids) != 2 {
		return nil, nil, nil, nil, errors.New("cms: OtherRecipientInfo must have oriType and oriValue")
	}
	if !oriKids[0].IsOID(cryptox.OidORIKem) {
		return nil, nil, nil, nil, errors.New("cms: oriType is not id-ori-kem")
	}
	// KEMRecipientInfo
	kemriSeq, err := oriKids[1].ExpectSeq()
	if err != nil {
		return nil, nil, nil, nil, errors.New("cms: oriValue is not a KEMRecipientInfo")
	}
	if len(kemriSeq) != 8 {
		return nil, nil, nil, nil, errors.New("cms: KEMRecipientInfo must have 8 elements (no ukm)")
	}
	if v, err := kemriSeq[0].Uint(); err != nil || v != 0 {
		return nil, nil, nil, nil, errors.New("cms: KEMRecipientInfo version must be 0")
	}
	if kemriSeq[1].Class != 2 || kemriSeq[1].Tag != 0 || kemriSeq[1].Constructed {
		return nil, nil, nil, nil, errors.New("cms: rid must be [0] subjectKeyIdentifier")
	}
	ski := kemriSeq[1].Content
	if len(ski) != cryptox.FingerprintSize {
		return nil, nil, nil, nil, errors.New("cms: SKI must be a 48-octet fingerprint")
	}
	if !kemriSeq[2].IsAlgID(cryptox.OidMLKEM1024) {
		return nil, nil, nil, nil, errors.New("cms: kem algorithm is not ML-KEM-1024")
	}
	if kemriSeq[3].Class != 0 || kemriSeq[3].Tag != 0x04 {
		return nil, nil, nil, nil, errors.New("cms: kemct must be an OCTET STRING")
	}
	kemct := kemriSeq[3].Content
	if !kemriSeq[4].IsAlgID(cryptox.OidHKDFSHA256) {
		return nil, nil, nil, nil, errors.New("cms: kdf algorithm is not HKDF-SHA-256")
	}
	kekLength, err := kemriSeq[5].Uint()
	if err != nil {
		return nil, nil, nil, nil, errors.New("cms: kekLength must be an INTEGER")
	}
	wrapKids, err := kemriSeq[6].ExpectSeq()
	if err != nil || len(wrapKids) != 1 || !wrapKids[0].IsOID(cryptox.OidAES256Wrap) {
		return nil, nil, nil, nil, errors.New("cms: wrap algorithm must be id-aes256-wrap")
	}
	if kemriSeq[7].Class != 0 || kemriSeq[7].Tag != 0x04 {
		return nil, nil, nil, nil, errors.New("cms: encryptedKey must be an OCTET STRING")
	}
	k = &parsedKemri{
		ski:       ski,
		kemct:     kemct,
		kekLength: kekLength,
		wrapRaw:   kemriSeq[6].Raw,
		wrapped:   kemriSeq[7].Content,
	}

	// EncryptedContentInfo
	eciKids, err := kids[2].ExpectSeq()
	if err != nil {
		return nil, nil, nil, nil, errors.New("cms: authEncryptedContentInfo must be a SEQUENCE")
	}
	if len(eciKids) != 3 {
		return nil, nil, nil, nil, errors.New("cms: EncryptedContentInfo must have 3 elements")
	}
	if !eciKids[0].IsOID(cryptox.OidData) {
		return nil, nil, nil, nil, errors.New("cms: contentType is not id-data")
	}
	algKids, err := eciKids[1].ExpectSeq()
	if err != nil || len(algKids) != 2 || !algKids[0].IsOID(cryptox.OidAES256GCM) {
		return nil, nil, nil, nil, errors.New("cms: content encryption algorithm must be AES-256-GCM")
	}
	gcmKids, err := algKids[1].ExpectSeq()
	if err != nil {
		return nil, nil, nil, nil, errors.New("cms: GCMParameters must be a SEQUENCE")
	}
	if len(gcmKids) == 2 {
		icv, err := gcmKids[1].Uint()
		if err != nil || icv != tagSz {
			return nil, nil, nil, nil, errors.New("cms: aes-ICVlen must be 16 in the SPT/1 profile")
		}
	} else {
		return nil, nil, nil, nil, errors.New("cms: aes-ICVlen must be explicit (16), not the DEFAULT")
	}
	if gcmKids[0].Class != 0 || gcmKids[0].Tag != 0x04 {
		return nil, nil, nil, nil, errors.New("cms: aes-nonce must be an OCTET STRING")
	}
	nonce = gcmKids[0].Content
	if len(nonce) != nonceSz {
		return nil, nil, nil, nil, errors.New("cms: nonce must be 12 octets")
	}
	if eciKids[2].Class != 2 || eciKids[2].Tag != 0 || eciKids[2].Constructed {
		return nil, nil, nil, nil, errors.New("cms: encryptedContent must be [0] IMPLICIT")
	}
	ct = eciKids[2].Content

	// mac
	if kids[3].Class != 0 || kids[3].Tag != 0x04 {
		return nil, nil, nil, nil, errors.New("cms: mac must be an OCTET STRING")
	}
	mac = kids[3].Content
	return nonce, ct, mac, k, nil
}
