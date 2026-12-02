package cms

// KEKRecipientInfo (RFC 5652 §6.2.3) form of the SPT/1 CMS profile, used by
// the groups extension (§32.1.5–§32.1.6) and by call signals after the offer
// (§16.7): one recipient, version 4, kekid carrying only keyIdentifier,
// id-aes256-wrap, AES-256-GCM content as in the base profile.

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"

	"github.com/stillpost/relay/internal/cryptox"
	"github.com/stillpost/relay/internal/der"
)

// EncryptKEK seals plaintext under a 32-octet key-encryption key that the
// parties already share, naming it with keyID.
func EncryptKEK(plaintext, keyID, kek []byte) ([]byte, error) {
	if len(kek) != 32 {
		return nil, errors.New("cms: key-encryption key must be 32 octets")
	}
	cek := make([]byte, contentKeySz)
	nonce := make([]byte, nonceSz)
	if _, err := io.ReadFull(rand.Reader, cek); err != nil {
		return nil, err
	}
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct, tag, err := cryptox.AESGCMEncrypt(cek, nonce, plaintext, nil)
	if err != nil {
		return nil, err
	}
	wrapped, err := cryptox.AESKeyWrap(kek, cek)
	if err != nil {
		return nil, err
	}
	kekri := der.Raw(
		der.Int(4),
		der.Seq(der.OctetString(keyID)),
		der.Seq(der.OID(cryptox.OidAES256Wrap)),
		der.OctetString(wrapped),
	)
	recipients := der.Set(der.Ctx(2, true, kekri))
	eci := der.Seq(
		der.OID(cryptox.OidData),
		der.Seq(der.OID(cryptox.OidAES256GCM), der.Seq(der.OctetString(nonce), der.Int(tagSz))),
		der.Ctx(0, false, ct),
	)
	return der.Seq(der.Int(0), recipients, eci, der.OctetString(tag)), nil
}

func parseKEK(blob []byte) (kids, kek []der.Node, err error) {
	root, rest, err := der.Parse(blob)
	if err != nil {
		return nil, nil, fmt.Errorf("cms: %w", err)
	}
	if len(rest) != 0 {
		return nil, nil, der.ErrTrailing
	}
	if kids, err = root.ExpectSeq(); err != nil || len(kids) != 4 {
		return nil, nil, errors.New("cms: malformed AuthEnvelopedData")
	}
	if v, err := kids[0].Uint(); err != nil || v != 0 {
		return nil, nil, errors.New("cms: AuthEnvelopedData version must be 0")
	}
	if kids[1].Class != 0 || kids[1].Tag != 0x11 || !kids[1].Constructed {
		return nil, nil, errors.New("cms: recipientInfos must be a SET")
	}
	ris, err := kids[1].Children()
	if err != nil || len(ris) != 1 || ris[0].Class != 2 || ris[0].Tag != 2 || !ris[0].Constructed {
		return nil, nil, errors.New("cms: exactly one [2] KEKRecipientInfo is permitted")
	}
	if kek, err = ris[0].Children(); err != nil || len(kek) != 4 {
		return nil, nil, errors.New("cms: KEKRecipientInfo must have 4 elements")
	}
	if v, err := kek[0].Uint(); err != nil || v != 4 {
		return nil, nil, errors.New("cms: KEKRecipientInfo version must be 4")
	}
	kekid, err := kek[1].ExpectSeq()
	if err != nil || len(kekid) != 1 || kekid[0].Class != 0 || kekid[0].Tag != 0x04 {
		return nil, nil, errors.New("cms: kekid must carry only an OCTET STRING keyIdentifier")
	}
	if !kek[2].IsAlgID(cryptox.OidAES256Wrap) {
		return nil, nil, errors.New("cms: wrap algorithm must be id-aes256-wrap")
	}
	if kek[3].Class != 0 || kek[3].Tag != 0x04 {
		return nil, nil, errors.New("cms: encryptedKey must be an OCTET STRING")
	}
	return kids, kek, nil
}

// KEKKeyID returns the kekid keyIdentifier without decrypting.
func KEKKeyID(blob []byte) ([]byte, error) {
	_, kek, err := parseKEK(blob)
	if err != nil {
		return nil, err
	}
	kekid, _ := kek[1].ExpectSeq()
	return kekid[0].Content, nil
}

// DecryptKEK verifies and opens a KEKRecipientInfo blob.
func DecryptKEK(blob, kek []byte) ([]byte, error) {
	kids, k, err := parseKEK(blob)
	if err != nil {
		return nil, err
	}
	cek, err := cryptox.AESKeyUnwrap(kek, k[3].Content)
	if err != nil {
		return nil, errors.New("cms: key unwrap failed (wrong key or corrupted data)")
	}
	eci, err := kids[2].ExpectSeq()
	if err != nil || len(eci) != 3 || !eci[0].IsOID(cryptox.OidData) {
		return nil, errors.New("cms: malformed EncryptedContentInfo")
	}
	alg, err := eci[1].ExpectSeq()
	if err != nil || len(alg) != 2 || !alg[0].IsOID(cryptox.OidAES256GCM) {
		return nil, errors.New("cms: content encryption algorithm must be AES-256-GCM")
	}
	gcm, err := alg[1].ExpectSeq()
	if err != nil || len(gcm) != 2 || gcm[0].Class != 0 || gcm[0].Tag != 0x04 || len(gcm[0].Content) != nonceSz {
		return nil, errors.New("cms: malformed GCMParameters")
	}
	if icv, err := gcm[1].Uint(); err != nil || icv != tagSz {
		return nil, errors.New("cms: aes-ICVlen must be 16")
	}
	if eci[2].Class != 2 || eci[2].Tag != 0 || eci[2].Constructed || kids[3].Class != 0 || kids[3].Tag != 0x04 || len(kids[3].Content) != tagSz {
		return nil, errors.New("cms: malformed content or mac")
	}
	return cryptox.AESGCMDecrypt(cek, gcm[0].Content, eci[2].Content, kids[3].Content, nil)
}
