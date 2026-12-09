package api

// Same-package unit tests for the §12.1 resume-token construction.

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"testing"
	"time"
)

func TestResumeTokenMintVerify(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 48)
	acct := bytes.Repeat([]byte{1}, 48)
	dev := bytes.Repeat([]byte{2}, 16)
	now := time.Unix(1800000000, 0)

	tok := mintResumeToken(key, acct, dev, now)
	if len(tok) != 4+48 {
		t.Fatalf("token length %d", len(tok))
	}
	if !validResumeToken(key, tok, acct, dev, now.Add(time.Second)) {
		t.Fatal("fresh token did not verify")
	}
	if validResumeToken(key, tok, acct, dev, now.Add(resumeTTL+time.Second)) {
		t.Fatal("expired token verified")
	}
	if validResumeToken(key, tok, acct, bytes.Repeat([]byte{3}, 16), now) {
		t.Fatal("token verified for another device")
	}
	if validResumeToken(key, tok, bytes.Repeat([]byte{9}, 48), dev, now) {
		t.Fatal("token verified for another account")
	}
	tampered := append([]byte(nil), tok...)
	tampered[10] ^= 0xFF
	if validResumeToken(key, tampered, acct, dev, now) {
		t.Fatal("tampered token verified")
	}
	if validResumeToken(key, []byte("short"), acct, dev, now) {
		t.Fatal("short token verified")
	}
	// Construction: recomputing the HMAC by hand matches.
	exp := binary.BigEndian.Uint32(tok[:4])
	mac := hmac.New(sha512.New384, key)
	mac.Write([]byte("Stillpost SPT/1.1 stream resume"))
	mac.Write(acct)
	mac.Write(dev)
	var e [4]byte
	binary.BigEndian.PutUint32(e[:], exp)
	mac.Write(e[:])
	if !hmac.Equal(mac.Sum(nil), tok[4:]) {
		t.Fatal("HMAC construction mismatch")
	}
}
