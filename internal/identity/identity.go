// Package identity generates the random identifiers of the PHX/1 profile
// (§4): 128-bit device, message, request, and prekey IDs and 192-bit
// opaque usernames.
package identity

import (
	"crypto/rand"
	"encoding/base32"
	"io"
)

var b32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

// NewID128 returns a uniformly random 128-bit identifier (16 octets).
// CSPRNG failure is fatal, per specification §3.1.
func NewID128() ([]byte, error) {
	b := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, err
	}
	return b, nil
}

// NewUsername returns a randomly generated 192-bit alias encoded as
// lowercase Base32 without padding (§4.5): 24 random octets -> 39 chars.
// Usernames are directory aliases only; they are never identity or
// authentication material.
func NewUsername() (string, error) {
	raw := make([]byte, 24)
	if _, err := io.ReadFull(rand.Reader, raw); err != nil {
		return "", err
	}
	return b32.EncodeToString(raw), nil
}
