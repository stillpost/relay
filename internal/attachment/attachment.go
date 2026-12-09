// Package attachment implements the SPT/1 per-file encryption profile
// (specification §14): the manifest core, its hash, and the chunk
// nonce and associated data. Relays never use it; it exists so a second,
// independent implementation can check the Rust core byte for byte.
package attachment

import (
	"crypto/sha512"
	"encoding/binary"
	"errors"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cryptox"
)

const (
	ChunkSize = 1 << 20
	Version   = 1
	label     = "Stillpost SPT/1 attachment"
)

// Manifest is the hashed core (labels 0–10 and, when present, label 19);
// presentation fields are outside.
type Manifest struct {
	FileID      []byte
	FileKey     []byte
	NoncePrefix []byte
	Size        uint64
	Digest      []byte // SHA-384 of the plaintext
	Name        string
	MediaType   string
	ExpiresAt   uint64
	// SPT/1.1 §10.3: the total the chunks occupy on the wire. 0 = unpadded.
	PaddedSize uint64
}

func ChunksFor(size uint64) uint64 {
	if size == 0 {
		return 1
	}
	return (size + ChunkSize - 1) / ChunkSize
}

func (m *Manifest) Core() ([]byte, error) {
	if len(m.FileID) != 16 || len(m.FileKey) != 32 || len(m.NoncePrefix) != 8 || len(m.Digest) != 48 {
		return nil, errors.New("attachment: malformed manifest core")
	}
	pairs := []cbor.KV{
		cbor.KV{Key: uint64(0), Val: uint64(Version)},
		cbor.KV{Key: uint64(1), Val: m.FileID},
		cbor.KV{Key: uint64(2), Val: m.FileKey},
		cbor.KV{Key: uint64(3), Val: m.NoncePrefix},
		cbor.KV{Key: uint64(4), Val: uint64(ChunkSize)},
		cbor.KV{Key: uint64(5), Val: ChunksFor(m.Size)},
		cbor.KV{Key: uint64(6), Val: m.Size},
		cbor.KV{Key: uint64(7), Val: m.Digest},
		cbor.KV{Key: uint64(8), Val: m.Name},
		cbor.KV{Key: uint64(9), Val: m.MediaType},
		cbor.KV{Key: uint64(10), Val: m.ExpiresAt},
	}
	// SPT/1.1 §10.3 (additive label 19): padded_size, part of the hashed
	// core. Integrity-critical, so it is not a presentation label.
	if m.PaddedSize != 0 {
		if m.PaddedSize < m.Size || m.PaddedSize > uint64(ChunkSize)*ChunksFor(m.Size) {
			return nil, errors.New("attachment: padded_size outside the chunking profile")
		}
		pairs = append(pairs, cbor.KV{Key: uint64(19), Val: m.PaddedSize})
	}
	return cbor.Encode(cbor.NewMap(pairs...))
}

// Hash is SHA-384 over the encoded core.
func (m *Manifest) Hash() ([]byte, error) {
	core, err := m.Core()
	if err != nil {
		return nil, err
	}
	h := sha512.Sum384(core)
	return h[:], nil
}

func (m *Manifest) params(index uint64) (nonce, aad []byte, n uint64, err error) {
	count := ChunksFor(m.Size)
	if index >= count {
		return nil, nil, 0, errors.New("attachment: chunk index out of range")
	}
	n = ChunkSize
	if index+1 == count {
		// §10.3: with PaddedSize present, the last chunk binds (and
		// occupies) the padded length; full chunks are unchanged.
		if m.PaddedSize != 0 {
			n = m.PaddedSize - ChunkSize*index
		} else {
			n = m.Size - ChunkSize*index
		}
	}
	nonce = binary.BigEndian.AppendUint32(append([]byte{}, m.NoncePrefix...), uint32(index))
	mh, err := m.Hash()
	if err != nil {
		return nil, nil, 0, err
	}
	aad, err = cbor.Encode([]any{label, uint64(Version), m.FileID, index, count, n, mh})
	return nonce, aad, n, err
}

// Seal encrypts chunk index; returns ciphertext ‖ tag. When the
// manifest carries PaddedSize and this is the last chunk, the true tail
// is extended with zero octets to the padded length (§10.3).
func (m *Manifest) Seal(index uint64, plaintext []byte) ([]byte, error) {
	nonce, aad, n, err := m.params(index)
	if err != nil {
		return nil, err
	}
	plain := plaintext
	if index+1 == ChunksFor(m.Size) && m.PaddedSize != 0 {
		tail := m.Size - ChunkSize*index
		if uint64(len(plaintext)) != tail {
			return nil, errors.New("attachment: chunk has the wrong length")
		}
		plain = make([]byte, n)
		copy(plain, plaintext)
	}
	if uint64(len(plain)) != n {
		return nil, errors.New("attachment: chunk has the wrong length")
	}
	ct, tag, err := cryptox.AESGCMEncrypt(m.FileKey, nonce, plain, aad)
	if err != nil {
		return nil, err
	}
	return append(ct, tag...), nil
}

// Open verifies and decrypts chunk index (§14.6).
func (m *Manifest) Open(index uint64, sealed []byte) ([]byte, error) {
	nonce, aad, n, err := m.params(index)
	if err != nil {
		return nil, err
	}
	if uint64(len(sealed)) != n+16 {
		return nil, errors.New("attachment: chunk has the wrong length")
	}
	return cryptox.AESGCMDecrypt(m.FileKey, nonce, sealed[:n], sealed[n:], aad)
}
