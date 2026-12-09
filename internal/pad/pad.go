// Package pad implements metadata padding (SPECIFICATION-1.1 §10): the
// bucket ladder and the helpers that land letter contents on it.
//
// Padding is a client feature — the relay never decrypts peer content,
// so the relay needs nothing from this module beyond the attachment
// manifest's padded_size. The ladder is exact integer arithmetic so
// every implementation computes the same buckets.
package pad

import "errors"

// PadBase is the first bucket: every padded letter is at least this size.
const PadBase uint64 = 1024

// PadCeiling is where padding stops: content at or above this size is
// sent unpadded, where bucketing hides nothing meaningful.
const PadCeiling uint64 = 1 << 24

// NextBucket is the ladder step after b: exact ceil(7b/5).
func NextBucket(b uint64) uint64 { return (7*b + 4) / 5 }

// Bucket returns the smallest ladder bucket >= len, or false when len is
// at or above the ceiling (send unpadded).
func Bucket(len uint64) (uint64, bool) {
	if len >= PadCeiling {
		return 0, false
	}
	b := PadBase
	for b < len {
		b = NextBucket(b)
	}
	return b, true
}

// PadLen solves the zero-octet pad length that lands a byte string of
// bare octets (the encoded content without the pad entry) on bucket.
// The pad entry costs one octet for the label plus the CBOR head of a
// byte string of n octets; the rule is the final encoded length (§10.2).
// Returns false when the content already fills the bucket.
func PadLen(bare, bucket uint64) (uint64, bool) {
	if bucket <= bare {
		return 0, false
	}
	room := bucket - bare - 1 // label head
	for _, head := range [3]uint64{1, 2, 3} {
		if room < head {
			continue
		}
		n := room - head
		fits := (head == 1 && n <= 23) ||
			(head == 2 && n >= 24 && n <= 255) ||
			(head == 3 && n >= 256 && n <= 65535)
		if fits {
			return n, true
		}
	}
	// n >= 65536: head is five octets (0x59 + uint16 is 3 bytes... the
	// CBOR head for 65536..2^32-1 is 5 octets).
	if room >= 5 {
		if n := room - 5; n >= 65536 && n < 1<<32 {
			return n, true
		}
	}
	return 0, false
}

// For lands a content of bare octets on a ladder bucket: it walks up
// from the smallest candidate bucket because the empty pad entry costs
// two octets (label head + empty-string head). Returns the bucket and
// the pad length.
func For(bare uint64) (uint64, uint64, error) {
	b, ok := Bucket(bare)
	if !ok {
		return 0, 0, errors.New("pad: content at or above the ceiling")
	}
	for {
		if n, ok := PadLen(bare, b); ok {
			return b, n, nil
		}
		b = NextBucket(b)
		if b > PadCeiling {
			return 0, 0, errors.New("pad: no bucket fits")
		}
	}
}
