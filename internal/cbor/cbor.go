// Package cbor implements the deterministic CBOR profile of SPT/1.
//
// Encoding follows RFC 8949 core deterministic encoding requirements for the
// subset used by the protocol: unsigned and negative integers in minimal
// form, byte strings, text strings, arrays, and maps whose keys are sorted
// by the bytewise lexicographic ordering of their encoded form. Floats,
// tags, indefinite lengths, and indefinite string chunks are not part of the
// profile and are rejected on decode.
//
// Decoding is strict: non-minimal integer lengths, indefinite lengths,
// map keys out of canonical order (which subsumes duplicates), unknown
// major types (tags, floats, simple values), excessive depth, elements
// beyond the per-decode budget, and trailing garbage are all rejected.
package cbor

import (
	"bytes"
	"errors"
	"fmt"
)

const (
	maxDepth = 32
	maxTotal = 1 << 22 // element budget across one decode
)

var (
	ErrTrailing = errors.New("cbor: trailing bytes after value")
	ErrTooDeep  = errors.New("cbor: nesting depth exceeded")
)

// KV is one map pair. Keys are uint64, int64, or string.
type KV struct {
	Key any
	Val any
}

// Map is a decoded/constructed CBOR map.
type Map struct {
	Pairs []KV
}

func NewMap(kvs ...KV) *Map { return &Map{Pairs: kvs} }

// Get returns the value for the given key, or ok=false.
func (m *Map) Get(key any) (any, bool) {
	for _, kv := range m.Pairs {
		if keysEqual(kv.Key, key) {
			return kv.Val, true
		}
	}
	return nil, false
}

// GetUint looks up an integer-label key.
func (m *Map) GetUint(label uint64) (any, bool) { return m.Get(uint64(label)) }

func keysEqual(a, b any) bool {
	switch x := a.(type) {
	case uint64:
		y, ok := b.(uint64)
		return ok && x == y
	case int64:
		y, ok := b.(int64)
		return ok && x == y
	case string:
		y, ok := b.(string)
		return ok && x == y
	}
	return false
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

// Encode serializes v. Supported types: uint64, int64 (negative), []byte,
// string, []any, and *Map. Map keys are emitted in deterministic sorted
// order; duplicate keys are an error.
func Encode(v any) ([]byte, error) {
	var out []byte
	var n int
	b, err := encode(v, 0, &n)
	if err != nil {
		return nil, err
	}
	out = append(out, b...)
	return out, nil
}

func encode(v any, depth int, budget *int) ([]byte, error) {
	if depth > maxDepth {
		return nil, ErrTooDeep
	}
	*budget++
	if *budget > maxTotal {
		return nil, errors.New("cbor: element budget exceeded")
	}
	switch x := v.(type) {
	case uint64:
		return head(0, x), nil
	case int64:
		if x >= 0 {
			return head(0, uint64(x)), nil
		}
		return head(1, uint64(-1-x)), nil
	case []byte:
		return append(head(2, uint64(len(x))), x...), nil
	case string:
		return append(head(3, uint64(len(x))), x...), nil
	case []any:
		out := head(4, uint64(len(x)))
		for _, e := range x {
			eb, err := encode(e, depth+1, budget)
			if err != nil {
				return nil, err
			}
			out = append(out, eb...)
		}
		return out, nil
	case *Map:
		return encodeMap(x, depth, budget)
	}
	return nil, fmt.Errorf("cbor: unsupported type %T", v)
}

func encodeMap(m *Map, depth int, budget *int) ([]byte, error) {
	if m == nil {
		return nil, errors.New("cbor: nil map")
	}
	type entry struct{ kb, vb []byte }
	entries := make([]entry, 0, len(m.Pairs))
	for _, kv := range m.Pairs {
		kb, err := encode(kv.Key, depth+1, budget)
		if err != nil {
			return nil, err
		}
		vb, err := encode(kv.Val, depth+1, budget)
		if err != nil {
			return nil, err
		}
		entries = append(entries, entry{kb, vb})
	}
	// Sort by encoded key bytes; stable for equal keys (equal => duplicate).
	for i := 1; i < len(entries); i++ {
		for j := i; j > 0; j-- {
			c := compareBytes(entries[j-1].kb, entries[j].kb)
			if c < 0 {
				break
			}
			if c == 0 {
				return nil, errors.New("cbor: duplicate map key")
			}
			entries[j-1], entries[j] = entries[j], entries[j-1]
		}
	}
	out := head(5, uint64(len(entries)))
	for _, e := range entries {
		out = append(out, e.kb...)
		out = append(out, e.vb...)
	}
	return out, nil
}

func compareBytes(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

// head builds the type byte plus minimal length encoding.
func head(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n < 256:
		return []byte{m | 24, byte(n)}
	case n < 65536:
		return []byte{m | 25, byte(n >> 8), byte(n)}
	case n < 1<<32:
		return []byte{m | 26, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	default:
		return []byte{m | 27,
			byte(n >> 56), byte(n >> 48), byte(n >> 40), byte(n >> 32),
			byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
}

// ---------------------------------------------------------------------------
// Decoding
// ---------------------------------------------------------------------------

// Decode strictly decodes exactly one CBOR value and requires full input
// consumption.
func Decode(data []byte) (any, error) {
	v, used, err := decodeAt(data, 0, new(int))
	if err != nil {
		return nil, err
	}
	if used != len(data) {
		return nil, ErrTrailing
	}
	return v, nil
}

// DecodePrefix decodes one CBOR value and reports how many bytes it spans.
func DecodePrefix(data []byte) (any, int, error) { return decodeAt(data, 0, new(int)) }

func decodeAt(data []byte, depth int, budget *int) (any, int, error) {
	if depth > maxDepth {
		return nil, 0, ErrTooDeep
	}
	*budget++
	if *budget > maxTotal {
		return nil, 0, errors.New("cbor: element budget exceeded")
	}
	if len(data) == 0 {
		return nil, 0, errors.New("cbor: unexpected end of input")
	}
	ib := data[0]
	major := ib >> 5
	ai := ib & 0x1f
	if ai == 31 {
		return nil, 0, errors.New("cbor: indefinite length not permitted")
	}
	arg, used, err := readArg(data, ai)
	if err != nil {
		return nil, 0, err
	}
	switch major {
	case 0:
		return arg, used, nil
	case 1:
		if arg > 1<<63-1 {
			return nil, 0, errors.New("cbor: negative integer overflow")
		}
		return -1 - int64(arg), used, nil
	case 2, 3:
		if uint64(len(data)-used) < arg {
			return nil, 0, errors.New("cbor: truncated string")
		}
		payload := data[used : used+int(arg)]
		// Return a copy so callers may retain it safely.
		cp := make([]byte, len(payload))
		copy(cp, payload)
		if major == 2 {
			return cp, used + int(arg), nil
		}
		return string(cp), used + int(arg), nil
	case 4:
		return decodeArrayOrMap(data, used, arg, depth, budget, false)
	case 5:
		return decodeArrayOrMap(data, used, arg, depth, budget, true)
	default:
		return nil, 0, errors.New("cbor: major type not in profile")
	}
}

func readArg(data []byte, ai byte) (uint64, int, error) {
	switch {
	case ai < 24:
		return uint64(ai), 1, nil
	case ai == 24:
		if len(data) < 2 {
			return 0, 0, errors.New("cbor: truncated uint8 arg")
		}
		v := uint64(data[1])
		if v < 24 {
			return 0, 0, errors.New("cbor: non-minimal integer encoding")
		}
		return v, 2, nil
	case ai == 25:
		if len(data) < 3 {
			return 0, 0, errors.New("cbor: truncated uint16 arg")
		}
		v := uint64(data[1])<<8 | uint64(data[2])
		if v < 256 {
			return 0, 0, errors.New("cbor: non-minimal integer encoding")
		}
		return v, 3, nil
	case ai == 26:
		if len(data) < 5 {
			return 0, 0, errors.New("cbor: truncated uint32 arg")
		}
		v := uint64(data[1])<<24 | uint64(data[2])<<16 | uint64(data[3])<<8 | uint64(data[4])
		if v < 65536 {
			return 0, 0, errors.New("cbor: non-minimal integer encoding")
		}
		return v, 5, nil
	case ai == 27:
		if len(data) < 9 {
			return 0, 0, errors.New("cbor: truncated uint64 arg")
		}
		v := uint64(0)
		for i := 1; i <= 8; i++ {
			v = v<<8 | uint64(data[i])
		}
		if v < 1<<32 {
			return 0, 0, errors.New("cbor: non-minimal integer encoding")
		}
		return v, 9, nil
	}
	return 0, 0, errors.New("cbor: reserved additional info")
}

func decodeArrayOrMap(data []byte, bodyStart int, count uint64, depth int, budget *int, isMap bool) (any, int, error) {
	if count > maxTotal {
		return nil, 0, errors.New("cbor: container too large")
	}
	rest := data[bodyStart:]
	var items []any
	var pairs []KV
	var prevKey []byte
	for i := uint64(0); i < count; i++ {
		if isMap {
			k, used, err := decodeAt(rest, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			v, used2, err := decodeAt(rest[used:], depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			// Deterministic encoding (§9.4) orders map keys by their
			// encoded form. Enforcing it here makes duplicate detection
			// linear (equal keys are adjacent) and closes the hash-
			// grinding door on group state, which hashes received bytes.
			enc, err := Encode(k)
			if err != nil {
				return nil, 0, err
			}
			if prevKey != nil && bytes.Compare(enc, prevKey) <= 0 {
				return nil, 0, errors.New("cbor: map keys not in canonical order")
			}
			prevKey = enc
			pairs = append(pairs, KV{Key: k, Val: v})
			rest = rest[used+used2:]
		} else {
			v, used, err := decodeAt(rest, depth+1, budget)
			if err != nil {
				return nil, 0, err
			}
			items = append(items, v)
			rest = rest[used:]
		}
		if len(rest) == 0 && i+1 < count {
			return nil, 0, errors.New("cbor: truncated container")
		}
	}
	consumed := len(data) - len(rest)
	if isMap {
		return &Map{Pairs: pairs}, consumed, nil
	}
	return items, consumed, nil
}

// ---------------------------------------------------------------------------
// Typed accessors
// ---------------------------------------------------------------------------

func AsUint(v any) (uint64, error) {
	u, ok := v.(uint64)
	if !ok {
		return 0, fmt.Errorf("cbor: expected unsigned integer, got %T", v)
	}
	return u, nil
}

func AsBytes(v any) ([]byte, error) {
	b, ok := v.([]byte)
	if !ok {
		return nil, fmt.Errorf("cbor: expected byte string, got %T", v)
	}
	return b, nil
}

func AsText(v any) (string, error) {
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("cbor: expected text string, got %T", v)
	}
	return s, nil
}

func AsArray(v any) ([]any, error) {
	a, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("cbor: expected array, got %T", v)
	}
	return a, nil
}

func AsMap(v any) (*Map, error) {
	m, ok := v.(*Map)
	if !ok {
		return nil, fmt.Errorf("cbor: expected map, got %T", v)
	}
	return m, nil
}
