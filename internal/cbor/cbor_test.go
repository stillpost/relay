package cbor

import (
	"bytes"
	"testing"
)

func TestDeterministicMapOrdering(t *testing.T) {
	// Keys 13..0 must encode in ascending bytewise order regardless of
	// insertion order, and both orders must produce identical bytes.
	a, err := Encode(NewMap(
		KV{Key: uint64(13), Val: []byte{1}},
		KV{Key: uint64(0), Val: uint64(1)},
		KV{Key: uint64(7), Val: "x"},
	))
	if err != nil {
		t.Fatal(err)
	}
	b, err := Encode(NewMap(
		KV{Key: uint64(0), Val: uint64(1)},
		KV{Key: uint64(7), Val: "x"},
		KV{Key: uint64(13), Val: []byte{1}},
	))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(a, b) {
		t.Fatalf("map encoding depends on insertion order:\n %x\n %x", a, b)
	}
}

func TestDuplicateMapKeyRejected(t *testing.T) {
	if _, err := Encode(NewMap(
		KV{Key: uint64(1), Val: uint64(1)},
		KV{Key: uint64(1), Val: uint64(2)},
	)); err == nil {
		t.Fatal("duplicate key accepted")
	}
}

func TestMinimalIntegerEncoding(t *testing.T) {
	enc := func(v uint64) []byte {
		b, err := Encode(v)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if !bytes.Equal(enc(0), []byte{0x00}) {
		t.Fatal("0 must encode as single byte")
	}
	if !bytes.Equal(enc(23), []byte{0x17}) {
		t.Fatal("23 must encode as single byte")
	}
	if !bytes.Equal(enc(24), []byte{0x18, 24}) {
		t.Fatal("24 must use uint8 arg")
	}
	if !bytes.Equal(enc(256), []byte{0x19, 0x01, 0x00}) {
		t.Fatal("256 must use uint16 arg")
	}
}

func TestDecodeStrictness(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{"non-minimal uint8", []byte{0x18, 0x17}},
		{"non-minimal uint16", []byte{0x19, 0x00, 0x01}},
		{"indefinite map", []byte{0xbf, 0xff}},
		{"tag rejected", []byte{0xc0, 0x00}},
		{"float rejected", []byte{0xf5}},
		{"truncated string", []byte{0x44, 0x01, 0x02}},
		{"trailing bytes", []byte{0x00, 0x00}},
		{"duplicate map keys", []byte{0xa2, 0x01, 0x02, 0x01, 0x03}},
	}
	for _, tc := range cases {
		if _, err := Decode(tc.raw); err == nil {
			t.Errorf("%s: expected rejection of %x", tc.name, tc.raw)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	v, err := Encode(NewMap(
		KV{Key: uint64(1), Val: uint64(500)},
		KV{Key: uint64(2), Val: []byte("payload")},
		KV{Key: uint64(3), Val: NewMap(KV{Key: "nested", Val: []any{uint64(1), uint64(2)}})},
		KV{Key: int64(-7), Val: uint64(3)},
	))
	if err != nil {
		t.Fatal(err)
	}
	got, err := Decode(v)
	if err != nil {
		t.Fatal(err)
	}
	m, err := AsMap(got)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := AsUint(m.MustGet(t, 1)); err != nil || u != 500 {
		t.Fatalf("label 1: %v %v", u, err)
	}
	if b, err := AsBytes(m.MustGet(t, 2)); err != nil || string(b) != "payload" {
		t.Fatalf("label 2: %q %v", b, err)
	}
	nested, err := AsMap(m.MustGet(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	arr, err := AsArray(nested.MustGet(t, "nested"))
	if err != nil || len(arr) != 2 {
		t.Fatalf("nested array: %v", arr)
	}
	if lv, ok := m.Get(int64(-7)); !ok {
		t.Fatal("negative key lost")
	} else if u, err := AsUint(lv); err != nil || u != 3 {
		t.Fatalf("negative key value mismatch: %v", lv)
	}
}

func TestDecodeBytesReturnsCopy(t *testing.T) {
	raw := []byte{0x43, 0x01, 0x02, 0x03}
	v, err := Decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := AsBytes(v)
	b[0] = 0xff
	if raw[1] == 0xff {
		t.Fatal("decoded byte string aliases input buffer")
	}
}

// A map whose keys are not in ascending encoded order must be rejected:
// duplicates are the adjacent case, and group state hashes received bytes,
// so unsorted keys would let an admin grind a winning hash.
func TestDecodeRejectsUnsortedMapKeys(t *testing.T) {
	// 1 then 0: valid keys, wrong order.
	bad := []byte{0xa2, 0x01, 0x01, 0x00, 0x02}
	if _, err := Decode(bad); err == nil {
		t.Fatal("unsorted keys must be rejected")
	}
	// Duplicate keys are the adjacent special case.
	dup := []byte{0xa2, 0x01, 0x01, 0x01, 0x02}
	if _, err := Decode(dup); err == nil {
		t.Fatal("duplicate keys must be rejected")
	}
	// Ascending order still decodes.
	good := []byte{0xa2, 0x00, 0x02, 0x01, 0x01}
	if _, err := Decode(good); err != nil {
		t.Fatalf("canonical order must decode: %v", err)
	}
}

// The cumulative element budget must hold across the whole document, not
// per container: nested one-byte arrays must not multiply memory.
func TestDecodeBudgetIsCumulative(t *testing.T) {
	// maxTotal nested empty arrays would be 4 MiB of input; a smaller
	// budget must stop the cascade long before memory blow-up.
	body := make([]byte, 1<<16)
	for i := range body {
		body[i] = 0x80 // empty array
	}
	if _, err := Decode(body); err == nil {
		t.Fatal("the cumulative budget must reject nested-element floods")
	}
}
