package cbor

import "testing"

// MustGet is a test helper that fails the test when a label is missing.
// It coerces Go default-typed integer constants to the uint64 label form
// used by positive CBOR labels.
func (m *Map) MustGet(t *testing.T, key any) any {
	t.Helper()
	v, ok := m.Get(key)
	if !ok {
		switch k := key.(type) {
		case int:
			v, ok = m.Get(uint64(k))
		case int32:
			v, ok = m.Get(uint64(k))
		case int64:
			if k >= 0 {
				v, ok = m.Get(uint64(k))
			}
		}
	}
	if !ok {
		t.Fatalf("map missing key %v", key)
	}
	return v
}
