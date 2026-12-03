package conformance

import (
	"encoding/json"
	"os"
	"testing"
)

func TestGoSelfConformance(t *testing.T) {
	f, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(f)
	if err := Verify(raw); err != nil {
		t.Fatal(err)
	}
}

// Committed fixtures from both implementations must verify in Go.
func TestCommittedVectors(t *testing.T) {
	for _, name := range []string{"go_vectors.json", "rust_vectors.json"} {
		raw, err := os.ReadFile("../../../testvectors/" + name)
		if err != nil {
			t.Fatalf("%s: %v (regenerate with scripts/conformance.sh)", name, err)
		}
		if err := Verify(raw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
	}
}
