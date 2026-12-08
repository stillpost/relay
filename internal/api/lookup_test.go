package api_test

import (
	"testing"

	"stillpost/server/internal/api"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/testkit"
)

// Every lookup reserves one prekey on each of the target's devices, so a
// flood of lookups against one victim must be capped per target account —
// not per client address, which a distributed attacker rotates freely.
func TestLookupThrottledPerTargetAccount(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.LookupMax = 5 })
	ida, err := testkit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idb, err := testkit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	victim, other := h.register(ida, 3), h.register(idb, 3)

	lv, err := protocol.EncodeLookup(victim)
	if err != nil {
		t.Fatal(err)
	}
	lo, err := protocol.EncodeLookup(other)
	if err != nil {
		t.Fatal(err)
	}
	// The first five lookups at the victim succeed.
	for i := 0; i < 5; i++ {
		if status, _ := h.Do(ida, protocol.OpLookup, lv); status != protocol.StatusOK {
			t.Fatalf("lookup %d: %s", i, protocol.StatusName(status))
		}
	}
	// The sixth hits the per-target cap even though it is the same address.
	if status, _ := h.Do(ida, protocol.OpLookup, lv); status != protocol.StatusRateLimited {
		t.Fatalf("expected rate limit at the target cap, got %s", protocol.StatusName(status))
	}
	// A different target account is unaffected.
	if status, _ := h.Do(ida, protocol.OpLookup, lo); status != protocol.StatusOK {
		t.Fatalf("another account must not be throttled: %s", protocol.StatusName(status))
	}
}
