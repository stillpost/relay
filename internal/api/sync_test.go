package api_test

// SPT/1.1 §8 enforcement tests: the Note-to-Self sync slot (SYNC_PUT /
// SYNC_GET), generation conflicts and the 16-generation window, the
// size/generation refusals, the MANIFEST_EXPIRED gate, slot deletion with
// the account, and the REGISTER tombstone refusal that discloses the
// minimum acceptable epoch (§8.7 fresh-install recovery).

import (
	"bytes"
	"testing"
	"time"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/store"
	"stillpost/server/internal/testkit"
)

func syncBlob(seed byte, n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = seed + byte(i)
	}
	return b
}

func syncPutBody(gen uint64, blob []byte) *cbor.Map {
	return cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: gen},
		cbor.KV{Key: uint64(1), Val: blob},
	)
}

// syncRegister creates a standalone single-device account and returns its
// identity.
func syncRegister(t *testing.T, h *harness, handle string) *testkit.Identity {
	t.Helper()
	id, err := testkit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	registerDeviceAs(h, id, 1, 1, false, handle)
	return id
}

// syncRegisterAt submits a REGISTER for id at the given epoch with no
// prekeys and no requested handle, returning the raw status and body
// without failing the test (used for the tombstone-refusal checks).
func syncRegisterAt(t *testing.T, h *harness, id *testkit.Identity, epoch uint64) (uint64, *cbor.Map) {
	t.Helper()
	manifest, err := id.ManifestFor(id, epoch, h.nowSec(), protocol.DeviceStatusActive, 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := protocol.EncodeRegister(&protocol.RegisterRequest{
		RootSPKI:       id.RootSPKI,
		DeviceID:       id.DeviceID,
		SigningSPKI:    id.SigningSPKI,
		EncryptionSPKI: id.EncryptionSPKI,
		ManifestCOSE:   manifest,
	})
	if err != nil {
		t.Fatal(err)
	}
	return h.Do(id, protocol.OpRegister, reg)
}

func TestSyncPutGetRoundTrip(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a := syncRegister(t, h, "sync-a")

	blob1 := syncBlob(0x01, 64)
	status, body := h.Do(a, protocol.OpSyncPut, syncPutBody(1, blob1))
	if status != protocol.StatusOK {
		t.Fatalf("sync put 1: %s", protocol.StatusName(status))
	}
	if g, _ := body.GetUint(0); g != uint64(1) {
		t.Fatalf("sync put response generation: %v", body)
	}

	status, body = h.Do(a, protocol.OpSyncGet, cbor.NewMap())
	if status != protocol.StatusOK {
		t.Fatalf("sync get latest: %s", protocol.StatusName(status))
	}
	if g, _ := body.GetUint(0); g != uint64(1) {
		t.Fatalf("sync get generation: %v", body)
	}
	raw, _ := body.GetUint(1)
	got, err := cbor.AsBytes(raw)
	if err != nil || !bytes.Equal(got, blob1) {
		t.Fatalf("sync get blob mismatch: %v", err)
	}

	// A second generation; the first stays inside the window.
	blob2 := syncBlob(0x02, 64)
	status, body = h.Do(a, protocol.OpSyncPut, syncPutBody(2, blob2))
	if status != protocol.StatusOK {
		t.Fatalf("sync put 2: %s", protocol.StatusName(status))
	}
	status, body = h.Do(a, protocol.OpSyncGet, cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(1)}))
	if status != protocol.StatusOK {
		t.Fatalf("sync get gen 1: %s", protocol.StatusName(status))
	}
	raw, _ = body.GetUint(1)
	got, _ = cbor.AsBytes(raw)
	if !bytes.Equal(got, blob1) {
		t.Fatal("sync get gen 1 blob mismatch")
	}
	status, body = h.Do(a, protocol.OpSyncGet, cbor.NewMap())
	if status != protocol.StatusOK {
		t.Fatalf("sync get latest after put 2: %s", protocol.StatusName(status))
	}
	raw, _ = body.GetUint(1)
	got, _ = cbor.AsBytes(raw)
	if g, _ := body.GetUint(0); g != uint64(2) || !bytes.Equal(got, blob2) {
		t.Fatal("sync get latest after put 2 mismatch")
	}
}

func TestSyncIdempotentReputAndConflict(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a := syncRegister(t, h, "sync-b")

	blob1 := syncBlob(0x11, 48)
	blob2 := syncBlob(0x12, 48)
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(1, blob1)); status != protocol.StatusOK {
		t.Fatalf("sync put 1: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(2, blob2)); status != protocol.StatusOK {
		t.Fatalf("sync put 2: %s", protocol.StatusName(status))
	}
	// An identical re-write of the current generation is idempotent.
	if status, body := h.Do(a, protocol.OpSyncPut, syncPutBody(2, blob2)); status != protocol.StatusOK {
		t.Fatalf("idempotent re-put: %s", protocol.StatusName(status))
	} else if g, _ := body.GetUint(0); g != uint64(2) {
		t.Fatalf("idempotent re-put generation: %v", body)
	}
	// Divergent bytes at the current generation, and any write below it,
	// are refused with SYNC_CONFLICT and an empty body (§8.2).
	cases := []struct {
		name string
		gen  uint64
		blob []byte
	}{
		{"divergent at current", 2, syncBlob(0x99, 48)},
		{"below current", 1, syncBlob(0x98, 48)},
	}
	for _, c := range cases {
		status, body := h.Do(a, protocol.OpSyncPut, syncPutBody(c.gen, c.blob))
		if status != protocol.StatusSyncConflict {
			t.Fatalf("%s: %s", c.name, protocol.StatusName(status))
		}
		if body == nil || len(body.Pairs) != 0 {
			t.Fatalf("%s: conflict body must be empty", c.name)
		}
	}
	// The slot still holds the current generation untouched.
	sStatus, sBody := h.Do(a, protocol.OpSyncGet, cbor.NewMap())
	if sStatus != protocol.StatusOK {
		t.Fatalf("sync get after conflict: %s", protocol.StatusName(sStatus))
	}
	raw, _ := sBody.GetUint(1)
	got, _ := cbor.AsBytes(raw)
	if g, _ := sBody.GetUint(0); g != uint64(2) || !bytes.Equal(got, blob2) {
		t.Fatal("slot changed after a refused write")
	}
}

func TestSyncWindowRollover(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a := syncRegister(t, h, "sync-c")

	for g := uint64(1); g <= store.SyncGenerations+1; g++ {
		if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(g, syncBlob(byte(g), 32))); status != protocol.StatusOK {
			t.Fatalf("sync put %d: %s", g, protocol.StatusName(status))
		}
	}
	// Generation 1 fell out of the 16-generation window; 2 is still there.
	if status, _ := h.Do(a, protocol.OpSyncGet, cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(1)})); status != protocol.StatusSyncNotFound {
		t.Fatalf("pruned generation: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpSyncGet, cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(2)})); status != protocol.StatusOK {
		t.Fatalf("in-window generation: %s", protocol.StatusName(status))
	}
}

func TestSyncRefusals(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a := syncRegister(t, h, "sync-d")

	// Generation 0 is not a generation.
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(0, syncBlob(1, 8))); status != protocol.StatusInvalidEnvelope {
		t.Fatalf("generation 0: %s", protocol.StatusName(status))
	}
	// A blob above the cap is refused.
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(1, syncBlob(1, 512<<10+1))); status != protocol.StatusInvalidEnvelope {
		t.Fatalf("oversize blob: %s", protocol.StatusName(status))
	}
	// The cap itself is accepted.
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(1, syncBlob(1, 512<<10))); status != protocol.StatusOK {
		t.Fatalf("cap-size blob: %s", protocol.StatusName(status))
	}
	// A second account's slot is its own.
	b := syncRegister(t, h, "sync-e")
	if status, _ := h.Do(b, protocol.OpSyncGet, cbor.NewMap()); status != protocol.StatusSyncNotFound {
		t.Fatalf("empty slot: %s", protocol.StatusName(status))
	}
}

func TestSyncExpiryGate(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a := syncRegister(t, h, "sync-f")

	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(1, syncBlob(1, 32))); status != protocol.StatusOK {
		t.Fatalf("sync put before expiry: %s", protocol.StatusName(status))
	}
	h.clock.Advance(31 * 24 * time.Hour)
	// The §6.2 gate: both operations answer MANIFEST_EXPIRED until a fresh
	// manifest set is published.
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(2, syncBlob(2, 32))); status != protocol.StatusManifestExpired {
		t.Fatalf("expired sync put: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpSyncGet, cbor.NewMap()); status != protocol.StatusManifestExpired {
		t.Fatalf("expired sync get: %s", protocol.StatusName(status))
	}
	// A refresh at the next epoch reopens the slot.
	set, err := a.ManifestSet(2, h.nowSec(), 30*24*time.Hour, []*testkit.Identity{a}, []uint64{protocol.DeviceStatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, set); status != protocol.StatusOK {
		t.Fatalf("refresh: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpSyncGet, cbor.NewMap()); status != protocol.StatusOK {
		t.Fatalf("sync get after refresh: %s", protocol.StatusName(status))
	}
}

func TestSyncSlotDeletedWithAccount(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a := syncRegister(t, h, "sync-g")

	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(1, syncBlob(7, 32))); status != protocol.StatusOK {
		t.Fatalf("sync put: %s", protocol.StatusName(status))
	}
	del := cbor.NewMap()
	if status, _ := h.Do(a, protocol.OpAccountDelete, del); status != protocol.StatusOK {
		t.Fatalf("delete: %s", protocol.StatusName(status))
	}
	// The slot is gone; the tombstone survived (§5.3), so a re-registration
	// of the same root must move to epoch 2 — and starts with an empty slot.
	if status, _ := syncRegisterAt(t, h, a, 2); status != protocol.StatusOK {
		t.Fatalf("re-register: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpSyncGet, cbor.NewMap()); status != protocol.StatusSyncNotFound {
		t.Fatalf("slot after deletion: %s", protocol.StatusName(status))
	}
}

func TestRegisterTombstoneDisclosesMinEpoch(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, b := func() (*testkit.Identity, *testkit.Identity) {
		id, err := testkit.NewIdentity()
		if err != nil {
			t.Fatal(err)
		}
		second, err := id.SecondDevice()
		if err != nil {
			t.Fatal(err)
		}
		return id, second
	}()
	registerDeviceAs(h, a, 1, 1, false, "sync-h")
	addB, err := b.DeviceAdd(h.nowSec(), 2, 1)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(b, protocol.OpDeviceAdd, addB); status != protocol.StatusOK {
		t.Fatalf("device add: %s", protocol.StatusName(status))
	}
	set, err := a.ManifestSet(3, h.nowSec(), 30*24*time.Hour,
		[]*testkit.Identity{a, b}, []uint64{protocol.DeviceStatusActive, protocol.DeviceStatusRevoked})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, set); status != protocol.StatusOK {
		t.Fatalf("manifest update: %s", protocol.StatusName(status))
	}

	// A phrase-holder's fresh install has a new device under the same root;
	// its REGISTER at epoch 1 hits the tombstone, and the refusal discloses
	// the minimum acceptable epoch (§8.7).
	fresh, err := a.SecondDevice()
	if err != nil {
		t.Fatal(err)
	}
	status, body := syncRegisterAt(t, h, fresh, 1)
	if status != protocol.StatusAuthorizationFailed {
		t.Fatalf("stale register: %s", protocol.StatusName(status))
	}
	minVal, ok := body.GetUint(0)
	if !ok {
		t.Fatalf("tombstone refusal missing the minimum epoch: %v", body)
	}
	if minEpoch, err := cbor.AsUint(minVal); err != nil || minEpoch != 4 {
		t.Fatalf("minimum epoch: got %v, want 4", minVal)
	}
	// Retrying at the disclosed epoch succeeds and re-joins the account,
	// keeping the username (frozen REGISTER behaviour).
	status, body = syncRegisterAt(t, h, fresh, 4)
	if status != protocol.StatusOK {
		t.Fatalf("recovery register: %s", protocol.StatusName(status))
	}
	username, _, _, err := protocol.ParseRegisterResponse(body)
	if err != nil || username != "sync-h" {
		t.Fatalf("recovery register username: %q %v", username, err)
	}
}

// §8.2: a write may not leap more than one window above the stored
// generation, or above 2^32-1 — otherwise one write at a huge generation
// would leave every honest write below it (SYNC_CONFLICT forever).
func TestSyncGenerationJumpBounded(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a := syncRegister(t, h, "sync-jump")

	// Empty slot: any generation up to the absolute cap is fine.
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(1<<32, syncBlob(0x01, 16))); status != protocol.StatusInvalidEnvelope {
		t.Fatalf("above the absolute cap: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(5, syncBlob(0x02, 16))); status != protocol.StatusOK {
		t.Fatalf("first write: %s", protocol.StatusName(status))
	}
	// 5 + 16 is the furthest accepted; 5 + 17 is refused and changes nothing.
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(5+17, syncBlob(0x03, 16))); status != protocol.StatusInvalidEnvelope {
		t.Fatalf("jump of 17: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(5+16, syncBlob(0x04, 16))); status != protocol.StatusOK {
		t.Fatalf("jump of 16: %s", protocol.StatusName(status))
	}
	// An honest writer can always continue from where the slot stands.
	if status, _ := h.Do(a, protocol.OpSyncPut, syncPutBody(5+16+1, syncBlob(0x05, 16))); status != protocol.StatusOK {
		t.Fatalf("honest next write: %s", protocol.StatusName(status))
	}
}
