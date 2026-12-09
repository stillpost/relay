package api_test

// SPT/1.1 enforcement tests: MANIFEST_UPDATE revocation with queue drop
// (§5), the MANIFEST_EXPIRED gate (§6.2), the re-registration epoch
// tombstone (§5.3), and the flagged last-resort prekey (§7).

import (
	"fmt"
	"testing"
	"time"

	"stillpost/server/internal/api"
	"stillpost/server/internal/cbor"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/testkit"
)

// registerDeviceAs registers one device of an account with a chosen
// handle, a number of one-time prekeys, and optionally the flagged
// last-resort prekey. Returns the assigned or chosen handle.
func registerDeviceAs(h *harness, id *testkit.Identity, epoch uint64, prekeys int, lastResort bool, handle string) string {
	h.t.Helper()
	manifest, err := id.ManifestFor(id, epoch, h.nowSec(), protocol.DeviceStatusActive, 30*24*time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	var recs [][]byte
	for i := 0; i < prekeys; i++ {
		rec, err := id.NewPrekey(h.nowSec(), 14*24*time.Hour)
		if err != nil {
			h.t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	if lastResort {
		// 10 days: within the one-time maximum, which the flagged key
		// does not exceed (§7.5).
		rec, err := id.NewPrekeyFlagged(h.nowSec(), 10*24*time.Hour)
		if err != nil {
			h.t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	reg, err := protocol.EncodeRegister(&protocol.RegisterRequest{
		Username:       handle,
		RootSPKI:       id.RootSPKI,
		DeviceID:       id.DeviceID,
		SigningSPKI:    id.SigningSPKI,
		EncryptionSPKI: id.EncryptionSPKI,
		ManifestCOSE:   manifest,
		Prekeys:        recs,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	status, body := h.Do(id, protocol.OpRegister, reg)
	if status != protocol.StatusOK {
		h.t.Fatalf("register: %s", protocol.StatusName(status))
	}
	username, _, _, err := protocol.ParseRegisterResponse(body)
	if err != nil {
		h.t.Fatal(err)
	}
	return username
}

func TestManifestUpdateRevokesDeviceAndDropsQueue(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	b, _ := a.SecondDevice()
	handleA := registerDeviceAs(h, a, 1, 2, false, "")
	// B joins through DEVICE_ADD at the account's next epoch — a second
	// REGISTER at epoch 1 is rightly refused by the tombstone (§5.3).
	addB, err := b.DeviceAdd(h.nowSec(), 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(b, protocol.OpDeviceAdd, addB); status != protocol.StatusOK {
		t.Fatalf("device add: %s", protocol.StatusName(status))
	}
	// Both devices share the account, so B is reached at A's handle.
	handleB := handleA

	// Queue one letter for B while it is still active.
	_, lbody := h.lookupAs(a, b, handleB)
	entryB := lookupEntryFor(t, lbody, b.DeviceID)
	envB := h.sendText(a, b.AccountID, b.DeviceID, h.info.ServerID, entryB.PrekeySPKI, "hello B")
	if len(envB) == 0 {
		t.Fatal("send produced no envelope")
	}

	// A publishes the complete set, revoking B (§5.1). DEVICE_ADD already
	// advanced the account epoch to 2, so the set is epoch 3.
	set, err := a.ManifestSet(3, h.nowSec(), 30*24*time.Hour,
		[]*testkit.Identity{a, b}, []uint64{protocol.DeviceStatusActive, protocol.DeviceStatusRevoked})
	if err != nil {
		t.Fatal(err)
	}
	status, body := h.Do(a, protocol.OpManifestUpdate, set)
	if status != protocol.StatusOK {
		t.Fatalf("manifest update: %s", protocol.StatusName(status))
	}
	// The response discloses the discarded queue depth (§5.2).
	dropped, ok := body.GetUint(0)
	if !ok {
		t.Fatalf("manifest update response missing the drop count: %v", body)
	}
	if d, isUint := dropped.(uint64); !isUint || d != 1 {
		t.Fatalf("queue drop count: got %v (%T), want uint64(1)", dropped, dropped)
	}

	// B is turned away at the door; A keeps working.
	if status, _ := h.Do(b, protocol.OpFetch, mustEncodeFetch(t)); status != protocol.StatusDeviceRevoked {
		t.Fatalf("revoked fetch: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpFetch, mustEncodeFetch(t)); status != protocol.StatusOK {
		t.Fatalf("active fetch: %s", protocol.StatusName(status))
	}

	// A fresh send to B fails per item with DEVICE_REVOKED, sealed to the
	// prekey captured before revocation.
	send, err := protocol.EncodeSend([][]byte{h.buildPeer(a, b.AccountID, b.DeviceID, h.info.ServerID, entryB.PrekeySPKI, "again")})
	if err != nil {
		t.Fatal(err)
	}
	status, sbody := h.Do(a, protocol.OpSend, send)
	if status != protocol.StatusOK {
		t.Fatalf("send: %s", protocol.StatusName(status))
	}
	results, err := protocol.ParseSendResponse(sbody)
	if err != nil || len(results) != 1 || results[0].Status != protocol.StatusDeviceRevoked {
		t.Fatalf("send to revoked device: %+v %v", results, err)
	}
}

func TestManifestExpiredGate(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	registerDeviceAs(h, a, 1, 2, false, "")

	// Past the manifest's 30-day validity, every authenticated operation
	// except MANIFEST_UPDATE answers MANIFEST_EXPIRED (§6.2).
	h.clock.Advance(31 * 24 * time.Hour)
	if status, _ := h.Do(a, protocol.OpFetch, mustEncodeFetch(t)); status != protocol.StatusManifestExpired {
		t.Fatalf("expired fetch: %s", protocol.StatusName(status))
	}

	set, err := a.ManifestSet(2, h.nowSec(), 30*24*time.Hour,
		[]*testkit.Identity{a}, []uint64{protocol.DeviceStatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, set); status != protocol.StatusOK {
		t.Fatalf("refresh under expiry: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(a, protocol.OpFetch, mustEncodeFetch(t)); status != protocol.StatusOK {
		t.Fatalf("fetch after refresh: %s", protocol.StatusName(status))
	}

	// Replay of the same epoch is refused: the epoch must strictly
	// advance (§5.3).
	if status, _ := h.Do(a, protocol.OpManifestUpdate, set); status != protocol.StatusAuthorizationFailed {
		t.Fatalf("replayed epoch: %s", protocol.StatusName(status))
	}
}

func TestEpochTombstoneSurvivesDeletion(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	registerDeviceAs(h, a, 3, 1, false, "")

	// Erase the account; the relay keeps the highest accepted epoch for
	// the root (§5.3). The body is empty: this op erases, it names nothing.
	if status, _ := h.Do(a, protocol.OpAccountDelete, nil); status != protocol.StatusOK {
		t.Fatalf("delete: %s", protocol.StatusName(status))
	}

	// Re-registering at the deleted account's epoch is a resurrection of
	// possibly-revoked devices and must fail.
	if status, _ := tryRegister(h, a, 3); status != protocol.StatusAuthorizationFailed {
		t.Fatalf("stale re-registration: %s", protocol.StatusName(status))
	}
	// A strictly higher epoch is the owner's re-registration.
	if status, _ := tryRegister(h, a, 4); status != protocol.StatusOK {
		t.Fatalf("fresh re-registration: %s", protocol.StatusName(status))
	}
}

func TestLastResortPrekeyServesWhenPoolEmpty(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.LookupMax = 10_000 })
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	handle := registerDeviceAs(h, a, 1, 0, true, "lrs") // no one-time prekeys, one flagged key

	if pk, err := h.st.ReserveLastResort(a.AccountID, a.DeviceID, h.clock.Now()); err != nil {
		t.Fatalf("no flagged prekey in the store: %v", err)
	} else {
		_ = pk
	}
	_, body := h.lookupAs(a, a, handle)
	e := lookupEntry(t, body)
	if !e.LastResort {
		t.Fatal("empty pool must hand out the flagged last-resort prekey (§7.2)")
	}
	first := string(e.PrekeyID)

	// Reuse: the flagged key is reservable again and again, same ID (§7.3).
	for i := 0; i < 3; i++ {
		_, body := h.lookupAs(a, a, handle)
		e := lookupEntry(t, body)
		if !e.LastResort || string(e.PrekeyID) != first {
			t.Fatalf("lookup %d: reuse broken", i)
		}
	}
}

func TestLastResortHourlyCap(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.LookupMax = 10_000; c.RateMax = 10_000 })
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	handle := registerDeviceAs(h, a, 1, 0, true, "lrc")

	// Thirty distinct senders within the hour are offered the key; the
	// 31st gets no prekey at all (§7.2). Offers are counted per requesting
	// account, so the cap bounds how many senders can use the reduced path.
	var last *testkit.Identity
	for i := 0; i < 31; i++ {
		r, _ := testkit.NewIdentity()
		registerDeviceAs(h, r, 1, 0, false, fmt.Sprintf("lrq%d", i))
		last = r
		_, body := h.lookupAs(r, a, handle)
		_, _, _, _, _, entries, _, _, err := protocol.ParseLookupResponse(body)
		if err != nil || len(entries) != 1 {
			t.Fatalf("lookup %d: %v", i, err)
		}
		if i < 30 && entries[0].PrekeyID == nil {
			t.Fatalf("lookup %d: expected the flagged prekey", i)
		}
		if i == 30 && entries[0].PrekeyID != nil {
			t.Fatal("31st distinct sender in the hour must not be offered a prekey")
		}
	}
	_ = last
}

// Repeated lookups by one requester are one offer (§7.2): hammering LOOKUP
// cannot burn a victim's last-resort caps.
func TestLastResortRepeatLookupsCountOnce(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.LookupMax = 10_000 })
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	handle := registerDeviceAs(h, a, 1, 0, true, "lrr")
	for i := 0; i < 150; i++ {
		_, body := h.lookupAs(a, a, handle)
		if e := lookupEntry(t, body); !e.LastResort {
			t.Fatalf("lookup %d: one requester's repeats must not exhaust the caps", i)
		}
	}
}

func TestPrekeyUploadKeepsFlaggedKey(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	handle := registerDeviceAs(h, a, 1, 2, true, "keep")

	// A routine pool replacement must not evict the flagged key (§7.3).
	var recs [][]byte
	for i := 0; i < 3; i++ {
		rec, err := a.NewPrekey(h.nowSec(), 14*24*time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		recs = append(recs, rec)
	}
	up, err := protocol.EncodePrekeyUpload(recs)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpPrekeyUpload, up); status != protocol.StatusOK {
		t.Fatalf("upload: %s", protocol.StatusName(status))
	}
	// Drain the fresh pool with lookups; the flagged key takes over when
	// the pool empties.
	for i := 0; i < 4; i++ {
		_, body := h.lookupAs(a, a, handle)
		_, _, _, _, _, entries, _, _, err := protocol.ParseLookupResponse(body)
		if err != nil || len(entries) != 1 {
			t.Fatalf("lookup %d: %v", i, err)
		}
	}
	_, body := h.lookupAs(a, a, handle)
	e := lookupEntry(t, body)
	if !e.LastResort {
		t.Fatal("flagged key must survive pool replacement")
	}
}

func tryRegister(h *harness, id *testkit.Identity, epoch uint64) (uint64, *cbor.Map) {
	h.t.Helper()
	manifest, err := id.ManifestFor(id, epoch, h.nowSec(), protocol.DeviceStatusActive, 30*24*time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	rec, err := id.NewPrekey(h.nowSec(), 14*24*time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	reg, err := protocol.EncodeRegister(&protocol.RegisterRequest{
		Username:       "",
		RootSPKI:       id.RootSPKI,
		DeviceID:       id.DeviceID,
		SigningSPKI:    id.SigningSPKI,
		EncryptionSPKI: id.EncryptionSPKI,
		ManifestCOSE:   manifest,
		Prekeys:        [][]byte{rec},
	})
	if err != nil {
		h.t.Fatal(err)
	}
	return h.Do(id, protocol.OpRegister, reg)
}

func TestManifestUpdateMayOmitRevokedDevice(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	b, _ := a.SecondDevice()
	registerDeviceAs(h, a, 1, 2, false, "")
	addB, err := b.DeviceAdd(h.nowSec(), 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(b, protocol.OpDeviceAdd, addB); status != protocol.StatusOK {
		t.Fatalf("device add: %s", protocol.StatusName(status))
	}
	// Revoke B with the full set.
	set, err := a.ManifestSet(3, h.nowSec(), 30*24*time.Hour,
		[]*testkit.Identity{a, b}, []uint64{protocol.DeviceStatusActive, protocol.DeviceStatusRevoked})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, set); status != protocol.StatusOK {
		t.Fatalf("revoke: %s", protocol.StatusName(status))
	}
	// The next update may omit B entirely: the relay carries its revoked
	// status and manifest forward (§5.1).
	refresh, err := a.ManifestSet(4, h.nowSec(), 30*24*time.Hour,
		[]*testkit.Identity{a}, []uint64{protocol.DeviceStatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, refresh); status != protocol.StatusOK {
		t.Fatalf("refresh omitting revoked device: %s", protocol.StatusName(status))
	}
	// B stays revoked.
	if status, _ := h.Do(b, protocol.OpFetch, mustEncodeFetch(t)); status != protocol.StatusDeviceRevoked {
		t.Fatalf("carried-forward status: %s", protocol.StatusName(status))
	}
}

// §6.4: a manifest set whose validity interval exceeds 30 days is refused.
func TestManifestUpdateRefusesOverlongValidity(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	registerDeviceAs(h, a, 1, 2, false, "")
	set, err := a.ManifestSet(2, h.nowSec(), 31*24*time.Hour,
		[]*testkit.Identity{a}, []uint64{protocol.DeviceStatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, set); status != protocol.StatusInvalidCertificate {
		t.Fatalf("31-day validity: %s", protocol.StatusName(status))
	}
	ok, err := a.ManifestSet(2, h.nowSec(), 30*24*time.Hour,
		[]*testkit.Identity{a}, []uint64{protocol.DeviceStatusActive})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, ok); status != protocol.StatusOK {
		t.Fatalf("30-day validity: %s", protocol.StatusName(status))
	}
}

// A revoked device must not strand the account: a replacement joins
// through DEVICE_ADD at the next epoch while the revoked device stays
// revoked (frozen §17.2 freeze note: replaced end to end, not merely
// revoked).
func TestDeviceAddAfterRevocation(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	b, _ := a.SecondDevice()
	c, _ := a.SecondDevice()
	registerDeviceAs(h, a, 1, 2, false, "")
	addB, err := b.DeviceAdd(h.nowSec(), 2, 2)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(b, protocol.OpDeviceAdd, addB); status != protocol.StatusOK {
		t.Fatalf("device add B: %s", protocol.StatusName(status))
	}
	set, err := a.ManifestSet(3, h.nowSec(), 30*24*time.Hour,
		[]*testkit.Identity{a, b}, []uint64{protocol.DeviceStatusActive, protocol.DeviceStatusRevoked})
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpManifestUpdate, set); status != protocol.StatusOK {
		t.Fatalf("revoke B: %s", protocol.StatusName(status))
	}
	addC, err := c.DeviceAdd(h.nowSec(), 4, 2)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(c, protocol.OpDeviceAdd, addC); status != protocol.StatusOK {
		t.Fatalf("device add C after revoking B: %s", protocol.StatusName(status))
	}
	if status, _ := h.Do(b, protocol.OpFetch, mustEncodeFetch(t)); status != protocol.StatusDeviceRevoked {
		t.Fatalf("B after C joined: %s", protocol.StatusName(status))
	}
}

// §6.2 fail-closed: a manifest the relay cannot parse counts as expired,
// so the account is refused everything but MANIFEST_UPDATE until it
// publishes a fresh set.
func TestUnparseableManifestCountsAsExpired(t *testing.T) {
	h := newHarness(t)
	defer h.ts.Close()
	a, _ := testkit.NewIdentity()
	registerDeviceAs(h, a, 1, 2, false, "")
	if err := h.st.UpdateManifest(a.AccountID, []byte("not a cose blob"), 1); err != nil {
		t.Fatal(err)
	}
	if status, _ := h.Do(a, protocol.OpFetch, mustEncodeFetch(t)); status != protocol.StatusManifestExpired {
		t.Fatalf("unparseable manifest fetch: %s", protocol.StatusName(status))
	}
}
