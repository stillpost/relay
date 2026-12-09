package api_test

import (
	"encoding/hex"
	"net"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"stillpost/server/internal/api"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/serverkeys"
	"stillpost/server/internal/store"
	"stillpost/server/internal/testkit"
)

// newHarnessCaps is newHarness with an operator-declared capability list
// and an optional profile policy (§ descriptor labels 10 and 12).
func newHarnessCaps(t *testing.T, caps []uint64, profile *protocol.ProfilePolicy) *harness {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + l.Addr().String()
	clock := &fakeClock{now: baseTime}
	keys, err := serverkeys.Load(t.TempDir(), baseURL, 24*time.Hour, clock.Now(), "", caps)
	if err != nil {
		t.Fatal(err)
	}
	if profile != nil {
		keys.Descriptor.Profile = profile
	}
	st := newTestStore(t)
	cfg := api.Config{BaseURL: baseURL, RPID: "localhost", Clock: clock}
	srv := api.New(cfg, st, keys)
	ts := httptest.NewUnstartedServer(srv)
	ts.Listener = l
	ts.Start()
	t.Cleanup(ts.Close)
	info, err := testkit.ServerInfoFromDescriptor(keys.DescriptorCOSE, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	return &harness{t: t, clock: clock, st: st, keys: keys, ts: ts, info: info}
}

func newTestStore(t *testing.T) store.Store {
	t.Helper()
	if os.Getenv("STILLPOST_TEST_STORE") == "sqlite" {
		sq, err := store.OpenSQLite(filepath.Join(t.TempDir(), "relay.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sq.Close() })
		return sq
	}
	return store.NewMemStore()
}

const primaryValue = "primaryRelayTestValue"

// primaryRecords builds a profile carrying a well-formed relay.primary
// whose server id is this test relay's own server id (96 hex).
func primaryRecords(h *harness) map[string]any {
	return map[string]any{
		"name":          "Ada Lovelace",
		"relay.primary": hex.EncodeToString(h.keys.ServerID) + "@relay.example.org",
	}
}

// §9.3: a relay advertising PRIMARY_RELAY accepts relay.primary as if it
// were a core key, even under a restrictive extension policy.
func TestPrimaryRelayAcceptedUnderCapability3(t *testing.T) {
	h := newHarnessCaps(t, []uint64{protocol.CapPrimaryRelay}, &protocol.ProfilePolicy{MaxBytes: 8192})
	ida, _ := testkit.NewIdentity()
	h.register(ida, 2)
	now := h.nowSec()
	if st, reason := h.publish(ida, signProfile(t, ida, 1, now, primaryRecords(h)), nil); st != protocol.StatusOK {
		t.Fatalf("capability-3 relay refused relay.primary: st=%v reason=%s", st, reason)
	}
}

// A relay without capability 3 treats the key as an ordinary extension key
// (frozen §31.5): a restrictive policy refuses the whole record.
func TestPrimaryRelayRefusedWithoutCapability3(t *testing.T) {
	h := newHarnessCaps(t, nil, &protocol.ProfilePolicy{MaxBytes: 8192})
	ida, _ := testkit.NewIdentity()
	h.register(ida, 2)
	now := h.nowSec()
	st, reason := h.publish(ida, signProfile(t, ida, 1, now, primaryRecords(h)), nil)
	if st != protocol.StatusProfileRejected {
		t.Fatalf("expected PROFILE_REJECTED without capability 3, got st=%v reason=%s", st, reason)
	}
	if reason != protocol.ProfileReasonUnsupported {
		t.Fatalf("expected unsupported, got %s", reason)
	}
}

// A relay with the key in its own §31.5 policy accepts it like any other
// registered extension key, capability or not.
func TestPrimaryRelayAcceptedViaExtensionPolicy(t *testing.T) {
	h := newHarnessCaps(t, nil, &protocol.ProfilePolicy{Keys: []string{"relay.primary"}, MaxBytes: 8192})
	ida, _ := testkit.NewIdentity()
	h.register(ida, 2)
	now := h.nowSec()
	if st, reason := h.publish(ida, signProfile(t, ida, 1, now, primaryRecords(h)), nil); st != protocol.StatusOK {
		t.Fatalf("extension-policy relay refused relay.primary: st=%v reason=%s", st, reason)
	}
}

// §9.1: a malformed value is refused whole (§31.6) even under capability 3.
func TestPrimaryRelayMalformedValueRefused(t *testing.T) {
	h := newHarnessCaps(t, []uint64{protocol.CapPrimaryRelay}, &protocol.ProfilePolicy{MaxBytes: 8192})
	ida, _ := testkit.NewIdentity()
	h.register(ida, 2)
	now := h.nowSec()
	recs := primaryRecords(h)
	recs["relay.primary"] = "not-an-address"
	st, reason := h.publish(ida, signProfile(t, ida, 1, now, recs), nil)
	if st != protocol.StatusProfileRejected || reason != protocol.ProfileReasonInvalid {
		t.Fatalf("expected invalid rejection, got st=%v reason=%s", st, reason)
	}
}
