package api_test

import (
	"bytes"
	"testing"

	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/cose"
	"github.com/stillpost/relay/internal/cryptox"
	"github.com/stillpost/relay/internal/protocol"
	"github.com/stillpost/relay/internal/testkit"
)

var pngBytes = append([]byte("\x89PNG\r\n\x1a\n"), bytes.Repeat([]byte{7}, 200)...)

// signProfile signs a profile with the account root under the profile AAD.
func signProfile(t *testing.T, id *testkit.Identity, seq, issued uint64, recs map[string]any) []byte {
	t.Helper()
	payload, err := protocol.EncodeProfile(&protocol.Profile{
		Version: 1, AccountID: id.AccountID, Sequence: seq, IssuedAt: issued, Records: recs,
	})
	if err != nil {
		t.Fatal(err)
	}
	rec, err := cose.Sign(id.Root, cryptox.Fingerprint(id.RootSPKI), payload, []byte(cryptox.ProfileAAD), cryptox.ContentType)
	if err != nil {
		t.Fatal(err)
	}
	return rec
}

func avatarOf(img []byte, mt string) *protocol.ProfileAvatar {
	return &protocol.ProfileAvatar{MediaType: mt, Digest: cryptox.Fingerprint(img), Length: uint64(len(img))}
}

// publish returns the status and, on rejection, the reason.
func (h *harness) publish(id *testkit.Identity, record, avatar []byte) (uint64, string) {
	h.t.Helper()
	st, body := h.Do(id, protocol.OpProfilePublish, protocol.EncodeProfilePublish(record, avatar))
	if st == protocol.StatusProfileRejected && body != nil {
		if v, ok := body.GetUint(0); ok {
			r, _ := cbor.AsText(v)
			return st, r
		}
	}
	return st, ""
}

func TestProfilePublishAndDistribution(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()
	userA := h.register(ida, 2)
	userB := h.register(idb, 1)
	now := h.nowSec()

	rec := signProfile(t, ida, 1, now, map[string]any{
		"name": "Ada Lovelace", "description": "Analyst.\nEngine enthusiast.",
		"avatar": avatarOf(pngBytes, "image/png"), "url": "https://example.org/ada",
		"com.x": "ada_l", "org.example.badge": "first programmer",
	})
	if st, r := h.publish(ida, rec, pngBytes); st != protocol.StatusOK {
		t.Fatalf("publish: %s %s", protocol.StatusName(st), r)
	}

	// Lookup carries the exact signed record (label 8).
	l, _ := protocol.EncodeLookup(userA)
	_, body := h.Do(idb, protocol.OpLookup, l)
	got, ok := body.GetUint(8)
	if !ok {
		t.Fatal("lookup has no profile")
	}
	if gb, _ := cbor.AsBytes(got); !bytes.Equal(gb, rec) {
		t.Fatal("lookup profile differs from the published record")
	}

	// Avatar by digest.
	req := cbor.NewMap(cbor.KV{Key: uint64(0), Val: ida.AccountID}, cbor.KV{Key: uint64(1), Val: cryptox.Fingerprint(pngBytes)})
	st, ab := h.Do(idb, protocol.OpProfileAvatar, req)
	if st != protocol.StatusOK {
		t.Fatalf("avatar: %s", protocol.StatusName(st))
	}
	if v, _ := ab.GetUint(0); !bytes.Equal(v.([]byte), pngBytes) {
		t.Fatal("avatar bytes differ")
	}
	wrong := cbor.NewMap(cbor.KV{Key: uint64(0), Val: ida.AccountID}, cbor.KV{Key: uint64(1), Val: make([]byte, 48)})
	if st, _ := h.Do(idb, protocol.OpProfileAvatar, wrong); st != protocol.StatusAccountNotFound {
		t.Fatalf("stale digest served: %s", protocol.StatusName(st))
	}

	// Fetch items carry the sender's profile (label 5).
	lb2, _ := protocol.EncodeLookup(userB)
	_, lb := h.Do(ida, protocol.OpLookup, lb2)
	entry := lookupEntry(t, lb)
	h.sendText(ida, idb.AccountID, idb.DeviceID, nil, entry.PrekeySPKI, "hello")
	fetch, _ := protocol.EncodeFetch(0)
	_, fb := h.Do(idb, protocol.OpFetch, fetch)
	items, _ := protocol.ParseFetchItems(fb)
	if len(items) != 1 || !bytes.Equal(items[0].SenderProfile, rec) {
		t.Fatal("fetch item does not carry the sender profile")
	}

	// Rollback: an older or equal sequence is refused.
	if st, r := h.publish(ida, signProfile(t, ida, 1, now, map[string]any{"name": "Mallory"}), nil); r != protocol.ProfileReasonStale {
		t.Fatalf("replayed sequence: %s %s", protocol.StatusName(st), r)
	}
	// Keeping the avatar: digest unchanged, bytes omitted.
	keep := signProfile(t, ida, 2, now, map[string]any{"name": "Ada", "avatar": avatarOf(pngBytes, "image/png")})
	if st, r := h.publish(ida, keep, nil); st != protocol.StatusOK {
		t.Fatalf("avatar reuse: %s %s", protocol.StatusName(st), r)
	}
	// Clearing: empty records, higher sequence; avatar is dropped.
	if st, _ := h.publish(ida, signProfile(t, ida, 3, now, map[string]any{}), nil); st != protocol.StatusOK {
		t.Fatal("clear rejected")
	}
	if st, _ := h.Do(idb, protocol.OpProfileAvatar, req); st != protocol.StatusAccountNotFound {
		t.Fatal("cleared profile still serves its avatar")
	}
}

func TestProfileRejections(t *testing.T) {
	h := newHarness(t)
	id, _ := testkit.NewIdentity()
	other, _ := testkit.NewIdentity()
	h.register(id, 0)
	now := h.nowSec()
	seq := uint64(0)
	next := func() uint64 { seq++; return seq }

	cases := []struct {
		name   string
		recs   map[string]any
		avatar []byte
		want   string
	}{
		{"bidi override in name", map[string]any{"name": "evil‮gnp.exe"}, nil, protocol.ProfileReasonInvalid},
		{"line break in name", map[string]any{"name": "two\nlines"}, nil, protocol.ProfileReasonInvalid},
		{"not NFC", map[string]any{"name": "Café"}, nil, protocol.ProfileReasonInvalid},
		{"name too long", map[string]any{"name": string(bytes.Repeat([]byte("a"), 65))}, nil, protocol.ProfileReasonInvalid},
		{"http url", map[string]any{"url": "http://example.org"}, nil, protocol.ProfileReasonInvalid},
		{"x handle with @", map[string]any{"com.x": "@ada"}, nil, protocol.ProfileReasonInvalid},
		{"reserved undotted key", map[string]any{"twitter": "ada"}, nil, protocol.ProfileReasonInvalid},
		{"uppercase key", map[string]any{"Name": "Ada"}, nil, protocol.ProfileReasonInvalid},
		{"avatar missing bytes", map[string]any{"avatar": avatarOf(pngBytes, "image/png")}, nil, protocol.ProfileReasonAvatar},
		{"avatar digest mismatch", map[string]any{"avatar": avatarOf(pngBytes, "image/png")}, append([]byte{}, pngBytes[:len(pngBytes)-1]...), protocol.ProfileReasonAvatar},
		{"avatar type mismatch", map[string]any{"avatar": avatarOf(pngBytes, "image/jpeg")}, pngBytes, protocol.ProfileReasonAvatar},
		{"oversized", map[string]any{"org.example.a": string(bytes.Repeat([]byte("x"), 500)), "org.example.b": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.c": string(bytes.Repeat([]byte("x"), 500)), "org.example.d": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.e": string(bytes.Repeat([]byte("x"), 500)), "org.example.f": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.g": string(bytes.Repeat([]byte("x"), 500)), "org.example.h": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.i": string(bytes.Repeat([]byte("x"), 500)), "org.example.j": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.k": string(bytes.Repeat([]byte("x"), 500)), "org.example.l": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.m": string(bytes.Repeat([]byte("x"), 500)), "org.example.n": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.o": string(bytes.Repeat([]byte("x"), 500)), "org.example.p": string(bytes.Repeat([]byte("x"), 500)),
			"org.example.q": string(bytes.Repeat([]byte("x"), 500))}, nil, protocol.ProfileReasonTooLarge},
	}
	for _, c := range cases {
		if st, r := h.publish(id, signProfile(t, id, next(), now, c.recs), c.avatar); st != protocol.StatusProfileRejected || r != c.want {
			t.Errorf("%s: got %s %q, want %q", c.name, protocol.StatusName(st), r, c.want)
		}
	}

	// Another account's root key, and the right key under the envelope AAD
	// (domain separation: a manifest/envelope signature is never a profile).
	if _, r := h.publish(id, signProfile(t, other, next(), now, map[string]any{"name": "x"}), nil); r != protocol.ProfileReasonSignature {
		t.Errorf("foreign root: %q", r)
	}
	payload, _ := protocol.EncodeProfile(&protocol.Profile{Version: 1, AccountID: id.AccountID, Sequence: next(), IssuedAt: now, Records: map[string]any{"name": "x"}})
	envAAD, _ := cose.Sign(id.Root, cryptox.Fingerprint(id.RootSPKI), payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
	if _, r := h.publish(id, envAAD, nil); r != protocol.ProfileReasonSignature {
		t.Errorf("envelope-AAD signature accepted as profile: %q", r)
	}
	// Signed for another account ID.
	payload, _ = protocol.EncodeProfile(&protocol.Profile{Version: 1, AccountID: other.AccountID, Sequence: next(), IssuedAt: now, Records: map[string]any{}})
	foreign, _ := cose.Sign(id.Root, cryptox.Fingerprint(id.RootSPKI), payload, []byte(cryptox.ProfileAAD), cryptox.ContentType)
	if _, r := h.publish(id, foreign, nil); r != protocol.ProfileReasonAccount {
		t.Errorf("foreign account ID: %q", r)
	}
	// Issued in the future beyond skew.
	if _, r := h.publish(id, signProfile(t, id, next(), now+3600, map[string]any{}), nil); r != protocol.ProfileReasonInvalid {
		t.Errorf("future issue time: %q", r)
	}
}
