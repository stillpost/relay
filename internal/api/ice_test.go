package api_test

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/stillpost/relay/internal/api"
	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/ice"
	"github.com/stillpost/relay/internal/protocol"
	"github.com/stillpost/relay/internal/testkit"
)

func TestICEServers(t *testing.T) {
	// A relay without a media service says so explicitly.
	h := newHarness(t)
	id, _ := testkit.NewIdentity()
	h.register(id, 0)
	if st, _ := h.Do(id, protocol.OpICEServers, cbor.NewMap()); st != protocol.StatusUnsupportedOperation {
		t.Fatalf("no ICE configured: %s", protocol.StatusName(st))
	}

	svc, err := ice.Start("127.0.0.1:0", "127.0.0.1", "localhost", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	h2 := newHarness(t, func(c *api.Config) { c.ICE = svc; c.ICEURLs = svc.URLs })
	id2, _ := testkit.NewIdentity()
	h2.register(id2, 0)
	st, body := h2.Do(id2, protocol.OpICEServers, cbor.NewMap())
	if st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	v, _ := body.GetUint(0)
	arr, _ := cbor.AsArray(v)
	e, _ := cbor.AsMap(arr[0])
	uv, _ := e.GetUint(1)
	user, _ := cbor.AsText(uv)
	parts := strings.SplitN(user, ":", 2)
	if len(parts) != 2 || strings.Contains(user, string(id2.AccountID)) {
		t.Fatalf("username %q is not an opaque time-limited credential", user)
	}
	if exp, err := strconv.ParseInt(parts[0], 10, 64); err != nil || exp <= time.Now().Unix() {
		t.Fatalf("credential expiry %q is not in the future", parts[0])
	}
}
