package api_test

// SPT/1.1 §12 additive relay services: QUOTA_GET (op 25), the optional
// retry_after_seconds body on RATE_LIMITED, and the SUBSCRIBE resume
// token (degrade-never-error).

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"stillpost/server/internal/api"
	"stillpost/server/internal/cbor"
	"stillpost/server/internal/envelope"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/testkit"
)

func TestQuotaGet(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.TransferQuota = 1 << 20 })
	up, _ := testkit.NewIdentity()
	h.register(up, 0)

	st, body := h.Do(up, protocol.OpQuotaGet, nil)
	if st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	if v, ok := body.GetUint(1); !ok || v.(uint64) != 1<<20 {
		t.Fatalf("quota bytes: %v", v)
	}
	if v, _ := body.GetUint(0); v.(uint64) != 0 {
		t.Fatalf("used before upload: %v", v)
	}

	tid := bytes.Repeat([]byte{0xCD}, 16)
	c0 := bytes.Repeat([]byte{2}, 64)
	if st, _ := h.Do(up, protocol.OpTransferPut, putChunk(tid, 0, 1, c0)); st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	st, body = h.Do(up, protocol.OpQuotaGet, nil)
	if st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	if v, _ := body.GetUint(0); v.(uint64) != 64 {
		t.Fatalf("used after upload: %v", v)
	}
}

func TestQuotaGetUnlimited(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.TransferQuota = -1 })
	up, _ := testkit.NewIdentity()
	h.register(up, 0)
	st, body := h.Do(up, protocol.OpQuotaGet, nil)
	if st != protocol.StatusOK {
		t.Fatal(protocol.StatusName(st))
	}
	if v, _ := body.GetUint(1); v.(uint64) != 0 {
		t.Fatalf("unlimited quota must read 0, got %v", v)
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.CtlMax = 1; c.RateWindow = time.Hour })
	up, _ := testkit.NewIdentity()
	h.register(up, 0)

	// First control op consumes the single slot.
	h.Do(up, protocol.OpQuotaGet, nil)
	st, body := h.Do(up, protocol.OpQuotaGet, nil)
	if st != protocol.StatusRateLimited {
		t.Fatalf("expected RATE_LIMITED, got %s", protocol.StatusName(st))
	}
	if body == nil {
		t.Fatal("retry_after_seconds body missing")
	}
	v, ok := body.GetUint(0)
	if !ok || v.(uint64) < 1 || v.(uint64) > 3600 {
		t.Fatalf("retry seconds out of range: %v", v)
	}
}

func TestResumeTokenRoundTrip(t *testing.T) {
	h := newHarness(t)
	up, _ := testkit.NewIdentity()
	h.register(up, 0)

	// First SUBSCRIBE: response carries a fresh label-2 token.
	ws, body, reqID := h.subscribeWith(up, nil)
	if body == nil {
		t.Fatal("no subscribe body")
	}
	v, ok := body.GetUint(2)
	if !ok {
		t.Fatal("SUBSCRIBE response carries no resume token")
	}
	tok, err := cbor.AsBytes(v)
	if err != nil || len(tok) != 4+48 {
		t.Fatalf("resume token shape: len=%d err=%v", len(tok), err)
	}
	ws.Close(websocket.StatusNormalClosure, "")
	_ = reqID

	// Reconnect presenting the token: must succeed. Advance the clock so
	// the fresh token differs.
	h.clock.Advance(2 * time.Second)
	ws2, body2, _ := h.subscribeWith(up, tok)
	if v2, ok := body2.GetUint(2); !ok {
		t.Fatal("resumed subscribe returned no fresh token")
	} else if tok2, _ := cbor.AsBytes(v2); bytes.Equal(tok2, tok) {
		t.Fatal("token was not refreshed")
	}
	ws2.Close(websocket.StatusNormalClosure, "")

	// Reconnect with garbage: degrade-never-error, still 200 with a token.
	ws3, body3, _ := h.subscribeWith(up, []byte("garbage"))
	if _, ok := body3.GetUint(2); !ok {
		t.Fatal("garbage-token subscribe lost its response token")
	}
	ws3.Close(websocket.StatusNormalClosure, "")
}

// subscribeWith dials /v1/stream and sends one SUBSCRIBE whose body is
// nil (plain) or the given resume token under label 0; it returns the
// socket, the decoded response body and the request id.
func (h *harness) subscribeWith(id *testkit.Identity, tok []byte) (*websocket.Conn, *cbor.Map, []byte) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(h.ts.URL, "http")+"/v1/stream", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { ws.CloseNow() })
	ws.SetReadLimit(64 << 20)
	var body *cbor.Map
	if tok != nil {
		body = cbor.NewMap(cbor.KV{Key: uint64(0), Val: tok})
	} else {
		body = cbor.NewMap()
	}
	sub, err := testkit.BuildControl(id, protocol.OpSubscribe, body, h.info, h.nowSec(), 5*time.Minute)
	if err != nil {
		h.t.Fatal(err)
	}
	reqEnv, _, _ := envelope.Open(sub)
	if err := ws.Write(ctx, websocket.MessageBinary, sub); err != nil {
		h.t.Fatal(err)
	}
	_, frame, err := ws.Read(ctx)
	if err != nil {
		h.t.Fatalf("subscribe response: %v", err)
	}
	status, rbody, err := testkit.OpenControlResponse(frame, id, h.info)
	if err != nil || status != protocol.StatusOK {
		h.t.Fatalf("subscribe failed: status=%s err=%v", protocol.StatusName(status), err)
	}
	return ws, rbody, reqEnv.RequestID
}
