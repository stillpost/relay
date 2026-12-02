package api_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/stillpost/relay/internal/api"
	"github.com/stillpost/relay/internal/cbor"
	"github.com/stillpost/relay/internal/cryptox"
	"github.com/stillpost/relay/internal/envelope"
	"github.com/stillpost/relay/internal/protocol"
	"github.com/stillpost/relay/internal/testkit"
)

// dialStream opens /v1/stream and subscribes as id; it returns the socket
// and the subscription's backlog.
func (h *harness) dialStream(id *testkit.Identity) (*websocket.Conn, []*protocol.FetchItem, []byte) {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(h.ts.URL, "http")+"/v1/stream", nil)
	if err != nil {
		h.t.Fatal(err)
	}
	h.t.Cleanup(func() { ws.CloseNow() })
	ws.SetReadLimit(64 << 20)
	sub, err := testkit.BuildControl(id, protocol.OpSubscribe, cbor.NewMap(), h.info, h.nowSec(), 5*time.Minute)
	if err != nil {
		h.t.Fatal(err)
	}
	reqEnv, _, _ := envelope.Open(sub)
	if err := ws.Write(ctx, websocket.MessageBinary, sub); err != nil {
		h.t.Fatal(err)
	}
	items := h.readPush(ws, id, reqEnv.RequestID)
	return ws, items, reqEnv.RequestID
}

// readPush reads one frame, verifies it as a CONTROL_RESPONSE from the relay
// to id for the subscription, and returns its items.
func (h *harness) readPush(ws *websocket.Conn, id *testkit.Identity, requestID []byte) []*protocol.FetchItem {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	typ, frame, err := ws.Read(ctx)
	if err != nil || typ != websocket.MessageBinary {
		h.t.Fatalf("read push: %v %v", typ, err)
	}
	env, _, err := envelope.Open(frame)
	if err != nil || env.Class != envelope.ClassControlResponse || !bytes.Equal(env.RequestID, requestID) {
		h.t.Fatalf("push is not a response to the subscription: %v", err)
	}
	status, body, err := testkit.OpenControlResponse(frame, id, h.info)
	if err != nil || status != protocol.StatusOK {
		h.t.Fatalf("push verification: %v %s", err, protocol.StatusName(status))
	}
	items, err := protocol.ParseFetchItems(body)
	if err != nil {
		h.t.Fatal(err)
	}
	return items
}

func TestStreamPushesAndKeepsAtLeastOnce(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()
	h.register(ida, 1)
	userB := h.register(idb, 5)
	l, _ := protocol.EncodeLookup(userB)

	// One letter queued while B is offline: the subscription returns it.
	_, lb := h.Do(ida, protocol.OpLookup, l)
	h.sendText(ida, idb.AccountID, idb.DeviceID, nil, lookupEntry(t, lb).PrekeySPKI, "while you were out")
	ws, backlog, rid := h.dialStream(idb)
	if len(backlog) != 1 {
		t.Fatalf("backlog %d, want 1", len(backlog))
	}

	// A new letter is pushed without any fetch.
	_, lb = h.Do(ida, protocol.OpLookup, l)
	h.sendText(ida, idb.AccountID, idb.DeviceID, nil, lookupEntry(t, lb).PrekeySPKI, "live")
	pushed := h.readPush(ws, idb, rid)
	if len(pushed) != 1 {
		t.Fatalf("pushed %d, want 1", len(pushed))
	}
	payload, _, err := testkit.OpenPeerMessage(pushed[0].Envelope, idb, pushed[0].SenderSigning)
	if err != nil {
		t.Fatalf("pushed letter: %v", err)
	}
	if pm, err := protocol.ParsePeerMessage(payload); err != nil || pm.Text != "live" {
		t.Fatalf("pushed letter content: %v", err)
	}

	// Pushing is not acknowledging: both letters are still queued.
	fetch, _ := protocol.EncodeFetch(0)
	_, fb := h.Do(idb, protocol.OpFetch, fetch)
	if items, _ := protocol.ParseFetchItems(fb); len(items) != 2 {
		t.Fatalf("queue after push has %d items, want 2", len(items))
	}
}

func TestSubscribeOnlyOnStream(t *testing.T) {
	h := newHarness(t)
	id, _ := testkit.NewIdentity()
	h.register(id, 0)
	if st, _ := h.Do(id, protocol.OpSubscribe, cbor.NewMap()); st != protocol.StatusUnsupportedOperation {
		t.Fatalf("SUBSCRIBE over HTTP: %s", protocol.StatusName(st))
	}
}

func TestStreamRejectsNonEnvelopes(t *testing.T) {
	h := newHarness(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(h.ts.URL, "http")+"/v1/stream", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = ws.Write(ctx, websocket.MessageText, []byte(`{"op":"fetch"}`))
	if _, _, err := ws.Read(ctx); websocket.CloseStatus(err) != websocket.StatusUnsupportedData {
		t.Fatalf("text frame not refused: %v", err)
	}
	ws2, _, _ := websocket.Dial(ctx, "ws"+strings.TrimPrefix(h.ts.URL, "http")+"/v1/stream", nil)
	_ = ws2.Write(ctx, websocket.MessageBinary, []byte("not an envelope"))
	if _, _, err := ws2.Read(ctx); websocket.CloseStatus(err) != websocket.StatusPolicyViolation {
		t.Fatalf("garbage frame not refused: %v", err)
	}
	_ = http.StatusOK
}

// sendRaw submits one routed envelope and returns its per-envelope status.
func (h *harness) sendRaw(id *testkit.Identity, blob []byte) uint64 {
	h.t.Helper()
	send, _ := protocol.EncodeSend([][]byte{blob})
	st, body := h.Do(id, protocol.OpSend, send)
	if st != protocol.StatusOK {
		h.t.Fatalf("send: %s", protocol.StatusName(st))
	}
	res, _ := protocol.ParseSendResponse(body)
	return res[0].Status
}

func TestQueueQuota(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.QueueMaxItems = 2 })
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()
	h.register(ida, 1)
	userB := h.register(idb, 5)
	l, _ := protocol.EncodeLookup(userB)
	conv, _ := cryptox.ConversationID(ida.AccountID, idb.AccountID)
	var got []uint64
	for i := 0; i < 3; i++ {
		_, lb := h.Do(ida, protocol.OpLookup, l)
		payload, _ := protocol.EncodePeerMessage(&protocol.PeerMessage{ConversationID: conv, ContentType: protocol.PeerContentText, CreatedAt: h.nowSec(), Text: "x"})
		blob, _ := testkit.BuildPeerMessage(ida, idb.AccountID, idb.DeviceID, nil, lookupEntry(t, lb).PrekeySPKI, payload, h.nowSec(), h.nowSec()+600)
		got = append(got, h.sendRaw(ida, blob))
	}
	if got[0] != protocol.StatusOK || got[1] != protocol.StatusOK || got[2] != protocol.StatusQueueFull {
		t.Fatalf("statuses %v, want OK OK QUEUE_FULL", got)
	}
}

func TestCallSignalIsShortLived(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()
	h.register(ida, 1)
	userB := h.register(idb, 2)
	l, _ := protocol.EncodeLookup(userB)
	_, lb := h.Do(ida, protocol.OpLookup, l)
	// The envelope asks for ten minutes; the relay keeps a ring for 90 s.
	blob, _ := testkit.BuildRouted(envelope.ClassCallSignal, ida, idb.AccountID, idb.DeviceID, nil, lookupEntry(t, lb).PrekeySPKI, []byte("ring"), h.nowSec(), h.nowSec()+600)
	if st := h.sendRaw(ida, blob); st != protocol.StatusOK {
		t.Fatalf("call signal refused: %s", protocol.StatusName(st))
	}
	fetch, _ := protocol.EncodeFetch(0)
	_, fb := h.Do(idb, protocol.OpFetch, fetch)
	if items, _ := protocol.ParseFetchItems(fb); len(items) != 1 {
		t.Fatal("call signal not delivered")
	}
	h.clock.Advance(2 * time.Minute)
	_, fb = h.Do(idb, protocol.OpFetch, fetch)
	if items, _ := protocol.ParseFetchItems(fb); len(items) != 0 {
		t.Fatal("stale call signal still queued")
	}
}
