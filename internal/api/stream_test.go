package api_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"stillpost/server/internal/api"
	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cryptox"
	"stillpost/server/internal/envelope"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/testkit"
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

// A letter refused for a full mailbox never reached the queue, so the same
// signed bytes must still be accepted once there is room (§15.3, §22.3).
func TestRefusedLetterStaysRetryable(t *testing.T) {
	h := newHarness(t, func(c *api.Config) { c.QueueMaxItems = 1 })
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()
	h.register(ida, 1)
	userB := h.register(idb, 5)
	l, _ := protocol.EncodeLookup(userB)
	conv, _ := cryptox.ConversationID(ida.AccountID, idb.AccountID)
	var blobs [][]byte
	for i := 0; i < 2; i++ {
		_, lb := h.Do(ida, protocol.OpLookup, l)
		payload, _ := protocol.EncodePeerMessage(&protocol.PeerMessage{ConversationID: conv, ContentType: protocol.PeerContentText, CreatedAt: h.nowSec(), Text: "x"})
		blob, _ := testkit.BuildPeerMessage(ida, idb.AccountID, idb.DeviceID, nil, lookupEntry(t, lb).PrekeySPKI, payload, h.nowSec(), h.nowSec()+600)
		blobs = append(blobs, blob)
	}
	first, _, _ := envelope.Open(blobs[0])
	if got := h.sendRaw(ida, blobs[0]); got != protocol.StatusOK {
		t.Fatalf("first letter: %s", protocol.StatusName(got))
	}
	if got := h.sendRaw(ida, blobs[1]); got != protocol.StatusQueueFull {
		t.Fatalf("second letter: %s, want QUEUE_FULL", protocol.StatusName(got))
	}
	ack, _ := protocol.EncodeAck([][]byte{first.MessageID})
	if st, _ := h.Do(idb, protocol.OpAck, ack); st != protocol.StatusOK {
		t.Fatalf("ack: %s", protocol.StatusName(st))
	}
	if got := h.sendRaw(ida, blobs[1]); got != protocol.StatusOK {
		t.Fatalf("retry of the same bytes: %s, want OK", protocol.StatusName(got))
	}
}

// A captured unauthenticated request (here: REGISTER) cannot be replayed.
func TestUnregisteredReplayRefused(t *testing.T) {
	h := newHarness(t)
	id, _ := testkit.NewIdentity()
	manifest, err := id.Manifest(1, h.nowSec(), 30*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := protocol.EncodeRegister(&protocol.RegisterRequest{
		RootSPKI: id.RootSPKI, DeviceID: id.DeviceID, SigningSPKI: id.SigningSPKI,
		EncryptionSPKI: id.EncryptionSPKI, ManifestCOSE: manifest,
	})
	if err != nil {
		t.Fatal(err)
	}
	blob, err := testkit.BuildControl(id, protocol.OpRegister, reg, h.info, h.nowSec(), 5*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, code := h.post(blob); code != http.StatusOK {
		t.Fatalf("first submission: HTTP %d", code)
	}
	// The owner deletes the account; a captured copy must not bring it back.
	if st, _ := h.Do(id, protocol.OpAccountDelete, nil); st != protocol.StatusOK {
		t.Fatalf("delete: %s", protocol.StatusName(st))
	}
	if _, code := h.post(blob); code != http.StatusBadRequest {
		t.Fatalf("replayed submission: HTTP %d, want 400", code)
	}
}
