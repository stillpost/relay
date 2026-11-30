package api_test

import (
	"bytes"
	"crypto/ecdsa"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"stillpost/server/internal/api"
	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cms"
	"stillpost/server/internal/cryptox"
	"stillpost/server/internal/envelope"
	"stillpost/server/internal/identity"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/serverkeys"
	"stillpost/server/internal/store"
	"stillpost/server/internal/testkit"
)

var baseTime = time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

type harness struct {
	t     *testing.T
	clock *fakeClock
	st    store.Store
	keys  *serverkeys.Keys
	ts    *httptest.Server
	info  *testkit.ServerInfo
}

func newHarness(t *testing.T, opts ...func(*api.Config)) *harness {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	baseURL := "http://" + l.Addr().String()
	clock := &fakeClock{now: baseTime}
	keys, err := serverkeys.Load(t.TempDir(), baseURL, 24*time.Hour, clock.Now())
	if err != nil {
		t.Fatal(err)
	}
	var st store.Store = store.NewMemStore()
	// STILLPOST_TEST_STORE=sqlite runs the whole suite on the durable store.
	if os.Getenv("STILLPOST_TEST_STORE") == "sqlite" {
		sq, err := store.OpenSQLite(filepath.Join(t.TempDir(), "relay.db"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { sq.Close() })
		st = sq
	}
	cfg := api.Config{
		BaseURL: baseURL,
		RPID:    "localhost",
		Origin:  baseURL,
		Clock:   clock,
	}
	for _, o := range opts {
		o(&cfg)
	}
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

func (h *harness) nowSec() uint64 { return uint64(h.clock.Now().Unix()) }

func (h *harness) post(blob []byte) ([]byte, int) {
	h.t.Helper()
	resp, err := http.Post(h.ts.URL+"/v1/control", "application/octet-stream", bytes.NewReader(blob))
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	body := make([]byte, 0, 4096)
	buf := make([]byte, 32*1024)
	for {
		n, rerr := resp.Body.Read(buf)
		body = append(body, buf[:n]...)
		if rerr != nil {
			break
		}
	}
	return body, resp.StatusCode
}

// Do submits a control operation for id and returns the semantic status
// and response body, failing the test on transport-level errors.
func (h *harness) Do(id *testkit.Identity, op uint64, body *cbor.Map) (uint64, *cbor.Map) {
	h.t.Helper()
	blob, err := testkit.BuildControl(id, op, body, h.info, h.nowSec(), 5*time.Minute)
	if err != nil {
		h.t.Fatal(err)
	}
	respBlob, code := h.post(blob)
	if code != http.StatusOK {
		h.t.Fatalf("op %d: transport status %d", op, code)
	}
	status, rbody, err := testkit.OpenControlResponse(respBlob, id, h.info)
	if err != nil {
		h.t.Fatalf("op %d: response verification failed: %v", op, err)
	}
	return status, rbody
}

// register performs the full unregistered flow: challenge acquisition,
// WebAuthn mock registration, account creation with initial prekeys. It
// returns the allocated username and the retained credential key.
func (h *harness) register(id *testkit.Identity, prekeys int) (username string, cred *ecdsa.PrivateKey, credID []byte) {
	h.t.Helper()
	return h.registerAs(id, prekeys, "")
}

// registerAs registers with a chosen handle ("" = private random alias).
func (h *harness) registerAs(id *testkit.Identity, prekeys int, handle string) (username string, cred *ecdsa.PrivateKey, credID []byte) {
	h.t.Helper()
	chBody, err := protocol.EncodeAuthChallenge(id.EncryptionSPKI, handle)
	if err != nil {
		h.t.Fatal(err)
	}
	status, body := h.Do(id, protocol.OpAuthChallenge, chBody)
	if status != protocol.StatusOK {
		h.t.Fatalf("challenge: status %s", protocol.StatusName(status))
	}
	challenge, _, _, _, err := protocol.ParseAuthChallengeResponse(body)
	if err != nil {
		h.t.Fatal(err)
	}
	att, cd, cred, credID, err := testkit.MockRegistration("localhost", h.ts.URL, challenge)
	if err != nil {
		h.t.Fatal(err)
	}
	manifest, err := id.Manifest(1, h.nowSec(), 30*24*time.Hour)
	if err != nil {
		h.t.Fatal(err)
	}
	var prekeyRecs [][]byte
	for i := 0; i < prekeys; i++ {
		rec, err := id.NewPrekey(h.nowSec(), 14*24*time.Hour)
		if err != nil {
			h.t.Fatal(err)
		}
		prekeyRecs = append(prekeyRecs, rec)
	}
	reg, err := protocol.EncodeRegister(&protocol.RegisterRequest{
		Username:       handle,
		RootSPKI:       id.RootSPKI,
		DeviceID:       id.DeviceID,
		SigningSPKI:    id.SigningSPKI,
		EncryptionSPKI: id.EncryptionSPKI,
		ManifestCOSE:   manifest,
		Attestation:    att,
		ClientDataJSON: cd,
		Prekeys:        prekeyRecs,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	status, body = h.Do(id, protocol.OpRegister, reg)
	if status != protocol.StatusOK {
		h.t.Fatalf("register: status %s", protocol.StatusName(status))
	}
	username, accountID, _, err := protocol.ParseRegisterResponse(body)
	if err != nil {
		h.t.Fatal(err)
	}
	if string(accountID) != string(id.AccountID) {
		h.t.Fatal("server account ID does not match the client-derived account ID")
	}
	return username, cred, credID
}

func lookupEntry(t *testing.T, body *cbor.Map) *protocol.ContactEntry {
	t.Helper()
	_, _, _, _, _, entries, _, _, err := protocol.ParseLookupResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("expected one device entry, got %d", len(entries))
	}
	e := entries[0]
	if e.PrekeyID == nil || e.PrekeySPKI == nil {
		t.Fatal("bundle entry has no reserved prekey")
	}
	return e
}

// sendText encrypts and submits one peer text message from id to the
// recipient described by entry, and requires an OK per-item result.
func (h *harness) sendText(id *testkit.Identity, recipientAccount, recipientDevice, recipientServer, prekeySPKI []byte, text string) []byte {
	h.t.Helper()
	convID, err := cryptox.ConversationID(id.AccountID, recipientAccount)
	if err != nil {
		h.t.Fatal(err)
	}
	payload, err := protocol.EncodePeerMessage(&protocol.PeerMessage{
		ConversationID: convID,
		ContentType:    protocol.PeerContentText,
		CreatedAt:      h.nowSec(),
		Text:           text,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	peer, err := testkit.BuildPeerMessage(id, recipientAccount, recipientDevice, recipientServer,
		prekeySPKI, payload, h.nowSec(), h.nowSec()+600)
	if err != nil {
		h.t.Fatal(err)
	}
	send, err := protocol.EncodeSend([][]byte{peer})
	if err != nil {
		h.t.Fatal(err)
	}
	status, body := h.Do(id, protocol.OpSend, send)
	if status != protocol.StatusOK {
		h.t.Fatalf("send: %s", protocol.StatusName(status))
	}
	results, err := protocol.ParseSendResponse(body)
	if err != nil || len(results) != 1 || results[0].Status != protocol.StatusOK {
		h.t.Fatalf("send results: %+v %v", results, err)
	}
	return peer
}

func (h *harness) fetchAll(id *testkit.Identity) [][]byte {
	h.t.Helper()
	fetch, _ := protocol.EncodeFetch(0)
	status, body := h.Do(id, protocol.OpFetch, fetch)
	if status != protocol.StatusOK {
		h.t.Fatalf("fetch: %s", protocol.StatusName(status))
	}
	blobs, err := protocol.ParseFetchResponse(body)
	if err != nil {
		h.t.Fatal(err)
	}
	return blobs
}

// ---------------------------------------------------------------------------
// Local flow
// ---------------------------------------------------------------------------

func TestLocalMessagingFlow(t *testing.T) {
	h := newHarness(t)
	ida, err := testkit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idb, err := testkit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	_, _, _ = h.register(ida, 3)
	userB, _, _ := h.register(idb, 3)

	lookup, err := protocol.EncodeLookup(userB)
	if err != nil {
		t.Fatal(err)
	}
	status, body := h.Do(ida, protocol.OpLookup, lookup)
	if status != protocol.StatusOK {
		t.Fatalf("lookup: status %s", protocol.StatusName(status))
	}
	entry := lookupEntry(t, body)

	peer := h.sendText(ida, idb.AccountID, idb.DeviceID, nil, entry.PrekeySPKI, "the relay must never read this")

	blobs := h.fetchAll(idb)
	if len(blobs) != 1 {
		t.Fatalf("fetch returned %d envelopes", len(blobs))
	}
	gotPayload, gotEnv, err := testkit.OpenPeerMessage(blobs[0], idb, ida.SigningSPKI)
	if err != nil {
		t.Fatalf("peer verification failed: %v", err)
	}
	msg, err := protocol.ParsePeerMessage(gotPayload)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text != "the relay must never read this" {
		t.Fatalf("wrong plaintext: %q", msg.Text)
	}
	convID, _ := cryptox.ConversationID(ida.AccountID, idb.AccountID)
	if string(msg.ConversationID) != string(convID) {
		t.Fatal("conversation ID mismatch")
	}

	// Ack deletes from the queue; a second fetch is empty.
	ack, _ := protocol.EncodeAck([][]byte{gotEnv.MessageID})
	status, body = h.Do(idb, protocol.OpAck, ack)
	if status != protocol.StatusOK {
		t.Fatalf("ack: %s", protocol.StatusName(status))
	}
	if n, _ := protocol.ParseAckResponse(body); n != 1 {
		t.Fatalf("ack deleted %d", n)
	}
	if after := h.fetchAll(idb); len(after) != 0 {
		t.Fatalf("queue not empty after ack: %d", len(after))
	}

	// Replaying the same peer envelope bytes under a fresh control envelope
	// is rejected at the item level (§22.3).
	resend, _ := protocol.EncodeSend([][]byte{peer})
	status, body = h.Do(ida, protocol.OpSend, resend)
	if status != protocol.StatusOK {
		t.Fatalf("resend control: %s", protocol.StatusName(status))
	}
	results, _ := protocol.ParseSendResponse(body)
	if len(results) != 1 || results[0].Status != protocol.StatusReplayDetected {
		t.Fatalf("replayed peer envelope accepted: %+v", results)
	}

	// Expired peer envelope is rejected (§22.1). The expiry must be older
	// than the clock-skew grace window, which legitimately tolerates
	// freshly-expired envelopes (§22.2).
	convID2, _ := cryptox.ConversationID(ida.AccountID, idb.AccountID)
	expiredPayload, _ := protocol.EncodePeerMessage(&protocol.PeerMessage{
		ConversationID: convID2, ContentType: protocol.PeerContentText,
		CreatedAt: h.nowSec() - 1300, Text: "too late",
	})
	expired, err := testkit.BuildPeerMessage(ida, idb.AccountID, idb.DeviceID, nil,
		entry.PrekeySPKI, expiredPayload, h.nowSec()-1200, h.nowSec()-600)
	if err != nil {
		t.Fatal(err)
	}
	expiredSend, _ := protocol.EncodeSend([][]byte{expired})
	status, body = h.Do(ida, protocol.OpSend, expiredSend)
	if status != protocol.StatusOK {
		t.Fatalf("expired send control: %s", protocol.StatusName(status))
	}
	results, _ = protocol.ParseSendResponse(body)
	if len(results) != 1 || results[0].Status != protocol.StatusMessageExpired {
		t.Fatalf("expired envelope not rejected: %+v", results)
	}

	// Unknown operation: UNSUPPORTED_OPERATION (§30.1).
	status, _ = h.Do(ida, 99, cbor.NewMap())
	if status != protocol.StatusUnsupportedOperation {
		t.Fatalf("unknown op returned %s", protocol.StatusName(status))
	}
}

// TestRelayCannotDecryptPeerContent asserts the core §11.2 property from
// the server side: the queue holds the original opaque envelope bytes, and
// the peer CMS content cannot be opened with any server key.
func TestRelayCannotDecryptPeerContent(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()
	_, _, _ = h.register(ida, 1)
	userB, _, _ := h.register(idb, 1)
	lookup, _ := protocol.EncodeLookup(userB)
	_, body := h.Do(ida, protocol.OpLookup, lookup)
	entry := lookupEntry(t, body)
	peer := h.sendText(ida, idb.AccountID, idb.DeviceID, nil, entry.PrekeySPKI, "opaque to the relay")

	// Inspect the queue directly: the stored object is the exact signed
	// envelope, not any server-processed form.
	items, err := h.st.QueueFetch(idb.AccountID, idb.DeviceID, 10, h.clock.Now())
	if err != nil || len(items) != 1 {
		t.Fatalf("queue inspection: %d items, %v", len(items), err)
	}
	if !bytes.Equal(items[0].Envelope, peer) {
		t.Fatal("queue did not preserve the original signed envelope bytes")
	}
	// The server's own keys must not open the peer CMS.
	env, _, err := envelope.Open(items[0].Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cms.Decrypt(env.CMS, h.keys.ServiceEncryptionSKI, h.keys.ServiceEnc); err == nil {
		t.Fatal("server service key decrypted peer CMS content")
	}
}

// ---------------------------------------------------------------------------
// Passkey authentication ceremony
// ---------------------------------------------------------------------------

func TestAuthAssertionFlow(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	username, cred, credID := h.register(ida, 0)

	status, body := h.Do(ida, protocol.OpAuthChallenge, cbor.NewMap())
	if status != protocol.StatusOK {
		t.Fatalf("challenge: %s", protocol.StatusName(status))
	}
	challenge, _, _, _, err := protocol.ParseAuthChallengeResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	cd, authData, sig, err := testkit.MockAssertion(cred, "localhost", h.ts.URL, challenge, 1)
	if err != nil {
		t.Fatal(err)
	}
	asrt, err := protocol.EncodeAuthAssert(username, credID, cd, authData, sig)
	if err != nil {
		t.Fatal(err)
	}
	if status, _ = h.Do(ida, protocol.OpAuthAssert, asrt); status != protocol.StatusOK {
		t.Fatalf("assert: %s", protocol.StatusName(status))
	}

	// Replaying the same sign count is clone-detected (§8.5).
	_, body = h.Do(ida, protocol.OpAuthChallenge, cbor.NewMap())
	challenge2, _, _, _, err := protocol.ParseAuthChallengeResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	cd2, authData2, sig2, err := testkit.MockAssertion(cred, "localhost", h.ts.URL, challenge2, 1)
	if err != nil {
		t.Fatal(err)
	}
	asrt2, _ := protocol.EncodeAuthAssert(username, credID, cd2, authData2, sig2)
	if status, _ = h.Do(ida, protocol.OpAuthAssert, asrt2); status != protocol.StatusPasskeyInvalid {
		t.Fatalf("clone assertion accepted: %s", protocol.StatusName(status))
	}
}

// ---------------------------------------------------------------------------
// Multi-relay accounts: Matrix-style addresses, one account-root on many
// relays, local delivery, foreign-relay rejection (§19)
// ---------------------------------------------------------------------------

func TestMultiRelayAccounts(t *testing.T) {
	h1 := newHarness(t)
	h2 := newHarness(t)

	// One cryptographic identity registered on two relays; a second
	// identity resident only on relay 2. register() already asserts that
	// each relay derives the same account ID from the same root.
	ida, err := testkit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	idb, err := testkit.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	userA1, _, _ := h1.register(ida, 3)
	userA2, _, _ := h2.register(ida, 3) // same account-root, second relay
	userB, _, _ := h2.register(idb, 3)
	if userA1 == userA2 {
		t.Log("note: both relays allocated the same username for the shared root")
	}

	// Matrix-style address: A's relay-2 account looks B up by full address.
	fedAddr := userB + "@" + h2.ts.Listener.Addr().String()
	lookup, err := protocol.EncodeLookup(fedAddr)
	if err != nil {
		t.Fatal(err)
	}
	status, body := h2.Do(ida, protocol.OpLookup, lookup)
	if status != protocol.StatusOK {
		t.Fatalf("full-address lookup: %s", protocol.StatusName(status))
	}
	bAccountID, _, _, bServerID, bDescriptor, entries, _, _, err := protocol.ParseLookupResponse(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(bAccountID) != string(idb.AccountID) {
		t.Fatal("bundle carries the wrong account")
	}
	if string(bServerID) != string(h2.info.ServerID) {
		t.Fatal("bundle relay mismatch")
	}
	// The client pins the recipient relay's root from the bundle descriptor.
	bSrvInfo, err := testkit.ServerInfoFromDescriptor(bDescriptor, h2.clock.Now())
	if err != nil {
		t.Fatalf("bundle descriptor failed verification: %v", err)
	}
	if string(bSrvInfo.ServerID) != string(h2.info.ServerID) {
		t.Fatal("descriptor server ID mismatch")
	}
	entry := entries[0]
	if entry.PrekeySPKI == nil {
		t.Fatal("bundle entry has no prekey")
	}

	// Bare username resolves on the same relay.
	bare, _ := protocol.EncodeLookup(userB)
	if status, _ = h2.Do(ida, protocol.OpLookup, bare); status != protocol.StatusOK {
		t.Fatalf("bare lookup: %s", protocol.StatusName(status))
	}

	// A full address naming ANOTHER relay is rejected: sending to that
	// relay's users requires an account there (§19.2).
	foreign := userA1 + "@" + h1.ts.Listener.Addr().String()
	fLookup, _ := protocol.EncodeLookup(foreign)
	if status, _ = h2.Do(ida, protocol.OpLookup, fLookup); status != protocol.StatusServerMismatch {
		t.Fatalf("foreign-relay lookup returned %s", protocol.StatusName(status))
	}

	// Delivery goes through the relay hosting both the sender account and
	// the recipient; the queue preserves the exact signed bytes.
	peer := h2.sendText(ida, idb.AccountID, idb.DeviceID, h2.info.ServerID, entry.PrekeySPKI, "through my relay-2 account")
	blobs := h2.fetchAll(idb)
	if len(blobs) != 1 {
		t.Fatalf("fetch returned %d envelopes", len(blobs))
	}
	if !bytes.Equal(blobs[0], peer) {
		t.Fatal("queue did not preserve the original signed envelope bytes")
	}
	gotPayload, gotEnv, err := testkit.OpenPeerMessage(blobs[0], idb, ida.SigningSPKI)
	if err != nil {
		t.Fatalf("peer verification failed: %v", err)
	}
	msg, err := protocol.ParsePeerMessage(gotPayload)
	if err != nil {
		t.Fatal(err)
	}
	if msg.Text != "through my relay-2 account" {
		t.Fatalf("wrong plaintext: %q", msg.Text)
	}
	ack, _ := protocol.EncodeAck([][]byte{gotEnv.MessageID})
	if status, _ = h2.Do(idb, protocol.OpAck, ack); status != protocol.StatusOK {
		t.Fatal("ack failed")
	}
	if after := h2.fetchAll(idb); len(after) != 0 {
		t.Fatalf("queue not empty: %d", len(after))
	}

	// A peer envelope naming a different relay is rejected per-item even
	// when submitted to this relay (§19.2).
	convID, _ := cryptox.ConversationID(ida.AccountID, idb.AccountID)
	payload, _ := protocol.EncodePeerMessage(&protocol.PeerMessage{
		ConversationID: convID, ContentType: protocol.PeerContentText,
		CreatedAt: h2.nowSec(), Text: "wrong relay",
	})
	misrouted, err := testkit.BuildPeerMessage(ida, idb.AccountID, idb.DeviceID,
		h1.info.ServerID, entry.PrekeySPKI, payload, h2.nowSec(), h2.nowSec()+600)
	if err != nil {
		t.Fatal(err)
	}
	send, _ := protocol.EncodeSend([][]byte{misrouted})
	status, body = h2.Do(ida, protocol.OpSend, send)
	if status != protocol.StatusOK {
		t.Fatalf("misroute control: %s", protocol.StatusName(status))
	}
	results, _ := protocol.ParseSendResponse(body)
	if len(results) != 1 || results[0].Status != protocol.StatusServerMismatch {
		t.Fatalf("misrouted envelope not rejected: %+v", results)
	}
}

// TestReservedFederationClassFailsClosed: the FEDERATION_CONTROL class is
// reserved for future registered extensions (§19.2, §30); a v1 relay
// rejects such envelopes at framing level with no semantic response.
func TestReservedFederationClassFailsClosed(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	_, _, _ = h.register(ida, 0)

	payload, err := protocol.EncodeControl(99, cbor.NewMap())
	if err != nil {
		t.Fatal(err)
	}
	cmsDER, err := cms.Encrypt(payload, h.info.ServiceEncryptionSKI, h.info.ServiceEncryptionEK)
	if err != nil {
		t.Fatal(err)
	}
	msgID, _ := identity.NewID128()
	reqID, _ := identity.NewID128()
	env := &envelope.Envelope{
		Class:             envelope.ClassFederationControl,
		MessageID:         msgID,
		RequestID:         reqID,
		SenderAccountID:   ida.AccountID,
		SenderDeviceID:    ida.DeviceID,
		RecipientServerID: h.info.ServerID,
		CreatedAt:         h.nowSec(),
		ExpiresAt:         h.nowSec() + 300,
	}
	blob, err := envelope.Build(env, cmsDER, ida.Sign)
	if err != nil {
		t.Fatal(err)
	}
	respBlob, code := h.post(blob)
	if code != http.StatusBadRequest {
		t.Fatalf("reserved class accepted: transport status %d", code)
	}
	if len(respBlob) > len("framing error\n") {
		t.Fatalf("unexpected body for framing rejection: %q", respBlob)
	}
}

// TestFetchCarriesSenderBundle: a recipient that has never looked the
// sender up can verify a first message from the bundle in the fetch item.
func TestFetchCarriesSenderBundle(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()
	userA, _, _ := h.register(ida, 1)
	userB, _, _ := h.register(idb, 1)
	lookup, _ := protocol.EncodeLookup(userB)
	_, body := h.Do(ida, protocol.OpLookup, lookup)
	entry := lookupEntry(t, body)
	h.sendText(ida, idb.AccountID, idb.DeviceID, nil, entry.PrekeySPKI, "first contact")

	fetch, _ := protocol.EncodeFetch(0)
	status, body := h.Do(idb, protocol.OpFetch, fetch)
	if status != protocol.StatusOK {
		t.Fatalf("fetch: %s", protocol.StatusName(status))
	}
	items, err := protocol.ParseFetchItems(body)
	if err != nil || len(items) != 1 {
		t.Fatalf("items: %d %v", len(items), err)
	}
	it := items[0]
	if it.SenderUser != userA || !bytes.Equal(it.SenderRoot, ida.RootSPKI) || !bytes.Equal(it.SenderSigning, ida.SigningSPKI) {
		t.Fatal("sender bundle does not describe the sender")
	}
	// Recipient-side chain: account ID from root, manifest root-signed and
	// binding the signing key, envelope signed by that key.
	if !bytes.Equal(cryptox.AccountID(it.SenderRoot), ida.AccountID) {
		t.Fatal("bundle root does not derive the sender account ID")
	}
	if _, _, err := testkit.OpenPeerMessage(it.Envelope, idb, it.SenderSigning); err != nil {
		t.Fatalf("first-contact message failed verification: %v", err)
	}
}

func TestCORSPreflight(t *testing.T) {
	h := newHarness(t)
	req, _ := http.NewRequest(http.MethodOptions, h.ts.URL+"/v1/control", nil)
	req.Header.Set("Origin", "http://localhost:5173")
	req.Header.Set("Access-Control-Request-Method", "POST")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent || resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("preflight: %d %q", resp.StatusCode, resp.Header.Get("Access-Control-Allow-Origin"))
	}
}

// challengeStatus requests an unregistered challenge naming a handle and
// returns the semantic status.
func (h *harness) challengeStatus(handle string) uint64 {
	h.t.Helper()
	id, _ := testkit.NewIdentity()
	body, _ := protocol.EncodeAuthChallenge(id.EncryptionSPKI, handle)
	status, _ := h.Do(id, protocol.OpAuthChallenge, body)
	return status
}

func TestChosenHandles(t *testing.T) {
	h := newHarness(t)
	ida, _ := testkit.NewIdentity()
	idb, _ := testkit.NewIdentity()

	user, _, _ := h.registerAs(ida, 1, "Rajdeep.M")
	if user != "rajdeep.m" {
		t.Fatalf("handle not normalised to lowercase: %q", user)
	}
	// A private random alias is still allocated when no handle is given.
	if rnd, _, _ := h.register(idb, 1); len(rnd) != 39 {
		t.Fatalf("random alias has length %d, want 39", len(rnd))
	}

	// Taken handles are refused at challenge time, before any passkey.
	if st := h.challengeStatus("RAJDEEP.M"); st != protocol.StatusUsernameUnavailable {
		t.Fatalf("taken handle at challenge: %s", protocol.StatusName(st))
	}
	if st := h.challengeStatus("free-name"); st != protocol.StatusOK {
		t.Fatalf("free handle at challenge: %s", protocol.StatusName(st))
	}
	for _, bad := range []string{"ab", "-dash", "dot.", "has space", "emoji😀", "toolong-toolong-toolong-toolong-x"} {
		if st := h.challengeStatus(bad); st != protocol.StatusInvalidEnvelope {
			t.Fatalf("invalid handle %q accepted at challenge: %s", bad, protocol.StatusName(st))
		}
	}

	// Lookups are case-insensitive, by bare handle or full address.
	for _, addr := range []string{"RAJDEEP.M", "rajdeep.m@" + h.ts.Listener.Addr().String()} {
		l, _ := protocol.EncodeLookup(addr)
		if st, _ := h.Do(idb, protocol.OpLookup, l); st != protocol.StatusOK {
			t.Fatalf("lookup %q: %s", addr, protocol.StatusName(st))
		}
	}
}

// TestHandleRaceRejectedAtRegister: a handle that was free at challenge
// time but taken before registration is refused atomically at register.
func TestHandleRaceRejectedAtRegister(t *testing.T) {
	h := newHarness(t)
	late, _ := testkit.NewIdentity()
	chBody, _ := protocol.EncodeAuthChallenge(late.EncryptionSPKI, "contested")
	st, body := h.Do(late, protocol.OpAuthChallenge, chBody)
	if st != protocol.StatusOK {
		t.Fatalf("challenge: %s", protocol.StatusName(st))
	}
	challenge, _, _, _, _ := protocol.ParseAuthChallengeResponse(body)

	// Someone else takes the handle in between.
	first, _ := testkit.NewIdentity()
	h.registerAs(first, 0, "contested")

	att, cd, _, _, _ := testkit.MockRegistration("localhost", h.ts.URL, challenge)
	manifest, _ := late.Manifest(1, h.nowSec(), 24*time.Hour)
	reg, _ := protocol.EncodeRegister(&protocol.RegisterRequest{
		Username: "contested", RootSPKI: late.RootSPKI, DeviceID: late.DeviceID,
		SigningSPKI: late.SigningSPKI, EncryptionSPKI: late.EncryptionSPKI,
		ManifestCOSE: manifest, Attestation: att, ClientDataJSON: cd,
	})
	if st, _ := h.Do(late, protocol.OpRegister, reg); st != protocol.StatusUsernameUnavailable {
		t.Fatalf("raced handle at register: %s", protocol.StatusName(st))
	}
}
