package api

// Real-time delivery over WebSocket (specification §15.6, product plan
// §6.4). Every application frame is one complete SPT/1 envelope: the client
// sends CONTROL_REQUEST envelopes exactly as it would POST them, and the
// relay answers each with its CONTROL_RESPONSE. SUBSCRIBE binds the socket
// to the authenticated device; the relay then pushes queued envelopes as
// further CONTROL_RESPONSE envelopes (same request ID, fetch-response body),
// signed by the service key and encrypted to that device. Delivery stays
// at-least-once: a pushed item remains queued until acknowledged.

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/store"
)

const (
	streamPushBatch = 50
	streamPing      = 25 * time.Second
	streamWrite     = 10 * time.Second
)

// hub maps devices to their live subscriptions.
type hub struct {
	mu   sync.Mutex
	subs map[string]map[*streamConn]struct{}
}

func newHub() *hub { return &hub{subs: map[string]map[*streamConn]struct{}{}} }

func devKey(account, device []byte) string {
	return hex.EncodeToString(account) + ":" + hex.EncodeToString(device)
}

func (h *hub) add(c *streamConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := devKey(c.dev.AccountID, c.dev.DeviceID)
	if h.subs[k] == nil {
		h.subs[k] = map[*streamConn]struct{}{}
	}
	h.subs[k][c] = struct{}{}
}

func (h *hub) remove(c *streamConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if c.dev == nil {
		return
	}
	k := devKey(c.dev.AccountID, c.dev.DeviceID)
	delete(h.subs[k], c)
	if len(h.subs[k]) == 0 {
		delete(h.subs, k)
	}
}

// wake nudges every subscription of a device to push what is queued.
func (h *hub) wake(account, device []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.subs[devKey(account, device)] {
		c.kick()
	}
}

// subscribers reports live subscriptions for a device (tests, metrics).
func (h *hub) subscribers(account, device []byte) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.subs[devKey(account, device)])
}

// streamConn is one WebSocket connection.
type streamConn struct {
	ws     *websocket.Conn
	writeM sync.Mutex
	wakeC  chan struct{}

	// Set by SUBSCRIBE.
	dev       *store.Device
	requestID []byte
	pushed    map[string]bool // message IDs already pushed on this socket
	resumed   bool            // a valid §12.1 resume token was presented
	start     bool
}

func (c *streamConn) kick() {
	select {
	case c.wakeC <- struct{}{}:
	default:
	}
}

func (c *streamConn) send(ctx context.Context, frame []byte) error {
	c.writeM.Lock()
	defer c.writeM.Unlock()
	ctx, cancel := context.WithTimeout(ctx, streamWrite)
	defer cancel()
	return c.ws.Write(ctx, websocket.MessageBinary, frame)
}

// handleSubscribe binds the stream to the authenticated device. The reply
// itself is a fetch-format body carrying the current backlog; later pushes
// reuse the same request ID.
func (s *Server) handleSubscribe(req *request, body *cbor.Map) (uint64, *cbor.Map) {
	c := req.stream
	if c.start {
		// One subscription per socket; the pusher owns its state now.
		if !bytes.Equal(c.dev.DeviceID, req.dev.DeviceID) {
			return protocol.StatusAuthorizationFailed, nil
		}
		left := uint64(0)
		if n, err := s.st.PrekeyCount(c.dev.AccountID, c.dev.DeviceID, s.cfg.Clock.Now()); err == nil {
			left = uint64(n)
		}
		resp, _ := protocol.EncodeFetchResponse(nil, &left)
		appendResumeToken(s, resp, c.dev.AccountID, c.dev.DeviceID, s.cfg.Clock.Now())
		return protocol.StatusOK, resp
	}
	// SPT/1.1 §12.1: a presented resume token is advisory. A valid one
	// marks the session as resuming; anything else degrades silently.
	if body != nil {
		if v, ok := body.GetUint(0); ok {
			if tok, err := cbor.AsBytes(v); err == nil && validResumeToken(s.keys.ResumeKey, tok, req.dev.AccountID, req.dev.DeviceID, s.cfg.Clock.Now()) {
				c.resumed = true
			}
		}
	}
	c.dev = req.dev
	c.requestID = append([]byte(nil), req.env.RequestID...)
	c.pushed = map[string]bool{}
	items, err := s.st.QueueFetch(req.dev.AccountID, req.dev.DeviceID, streamPushBatch, s.cfg.Clock.Now())
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	fi := s.fetchItems(items)
	for _, it := range items {
		c.pushed[hex.EncodeToString(it.MessageID)] = true
	}
	left := uint64(0)
	if n, err := s.st.PrekeyCount(req.dev.AccountID, req.dev.DeviceID, s.cfg.Clock.Now()); err == nil {
		left = uint64(n)
	}
	resp, err := protocol.EncodeFetchResponse(fi, &left)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	appendResumeToken(s, resp, req.dev.AccountID, req.dev.DeviceID, s.cfg.Clock.Now())
	c.start = true
	s.hub.add(c)
	return protocol.StatusOK, resp
}

// pushLoop delivers newly queued envelopes as they arrive.
func (s *Server) pushLoop(ctx context.Context, c *streamConn) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-c.wakeC:
		}
		now := s.cfg.Clock.Now()
		items, err := s.st.QueueFetch(c.dev.AccountID, c.dev.DeviceID, streamPushBatch*2, now)
		if err != nil {
			continue
		}
		live := map[string]bool{}
		var fresh []*store.QueueItem
		for _, it := range items {
			k := hex.EncodeToString(it.MessageID)
			live[k] = true
			if !c.pushed[k] && len(fresh) < streamPushBatch {
				fresh = append(fresh, it)
			}
		}
		// Forget acknowledged items so the set stays bounded.
		for k := range c.pushed {
			if !live[k] {
				delete(c.pushed, k)
			}
		}
		if len(fresh) == 0 {
			continue
		}
		left := uint64(0)
		if n, err := s.st.PrekeyCount(c.dev.AccountID, c.dev.DeviceID, s.cfg.Clock.Now()); err == nil {
			left = uint64(n)
		}
		body, err := protocol.EncodeFetchResponse(s.fetchItems(fresh), &left)
		if err != nil {
			continue
		}
		frame, err := s.responseEnvelope(c.requestID, c.dev.AccountID, c.dev.DeviceID, c.dev.EncryptionSPKI, protocol.StatusOK, body, now)
		if err != nil {
			continue
		}
		if err := c.send(ctx, frame); err != nil {
			return
		}
		for _, it := range fresh {
			c.pushed[hex.EncodeToString(it.MessageID)] = true
		}
	}
}

// frameWriter captures processControl's single response.
type frameWriter struct {
	h      http.Header
	status int
	buf    bytes.Buffer
}

func (f *frameWriter) Header() http.Header         { return f.h }
func (f *frameWriter) WriteHeader(code int)        { f.status = code }
func (f *frameWriter) Write(p []byte) (int, error) { return f.buf.Write(p) }

// Stream limits: sockets per client address, and how long a socket may stay
// open without subscribing (an unsubscribed socket is only a request channel).
const (
	streamMaxPerIP   = 32
	streamIdleBefore = 60 * time.Second
)

var (
	streamMu    sync.Mutex
	streamCount = map[string]int{}
)

func streamAcquire(ip string) bool {
	streamMu.Lock()
	defer streamMu.Unlock()
	if streamCount[ip] >= streamMaxPerIP {
		return false
	}
	streamCount[ip]++
	return true
}

func streamRelease(ip string) {
	streamMu.Lock()
	defer streamMu.Unlock()
	if streamCount[ip]--; streamCount[ip] <= 0 {
		delete(streamCount, ip)
	}
}

func (s *Server) handleStream(w http.ResponseWriter, r *http.Request) {
	ip := s.ipOf(r)
	if !s.limiter.allow(ip, s.cfg.Clock.Now()) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if !streamAcquire(ip) {
		http.Error(w, "too many streams", http.StatusTooManyRequests)
		return
	}
	defer streamRelease(ip)
	// Origin checks protect ambient credentials; there are none here, since
	// every frame is a self-authenticating envelope.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(s.cfg.MaxBody)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	c := &streamConn{ws: ws, wakeC: make(chan struct{}, 1)}
	defer s.hub.remove(c)
	defer ws.CloseNow()

	go func() {
		t := time.NewTicker(streamPing)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				pctx, pc := context.WithTimeout(ctx, streamWrite)
				err := ws.Ping(pctx)
				pc()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	pushing := false
	for {
		rctx, rcancel := ctx, context.CancelFunc(func() {})
		if !c.start {
			// Until it subscribes, a socket must keep proving it is in use.
			rctx, rcancel = context.WithTimeout(ctx, streamIdleBefore)
		}
		typ, frame, err := ws.Read(rctx)
		rcancel()
		if err != nil {
			return
		}
		if typ != websocket.MessageBinary {
			ws.Close(websocket.StatusUnsupportedData, "binary envelopes only")
			return
		}
		now := s.cfg.Clock.Now()
		if !s.limiter.allow(ip, now) {
			ws.Close(websocket.StatusTryAgainLater, "rate limited")
			return
		}
		fw := &frameWriter{h: http.Header{}, status: http.StatusOK}
		s.processControl(fw, frame, c, now)
		if fw.status != http.StatusOK {
			ws.Close(websocket.StatusPolicyViolation, "framing error")
			return
		}
		if err := c.send(ctx, fw.buf.Bytes()); err != nil {
			return
		}
		// Start pushing only after the SUBSCRIBE reply is on the wire.
		if c.start && !pushing {
			pushing = true
			go s.pushLoop(ctx, c)
			c.kick()
		}
	}
}

// resumeTTL is the §12.1 token lifetime: ten minutes.
const resumeTTL = 10 * time.Minute

// mintResumeToken builds `exp || HMAC-SHA-384(key, label || acct || dev || exp)`
// with exp = now + 600 (§12.1). The construction is relay-internal; the
// client treats the token as opaque.
func mintResumeToken(key []byte, acct, device []byte, now time.Time) []byte {
	exp := uint64(now.Add(resumeTTL).Unix())
	mac := hmac.New(sha512.New384, key)
	mac.Write([]byte("Stillpost SPT/1.1 stream resume"))
	mac.Write(acct)
	mac.Write(device)
	var e [4]byte
	binary.BigEndian.PutUint32(e[:], uint32(exp))
	mac.Write(e[:])
	return append(e[:], mac.Sum(nil)...)
}

// validResumeToken verifies a presented §12.1 token.
func validResumeToken(key, tok []byte, acct, device []byte, now time.Time) bool {
	if len(tok) < 4+48 {
		return false
	}
	exp := binary.BigEndian.Uint32(tok[:4])
	if uint64(exp) <= uint64(now.Unix()) {
		return false
	}
	mac := hmac.New(sha512.New384, key)
	mac.Write([]byte("Stillpost SPT/1.1 stream resume"))
	mac.Write(acct)
	mac.Write(device)
	mac.Write(tok[:4])
	return hmac.Equal(mac.Sum(nil), tok[4:])
}

// appendResumeToken adds the fresh §12.1 token (label 2) to a successful
// SUBSCRIBE response.
func appendResumeToken(s *Server, body *cbor.Map, acct, device []byte, now time.Time) {
	if s.keys.ResumeKey == nil || body == nil {
		return
	}
	body.Pairs = append(body.Pairs, cbor.KV{Key: uint64(2), Val: mintResumeToken(s.keys.ResumeKey, acct, device, now)})
}
