// Package api implements the SPT/1 control-plane HTTP surface.
//
// Endpoints:
//
//	GET  /descriptor      public trust metadata, unversioned bootstrap alias
//	GET  /v1/descriptor   the same, versioned (the only unauthenticated
//	                      application data, per specification §9.1)
//	POST /v1/control      signed and encrypted CONTROL_REQUEST (client) and
//	                      FEDERATION_CONTROL (server) envelopes
//
// Every response to a parseable request is a signed, encrypted envelope,
// including semantic errors (specification §9.8): transport status only
// signals framing or connection failure. The server verifies outer
// signatures and routes peer envelopes without ever decrypting peer CMS
// content (§2.3, §12.2).
//
// Relay model (§19): addresses are Matrix-style username@relay-host. To
// reach the users of a relay, a sender holds an account on that relay and
// submits directly; a server delivers peer envelopes whose recipient relay
// is absent or itself, and rejects any other relay with SERVER_MISMATCH.
// Cross-relay delivery is reserved for future registered extensions (§30)
// and is not implemented here: the FEDERATION_CONTROL class fails closed
// at framing level.
//
// Extensions (§30): unknown operations are answered with
// UNSUPPORTED_OPERATION; the base profile advertises no extensions in the
// descriptor.
//
// Draft profile constants (to be frozen in SPT-006 before production):
// clock-skew window 120s, control-envelope maximum lifetime 600s,
// contact-bundle lifetime 600s, queue retention 7 days, prekey maximum
// validity 14 days, replay window = queue retention + skew, fetch cap 100,
// prekey pool cap 500, descriptor cache 10 minutes.
package api

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"stillpost/server/internal/cbor"
	"stillpost/server/internal/cms"
	"stillpost/server/internal/cose"
	"stillpost/server/internal/cryptox"
	"stillpost/server/internal/envelope"
	"stillpost/server/internal/identity"
	"stillpost/server/internal/landing"
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/serverkeys"
	"stillpost/server/internal/store"
	"stillpost/server/internal/webpush"
)

// Config carries the server profile. Zero-value fields are replaced by the
// defaults documented above.
type Config struct {
	BaseURL string
	// RPID names this relay host. It once identified the WebAuthn
	// relying party; the passkey mechanism is gone (§8), but the name
	// still serves as the TURN realm (§16.7) and the internal TLS
	// certificate common name.
	RPID  string
	Clock store.Clock

	Skew           time.Duration // permitted clock skew
	ControlTTL     time.Duration // max control/federation envelope lifetime
	BundleTTL      time.Duration
	QueueTTL       time.Duration
	TransferMaxTTL time.Duration
	PrekeyMaxTTL   time.Duration
	FetchCap       int
	PrekeyCap      int
	MaxBody        int64

	QueueMaxItems int           // per recipient device (§15.6)
	QueueMaxBytes int64         // per recipient device
	CallSignalTTL time.Duration // queue lifetime cap for CALL_SIGNAL (§16.1)
	TransferQuota int64         // live attachment bytes per account (§14.5); 0 = default, negative = unlimited
	// ICE issues STUN/TURN servers and credentials for calls (§16.7); nil
	// when this relay offers none.
	ICE interface {
		Credentials(ttl time.Duration) (string, string, error)
	}
	ICEURLs []string

	RateMax    int
	RateWindow time.Duration
	// LookupMax caps contact-bundle lookups per TARGET account per window:
	// every lookup reserves one prekey on each of the target's devices, so
	// an attacker hammering one victim would otherwise drain its prekey
	// pool from any number of addresses. 0 keeps the default (20).
	LookupMax int
	// TrustProxyIP makes the rate limiter key on the Fly-Client-IP header
	// supplied by Fly's TLS-terminating proxy instead of RemoteAddr (the
	// proxy itself). Only set this when running behind that proxy.
	TrustProxyIP bool
	// Per-device caps the IP limiter cannot express: it counts requests,
	// but one SEND request may fan out hundreds of envelopes.
	SendMax int // peer envelopes per device per window
	CtlMax  int // expensive control ops per device per window

	// Push sends content-free web-push wake-ups (§20). Nil disables
	// PUSH_REGISTER and leaves queued mail silent.
	Push PushSender
	// PairingTTL is how long a provisioning beacon lives (§17.1).
	PairingTTL time.Duration
}

// PushSender is the slice of internal/webpush the API needs. It is an
// interface so tests can substitute a recorder.
type PushSender interface {
	PublicKeyB64() string
	Pace(endpoint string, window time.Duration, now time.Time) bool
	Ping(endpoint string, ttl time.Duration, urgency, collapse string) webpush.Outcome
}

func (c *Config) fill() {
	if c.Clock == nil {
		c.Clock = store.RealClock{}
	}
	if c.QueueMaxItems == 0 {
		c.QueueMaxItems = 10000
	}
	if c.QueueMaxBytes == 0 {
		c.QueueMaxBytes = 256 << 20
	}
	if c.CallSignalTTL == 0 {
		c.CallSignalTTL = 90 * time.Second
	}
	if c.TransferQuota == 0 {
		c.TransferQuota = 64 << 30
	}
	if c.Skew == 0 {
		c.Skew = 120 * time.Second
	}
	if c.ControlTTL == 0 {
		c.ControlTTL = 600 * time.Second
	}
	if c.BundleTTL == 0 {
		c.BundleTTL = 600 * time.Second
	}
	if c.QueueTTL == 0 {
		c.QueueTTL = 7 * 24 * time.Hour
	}
	if c.TransferMaxTTL == 0 {
		c.TransferMaxTTL = 168 * time.Hour
	}
	if c.PrekeyMaxTTL == 0 {
		c.PrekeyMaxTTL = 14 * 24 * time.Hour
	}
	if c.PairingTTL == 0 {
		c.PairingTTL = 10 * time.Minute
	}
	if c.FetchCap == 0 {
		c.FetchCap = 100
	}
	if c.PrekeyCap == 0 {
		c.PrekeyCap = 500
	}
	if c.MaxBody == 0 {
		c.MaxBody = 16 << 20
	}
	if c.RateMax == 0 {
		c.RateMax = 240
	}
	if c.SendMax == 0 {
		c.SendMax = 1200
	}
	if c.CtlMax == 0 {
		c.CtlMax = 180
	}
	if c.LookupMax == 0 {
		c.LookupMax = 20
	}
	if c.RateWindow == 0 {
		c.RateWindow = time.Minute
	}
}

// Server is the SPT control-plane HTTP handler.
type Server struct {
	cfg     Config
	st      store.Store
	keys    *serverkeys.Keys
	mux     *http.ServeMux
	limiter *ipLimiter
	devLmt  *ipLimiter
	sendLmt *ipLimiter
	// lookupLmt keys on the target account, not the client address.
	lookupLmt *ipLimiter
	ownHost   string // authority (host[:port]) of this relay's base URL
	hub       *hub
	// pairMu serialises DEVICE_ADD so the account manifest epoch advances
	// exactly once per new device.
	pairMu sync.Mutex
}

// New builds the server handler.
func New(cfg Config, st store.Store, keys *serverkeys.Keys) *Server {
	cfg.fill()
	s := &Server{cfg: cfg, st: st, keys: keys, limiter: newIPLimiter(cfg.RateMax, cfg.RateWindow), devLmt: newIPLimiter(cfg.CtlMax, cfg.RateWindow), sendLmt: newIPLimiter(cfg.SendMax, cfg.RateWindow), lookupLmt: newIPLimiter(cfg.LookupMax, cfg.RateWindow), hub: newHub()}
	if u, err := url.Parse(cfg.BaseURL); err == nil && u.Host != "" {
		s.ownHost = u.Host
	}
	mux := http.NewServeMux()
	landing.Install(mux)
	mux.HandleFunc("GET /v1/descriptor", s.handleDescriptor)
	// Bootstrap alias: a client that does not yet know which major version
	// a relay speaks fetches the descriptor from the unversioned path first,
	// reads the descriptor's version (label 0), then talks /v<major>/....
	// /v1/descriptor keeps working for clients pinned to the old path.
	mux.HandleFunc("GET /descriptor", s.handleDescriptor)
	mux.HandleFunc("POST /v1/control", s.handleControl)
	mux.HandleFunc("GET /v1/stream", s.handleStream)
	s.mux = mux
	return s
}

// ServeHTTP adds CORS so browser clients on other origins can reach the
// relay. A wildcard origin is safe here: there are no cookies or ambient
// credentials — every request is a self-authenticating signed envelope.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Origin", "*")
	h.Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
	h.Set("Access-Control-Allow-Headers", "Content-Type")
	h.Set("Access-Control-Max-Age", "86400")
	if r.Method == http.MethodOptions {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	s.mux.ServeHTTP(w, r)
}

// StartSweeper launches the background queue-expiry loop until ctx is
// cancelled.
func (s *Server) StartSweeper(ctx context.Context, every time.Duration) {
	go func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				_, _ = s.st.QueueSweep(s.cfg.Clock.Now())
				_, _ = s.st.PairingSweep(s.cfg.Clock.Now())
			}
		}
	}()
}

func (s *Server) handleDescriptor(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(s.keys.DescriptorCOSE)
}

// request is the dispatch context for one control envelope.
type request struct {
	env    *envelope.Envelope
	s1     *cose.Sign1
	dev    *store.Device // nil on the unregistered path
	stream *streamConn   // non-nil when the request arrived on /v1/stream
}

func (s *Server) handleControl(w http.ResponseWriter, r *http.Request) {
	now := s.cfg.Clock.Now()
	if !s.limiter.allow(s.ipOf(r), now) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	raw, ok := s.readBody(w, r)
	if !ok {
		return
	}
	s.processControl(w, raw, nil, now)
}

// processControl handles one CONTROL_REQUEST envelope from either
// transport. The stream, when present, lets SUBSCRIBE bind to it.
func (s *Server) processControl(w http.ResponseWriter, raw []byte, stream *streamConn, now time.Time) {
	env, s1, err := envelope.Open(raw)
	if err != nil {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	switch env.Class {
	case envelope.ClassControlRequest:
		if len(env.RequestID) != 16 {
			http.Error(w, "framing error", http.StatusBadRequest)
			return
		}
		kid, err := s1.Kid()
		if err != nil {
			http.Error(w, "framing error", http.StatusBadRequest)
			return
		}
		dev, devErr := s.st.DeviceByKey(kid)
		if devErr == nil {
			s.handleRegistered(w, &request{env: env, s1: s1, dev: dev, stream: stream}, now)
			return
		}
		s.handleUnregistered(w, &request{env: env, s1: s1}, now)
	default:
		http.Error(w, "framing error", http.StatusBadRequest)
	}
}

func (s *Server) readBody(w http.ResponseWriter, r *http.Request) ([]byte, bool) {
	limited := http.MaxBytesReader(w, r.Body, s.cfg.MaxBody)
	raw, err := io.ReadAll(limited)
	if err != nil {
		http.Error(w, "body too large", http.StatusRequestEntityTooLarge)
		return nil, false
	}
	return raw, true
}

// ---------------------------------------------------------------------------
// Registered path: verify signature first, then decrypt (§9.7 order).
// ---------------------------------------------------------------------------

func (s *Server) handleRegistered(w http.ResponseWriter, req *request, now time.Time) {
	reply := func(status uint64, body *cbor.Map) {
		s.reply(w, req.env, req.dev.EncryptionSPKI, status, body, now)
	}
	nowSec := uint64(now.Unix())
	skewSec := uint64(s.cfg.Skew.Seconds())

	if req.dev.Status != store.DeviceActive {
		reply(protocol.StatusDeviceRevoked, nil)
		return
	}
	if string(req.env.SenderAccountID) != string(req.dev.AccountID) ||
		string(req.env.SenderDeviceID) != string(req.dev.DeviceID) {
		reply(protocol.StatusAuthorizationFailed, nil)
		return
	}
	signPub, err := cryptox.ParseMLDSASPKI(req.dev.SigningSPKI)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	if err := envelope.Verify(req.s1, signPub); err != nil {
		reply(protocol.StatusInvalidSignature, nil)
		return
	}
	if !s.checkTimes(req.env, nowSec, skewSec, uint64(s.cfg.ControlTTL.Seconds())) {
		reply(protocol.StatusMessageExpired, nil)
		return
	}
	window := s.cfg.QueueTTL + s.cfg.Skew
	if s.st.Seen(append([]byte("ctl:"), req.env.MessageID...), window, now) {
		reply(protocol.StatusReplayDetected, nil)
		return
	}
	payload, err := cms.Decrypt(req.env.CMS, s.keys.ServiceEncryptionSKI, s.keys.ServiceEnc)
	if err != nil {
		reply(protocol.StatusInvalidEnvelope, nil)
		return
	}
	op, opBody, err := protocol.ParseControl(payload)
	if err != nil {
		reply(protocol.StatusInvalidEnvelope, nil)
		return
	}
	status, body := s.dispatchRegistered(req, op, opBody, now)
	reply(status, body)
}

func (s *Server) dispatchRegistered(req *request, op uint64, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	// Expensive control ops are capped per device: the IP limiter counts
	// requests, but prekey uploads, profile publishes and pairing beacons
	// each write state, and one IP may legitimately carry many devices.
	switch op {
	case protocol.OpSend, protocol.OpPrekeyUpload, protocol.OpProfilePublish, protocol.OpProfileAvatar, protocol.OpPairingOpen, protocol.OpAccountDelete, protocol.OpManifestUpdate, protocol.OpSyncGet, protocol.OpQuotaGet:
		key := hex.EncodeToString(req.dev.DeviceID)
		if ok, retry := s.devLmt.try(key, now); !ok {
			return rateLimited(retry)
		}
	}
	// SPT/1.1 §6.2: once the account manifest has lapsed, every
	// authenticated operation except MANIFEST_UPDATE (and LOOKUP, which is
	// unauthenticated anyway) answers MANIFEST_EXPIRED until the client
	// publishes a fresh complete set. Revoked devices were already turned
	// away above with DEVICE_REVOKED.
	if op != protocol.OpManifestUpdate {
		if expired, err := s.manifestExpired(req.dev.AccountID, now); err == nil && expired {
			return protocol.StatusManifestExpired, nil
		}
	}
	switch op {
	case protocol.OpRegister:
		return protocol.StatusAuthorizationFailed, nil
	case protocol.OpManifestUpdate:
		return s.handleManifestUpdate(req, body, now)
	case protocol.OpLookup:
		return s.handleLookup(req, body, now)
	case protocol.OpPrekeyUpload:
		return s.handlePrekeyUpload(req, body, now)
	case protocol.OpSend:
		return s.handleSend(req, body, now)
	case protocol.OpFetch:
		return s.handleFetch(req, body)
	case protocol.OpAck:
		return s.handleAck(req, body)
	case protocol.OpHandleCheck:
		return s.handleHandleCheck(body)
	case protocol.OpProfilePublish:
		return s.handleProfilePublish(req, body, now)
	case protocol.OpProfileAvatar:
		return s.handleProfileAvatar(body)
	case protocol.OpTransferPut:
		return s.handleTransferPut(req, body, now)
	case protocol.OpTransferGet:
		return s.handleTransferGet(body)
	case protocol.OpICEServers:
		return s.handleICEServers()
	case protocol.OpPushRegister:
		return s.handlePushRegister(req, body)
	case protocol.OpPairingOpen:
		return s.handlePairingOpen(req, body, now)
	case protocol.OpPairingRead:
		return s.handlePairingRead(body, now)
	case protocol.OpPairingRespond:
		return s.handlePairingRespond(req, body, now)
	case protocol.OpAccountDelete:
		return s.handleAccountDelete(req, now)
	case protocol.OpSyncPut:
		return s.handleSyncPut(req, body, now)
	case protocol.OpSyncGet:
		return s.handleSyncGet(req, body)
	case protocol.OpQuotaGet:
		return s.handleQuotaGet(req, now)
	case protocol.OpSubscribe:
		if req.stream == nil {
			return protocol.StatusUnsupportedOperation, nil // stream only
		}
		return s.handleSubscribe(req, body)
	default:
		// Extension registry discipline (§30.1): unknown or unadvertised
		// operations fail deterministically.
		return protocol.StatusUnsupportedOperation, nil
	}
}

// ---------------------------------------------------------------------------
// Unregistered path: only registration and challenge acquisition are
// permitted. The CMS payload is decrypted first because the registration
// verification key travels inside it (specification §8.4: "Verifies the
// outer device signature using the submitted public key"). The signature is
// then verified with the submitted key before any state changes.
// ---------------------------------------------------------------------------

func (s *Server) handleUnregistered(w http.ResponseWriter, req *request, now time.Time) {
	payload, err := cms.Decrypt(req.env.CMS, s.keys.ServiceEncryptionSKI, s.keys.ServiceEnc)
	if err != nil {
		// No known response key: transport-level rejection only (§9.8).
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	op, opBody, err := protocol.ParseControl(payload)
	if err != nil {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	// Unregistered envelopes still face the same clock policy as
	// registered ones before any state change.
	nowSec := uint64(now.Unix())
	skewSec := uint64(s.cfg.Skew.Seconds())
	if !s.checkTimes(req.env, nowSec, skewSec, uint64(s.cfg.ControlTTL.Seconds())) {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	// Replay cache for the unauthenticated path (REGISTER, DEVICE_ADD,
	// pairing). Held only for the envelope's own lifetime: ids here are
	// chosen by anyone, so a long window would let strangers fill the table,
	// and a replay past expiry already fails checkTimes.
	if s.st.Seen(append([]byte("unreg:"), req.env.MessageID...), s.cfg.ControlTTL+2*s.cfg.Skew, now) {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	switch op {
	case protocol.OpHandleCheck:
		// A pre-registration availability probe (§8): the reply is sealed
		// to the encryption SPKI in the body, since the requester is
		// unknown to the directory. Trusting that SPKI for response
		// encryption alone is safe.
		ekSPKI, wanted, err := protocol.ParseHandleCheck(opBody)
		if err != nil || ekSPKI == nil || wanted == "" {
			http.Error(w, "framing error", http.StatusBadRequest)
			return
		}
		status, body := s.handleHandleCheck(opBody)
		s.reply(w, req.env, ekSPKI, status, body, now)
		return
	case protocol.OpRegister:
		s.handleUnregisteredRegister(w, req, opBody, now)
		return
	case protocol.OpPairingRead:
		s.handleUnregisteredPairingRead(w, req, opBody, now)
		return
	case protocol.OpPairingWrite:
		s.handleUnregisteredPairingWrite(w, req, opBody, now)
		return
	case protocol.OpDeviceAdd:
		s.handleUnregisteredDeviceAdd(w, req, opBody, now)
		return
	}
	http.Error(w, "framing error", http.StatusBadRequest)
}

func (s *Server) handleUnregisteredRegister(w http.ResponseWriter, req *request, body *cbor.Map, now time.Time) {
	reg, err := protocol.ParseRegister(body)
	if err != nil {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	reply := func(status uint64, m *cbor.Map) {
		s.reply(w, req.env, reg.EncryptionSPKI, status, m, now)
	}

	signPub, err := cryptox.ParseMLDSASPKI(reg.SigningSPKI)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	// Verify the outer envelope signature with the submitted key.
	if err := envelope.Verify(req.s1, signPub); err != nil {
		reply(protocol.StatusInvalidSignature, nil)
		return
	}
	rootPub, err := cryptox.ParseMLDSASPKI(reg.RootSPKI)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	accountID := cryptox.AccountID(reg.RootSPKI)
	if string(req.env.SenderAccountID) != string(accountID) ||
		string(req.env.SenderDeviceID) != string(reg.DeviceID) {
		reply(protocol.StatusAuthorizationFailed, nil)
		return
	}
	if _, err := cryptox.ParseMLKEMSPKI(reg.EncryptionSPKI); err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}

	// Manifest must be signed by the account root and bind the device.
	ms, err := cose.Parse(reg.ManifestCOSE)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	mfKid, err := ms.Kid()
	if err != nil || string(mfKid) != string(cryptox.Fingerprint(reg.RootSPKI)) {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	if err := ms.Verify(rootPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	mf, err := protocol.ParseManifest(ms.Payload)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	nowSec := uint64(now.Unix())
	skewSec := uint64(s.cfg.Skew.Seconds())
	if string(mf.AccountID) != string(accountID) ||
		string(mf.DeviceID) != string(reg.DeviceID) ||
		string(mf.SigningFingerprint) != string(cryptox.Fingerprint(reg.SigningSPKI)) ||
		string(mf.EncryptionFingerprint) != string(cryptox.Fingerprint(reg.EncryptionSPKI)) ||
		mf.Status != protocol.DeviceStatusActive ||
		mf.Epoch < 1 ||
		mf.ValidFrom > nowSec+skewSec ||
		mf.ValidUntil+skewSec < nowSec {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}

	// SPT/1.1 §5.3: the epoch tombstone is the highest manifest epoch this
	// relay ever accepted for this account root, kept across deletion. A
	// re-registration with a stale manifest cannot resurrect revoked
	// devices; the owner must re-register at a strictly higher epoch. The
	// refusal body discloses the minimum acceptable epoch (§8.7) so a
	// phrase-holder can retry at the right epoch; it is computed only
	// after the manifest verified against the account root, so only the
	// legitimate root holder learns it.
	if tomb, err := s.st.EpochTombstone(reg.RootSPKI); err == nil && mf.Epoch <= tomb {
		reply(protocol.StatusAuthorizationFailed, cbor.NewMap(cbor.KV{Key: uint64(0), Val: tomb + 1}))
		return
	}

	// Username: requested or allocated (specification §8.4).
	username := reg.Username
	if username == "" {
		for i := 0; i < 5; i++ {
			candidate, err := identity.NewUsername()
			if err != nil {
				reply(protocol.StatusInternalError, nil)
				return
			}
			if _, err := s.st.AccountByUsername(candidate); errors.Is(err, store.ErrNotFound) {
				username = candidate
				break
			}
		}
		if username == "" {
			reply(protocol.StatusInternalError, nil)
			return
		}
	} else if st := s.handleStatus(username); st != protocol.StatusOK {
		reply(st, nil)
		return
	} else {
		username = strings.ToLower(username)
	}

	// Optional initial prekeys, each signed by the new device key.
	prekeyCount, _ := s.st.PrekeyCount(accountID, reg.DeviceID, now)
	for _, rec := range reg.Prekeys {
		if prekeyCount >= s.cfg.PrekeyCap {
			break
		}
		if err := s.addVerifiedPrekey(accountID, reg.DeviceID, signPub, cryptox.Fingerprint(reg.SigningSPKI), rec, now); err != nil {
			continue // invalid records are skipped; the pool can be refilled
		}
		prekeyCount++
	}

	acct := &store.Account{
		ID:            accountID,
		Username:      username,
		RootSPKI:      reg.RootSPKI,
		ManifestCOSE:  reg.ManifestCOSE,
		ManifestEpoch: mf.Epoch,
		CreatedAt:     now,
	}
	dev := &store.Device{
		AccountID:      accountID,
		DeviceID:       reg.DeviceID,
		SigningSPKI:    reg.SigningSPKI,
		EncryptionSPKI: reg.EncryptionSPKI,
		SigningKID:     cryptox.Fingerprint(reg.SigningSPKI),
		Status:         store.DeviceActive,
		AddedAt:        now,
		ManifestCOSE:   reg.ManifestCOSE,
	}
	if err := s.st.CreateAccount(acct, dev); err != nil {
		// A wiped or restored relay meets devices that still hold the account
		// keys. When the root matches the existing account this is a device
		// coming back, not an impostor: the manifest was already verified
		// against this very root above, so take the device and its prekeys
		// back and keep the account's username.
		existing, e := s.st.AccountByID(accountID)
		if e != nil || string(existing.RootSPKI) != string(reg.RootSPKI) {
			reply(protocol.StatusAuthorizationFailed, nil)
			return
		}
		if d, e := s.st.Device(accountID, reg.DeviceID); e == nil && d.Status == store.DeviceRevoked {
			// SPT/1.1 §5.1: a revoked device returns to active only
			// through §17.1 re-pairing, never by re-registering.
			reply(protocol.StatusAuthorizationFailed, nil)
			return
		}
		if err := s.st.PutDevice(dev); err != nil {
			reply(protocol.StatusInternalError, nil)
			return
		}
		username = existing.Username
	}
	s.st.BumpEpoch(reg.RootSPKI, mf.Epoch)
	respBody, err := protocol.EncodeRegisterResponse(username, accountID, s.keys.DescriptorCOSE)
	if err != nil {
		reply(protocol.StatusInternalError, nil)
		return
	}
	reply(protocol.StatusOK, respBody)
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

// handleHandleCheck answers whether a requested handle is free (§8.4).
// This is an availability check, not a reservation: registration
// re-checks atomically under the same store, so a probe answer can be
// stale by the time REGISTER arrives. The body is a handle-probe map
// (label 0 encryption SPKI, label 1 wanted handle); the caller is
// responsible for sealing the reply.
func (s *Server) handleHandleCheck(body *cbor.Map) (uint64, *cbor.Map) {
	_, wanted, err := protocol.ParseHandleCheck(body)
	if err != nil || wanted == "" {
		return protocol.StatusInvalidEnvelope, nil
	}
	if st := s.handleStatus(wanted); st != protocol.StatusOK {
		return st, nil
	}
	resp, err := protocol.EncodeHandleCheckResponse()
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

// ---------------------------------------------------------------------------
// Push subscriptions (§20)
// ---------------------------------------------------------------------------

// handlePushRegister stores or removes one device's browser push
// subscription. Wake-up pings carry no payload, so the relay keeps only the
// endpoint URL.
func (s *Server) handlePushRegister(req *request, body *cbor.Map) (uint64, *cbor.Map) {
	if s.cfg.Push == nil {
		return protocol.StatusUnsupportedOperation, nil
	}
	sub, err := protocol.ParsePushRegister(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	if sub == nil {
		if err := s.st.PushDelete(req.dev.AccountID, req.dev.DeviceID); err != nil {
			return protocol.StatusInternalError, nil
		}
		return protocol.StatusOK, cbor.NewMap()
	}
	if len(sub) > 8192 || !validPushSubscription(sub) {
		return protocol.StatusInvalidEnvelope, nil
	}
	if err := s.st.PushPut(req.dev.AccountID, req.dev.DeviceID, pushEndpoint(sub)); err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, cbor.NewMap()
}

// validPushSubscription accepts the JSON shape browsers produce, insisting
// only on an https endpoint with a host: the relay POSTs there, so a
// malformed or non-https URL must never reach the sender.
func validPushSubscription(raw []byte) bool {
	var sub struct {
		Endpoint string `json:"endpoint"`
	}
	if err := json.Unmarshal(raw, &sub); err != nil {
		return false
	}
	u, err := url.Parse(sub.Endpoint)
	return err == nil && u.Scheme == "https" && u.Host != "" && len(sub.Endpoint) <= 2048
}

func pushEndpoint(raw []byte) string {
	var sub struct {
		Endpoint string `json:"endpoint"`
	}
	_ = json.Unmarshal(raw, &sub)
	return sub.Endpoint
}

// notifyPush wakes one recipient device through its push service. It runs
// off the request path: the sender's Send result must not wait on a third
// party. Dead subscriptions are pruned on Gone.
func (s *Server) notifyPush(accountID, deviceID []byte, urgency, collapse string, pace, ttl time.Duration) {
	if s.cfg.Push == nil {
		return
	}
	ep, ok, err := s.st.PushForDevice(accountID, deviceID)
	if err != nil || !ok {
		return
	}
	if !s.cfg.Push.Pace(ep, pace, s.cfg.Clock.Now()) {
		return
	}
	if s.cfg.Push.Ping(ep, ttl, urgency, collapse) == webpush.Gone {
		_ = s.st.PushDelete(accountID, deviceID)
	}
}

// ---------------------------------------------------------------------------
// Device pairing (§17.1)
// ---------------------------------------------------------------------------

// handlePairingOpen publishes a beacon the new device will find by its
// out-of-band secret. The relay stores only the sealed blob.
func (s *Server) handlePairingOpen(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	key, blob, err := protocol.ParsePairingOpen(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	if s.cfg.PairingTTL <= 0 {
		return protocol.StatusUnsupportedOperation, nil
	}
	p := &store.Pairing{
		Key:       key,
		AccountID: req.dev.AccountID,
		Beacon:    blob,
		ExpiresAt: now.Add(s.cfg.PairingTTL),
	}
	if err := s.st.PairingPut(p); err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, cbor.NewMap()
}

// handlePairingRead lets the existing, registered device poll for the new
// device's request and confirm the answer was collected. The beacon key is
// the capability: a registered caller that knows it may read the session.
func (s *Server) handlePairingRead(body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	_, key, err := protocol.ParsePairingRead(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	p, err := s.st.Pairing(key, now)
	if errors.Is(err, store.ErrNotFound) {
		return protocol.StatusPairingNotFound, nil
	}
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	resp, err := protocol.EncodePairingReadResponse(p.Beacon, p.Request, p.Response)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

// handlePairingRespond lets the existing, registered device deposit the
// sealed answer for the new device.
func (s *Server) handlePairingRespond(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	key, blob, err := protocol.ParsePairingRespond(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	err = s.st.PairingSetResponse(key, blob, req.dev.AccountID, now)
	if errors.Is(err, store.ErrNotFound) {
		return protocol.StatusPairingNotFound, nil
	}
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, cbor.NewMap()
}

// handleUnregisteredPairingRead serves the new, unregistered device. The
// reply is sealed to the encryption SPKI named in the body.
func (s *Server) handleUnregisteredPairingRead(w http.ResponseWriter, req *request, body *cbor.Map, now time.Time) {
	ekSPKI, key, err := protocol.ParsePairingRead(body)
	if err != nil || len(ekSPKI) == 0 {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	if _, err := cryptox.ParseMLKEMSPKI(ekSPKI); err != nil {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	reply := func(status uint64, m *cbor.Map) { s.reply(w, req.env, ekSPKI, status, m, now) }
	p, err := s.st.Pairing(key, now)
	if errors.Is(err, store.ErrNotFound) {
		reply(protocol.StatusPairingNotFound, nil)
		return
	}
	if err != nil {
		reply(protocol.StatusInternalError, nil)
		return
	}
	resp, err := protocol.EncodePairingReadResponse(p.Beacon, p.Request, p.Response)
	if err != nil {
		reply(protocol.StatusInternalError, nil)
		return
	}
	reply(protocol.StatusOK, resp)
}

// handleUnregisteredPairingWrite accepts the new device's sealed request,
// provided the beacon exists and has not expired.
func (s *Server) handleUnregisteredPairingWrite(w http.ResponseWriter, req *request, body *cbor.Map, now time.Time) {
	ekSPKI, key, blob, err := protocol.ParsePairingWrite(body)
	if err != nil || len(ekSPKI) == 0 {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	if _, err := cryptox.ParseMLKEMSPKI(ekSPKI); err != nil {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	reply := func(status uint64, m *cbor.Map) { s.reply(w, req.env, ekSPKI, status, m, now) }
	if _, err := s.st.Pairing(key, now); errors.Is(err, store.ErrNotFound) {
		reply(protocol.StatusPairingNotFound, nil)
		return
	} else if err != nil {
		reply(protocol.StatusInternalError, nil)
		return
	}
	err = s.st.PairingSetRequest(key, blob, now)
	if errors.Is(err, store.ErrNotFound) {
		reply(protocol.StatusPairingNotFound, nil)
		return
	}
	if err != nil {
		reply(protocol.StatusInternalError, nil)
		return
	}
	reply(protocol.StatusOK, cbor.NewMap())
}

// handleUnregisteredDeviceAdd registers an additional device for an
// existing account (§17.1). The new device proves the account root's
// consent with a root-signed manifest at epoch+1 and proves possession of
// its own fresh signing key with the outer envelope signature. No private
// key crosses the wire.
func (s *Server) handleUnregisteredDeviceAdd(w http.ResponseWriter, req *request, body *cbor.Map, now time.Time) {
	r, err := protocol.ParseDeviceAdd(body)
	if err != nil {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	reply := func(status uint64, m *cbor.Map) { s.reply(w, req.env, r.EncryptionSPKI, status, m, now) }

	signPub, err := cryptox.ParseMLDSASPKI(r.SigningSPKI)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	if err := envelope.Verify(req.s1, signPub); err != nil {
		reply(protocol.StatusInvalidSignature, nil)
		return
	}
	ms, err := cose.Parse(r.ManifestCOSE)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	mf, err := protocol.ParseManifest(ms.Payload)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	acct, err := s.st.AccountByID(mf.AccountID)
	if err != nil {
		reply(protocol.StatusAccountNotFound, nil)
		return
	}
	rootPub, err := cryptox.ParseMLDSASPKI(acct.RootSPKI)
	if err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	kid, err := ms.Kid()
	if err != nil || string(kid) != string(cryptox.Fingerprint(acct.RootSPKI)) {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	if err := ms.Verify(rootPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	nowSec := uint64(now.Unix())
	skewSec := uint64(s.cfg.Skew.Seconds())
	if string(mf.AccountID) != string(acct.ID) ||
		string(mf.DeviceID) != string(req.env.SenderDeviceID) ||
		string(req.env.SenderAccountID) != string(acct.ID) ||
		string(mf.SigningFingerprint) != string(cryptox.Fingerprint(r.SigningSPKI)) ||
		string(mf.EncryptionFingerprint) != string(cryptox.Fingerprint(r.EncryptionSPKI)) ||
		mf.Status != protocol.DeviceStatusActive ||
		mf.ValidFrom > nowSec+skewSec ||
		mf.ValidUntil+skewSec < nowSec {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}
	if _, err := cryptox.ParseMLKEMSPKI(r.EncryptionSPKI); err != nil {
		reply(protocol.StatusInvalidCertificate, nil)
		return
	}

	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	// Re-read under the lock: epoch must advance by exactly one from the
	// account manifest currently stored.
	if fresh, err := s.st.AccountByID(acct.ID); err == nil {
		acct = fresh
	}
	if mf.Epoch != acct.ManifestEpoch+1 {
		reply(protocol.StatusAuthorizationFailed, nil)
		return
	}
	if _, err := s.st.Device(acct.ID, mf.DeviceID); !errors.Is(err, store.ErrNotFound) {
		reply(protocol.StatusAuthorizationFailed, nil)
		return
	}
	// A revoked device does not block pairing: replacing a compromised
	// device end to end is the point of §5 (frozen §17.2 freeze note). The
	// revoked device keeps its stored status and manifest; the new
	// device's manifest advances the epoch by exactly one, and the epoch
	// tombstone blocks stale re-registration of the account root itself.
	if tomb, err := s.st.EpochTombstone(acct.RootSPKI); err == nil && mf.Epoch <= tomb {
		reply(protocol.StatusAuthorizationFailed, nil)
		return
	}

	prekeyCount, _ := s.st.PrekeyCount(acct.ID, mf.DeviceID, now)
	for _, rec := range r.Prekeys {
		if prekeyCount >= s.cfg.PrekeyCap {
			break
		}
		if err := s.addVerifiedPrekey(acct.ID, mf.DeviceID, signPub, cryptox.Fingerprint(r.SigningSPKI), rec, now); err != nil {
			continue
		}
		prekeyCount++
	}
	dev := &store.Device{
		AccountID:      acct.ID,
		DeviceID:       mf.DeviceID,
		SigningSPKI:    r.SigningSPKI,
		EncryptionSPKI: r.EncryptionSPKI,
		SigningKID:     cryptox.Fingerprint(r.SigningSPKI),
		Status:         store.DeviceActive,
		AddedAt:        now,
		ManifestCOSE:   r.ManifestCOSE,
	}
	if err := s.st.PutDevice(dev); err != nil {
		reply(protocol.StatusAuthorizationFailed, nil)
		return
	}
	if err := s.st.UpdateManifest(acct.ID, r.ManifestCOSE, mf.Epoch); err != nil {
		reply(protocol.StatusInternalError, nil)
		return
	}
	s.st.BumpEpoch(acct.RootSPKI, mf.Epoch)
	reply(protocol.StatusOK, cbor.NewMap())
}

func (s *Server) handleLookup(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	username, err := protocol.ParseLookup(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	// Addresses are Matrix-style (§4.5, §19.2). A bare username resolves on
	// this relay; a full address must name THIS relay — sending to another
	// relay's users requires an account on that relay, so relaying a
	// foreign lookup would only misdirect the sender.
	if at := strings.LastIndexByte(username, '@'); at >= 0 {
		host := username[at+1:]
		user := username[:at]
		if s.ownHost != "" && !strings.EqualFold(host, s.ownHost) {
			return protocol.StatusServerMismatch, nil
		}
		if user == "" {
			return protocol.StatusInvalidEnvelope, nil
		}
		username = user
	}
	acct, err := s.st.AccountByUsername(strings.ToLower(username))
	if err != nil {
		return protocol.StatusAccountNotFound, nil
	}
	// Every lookup reserves one prekey per target device; the per-address
	// limiter cannot see that cost, so lookups are additionally capped per
	// target account. Without this, one attacker could drain a victim's
	// prekey pool from many addresses at once and leave it unable to
	// receive letters or call offers.
	if ok, retry := s.lookupLmt.try("a:"+hex.EncodeToString(acct.ID), now); !ok {
		return rateLimited(retry)
	}
	// Reservations are deliberately never reclaimed on a timeout: clients
	// seal from cached bundles hours after the lookup, so handing the same
	// prekey to a second sender could silently drop the first sender's
	// letter. Stale reserved rows expire with their prekeys (§13.1); the
	// real exhaustion fix is the last-resort prekey, queued for SPT/1.1.
	return s.lookupBundle(acct, req.dev.AccountID, now)
}

func (s *Server) lookupBundle(acct *store.Account, requester []byte, now time.Time) (uint64, *cbor.Map) {
	devs, err := s.st.Devices(acct.ID)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	var entries []*protocol.ContactEntry
	for _, d := range devs {
		if d.Status != store.DeviceActive {
			continue
		}
		entry := &protocol.ContactEntry{
			DeviceID:       d.DeviceID,
			SigningSPKI:    d.SigningSPKI,
			EncryptionSPKI: d.EncryptionSPKI,
			ManifestCOSE:   d.ManifestCOSE,
		}
		if entry.ManifestCOSE == nil {
			entry.ManifestCOSE = acct.ManifestCOSE
		}
		if pk, err := s.st.ReservePrekey(acct.ID, d.DeviceID, now); err == nil {
			entry.PrekeyID = pk.PrekeyID
			entry.PrekeySPKI = pk.SPKI
		} else if pk, err := s.st.ReserveLastResort(acct.ID, d.DeviceID, now); err == nil {
			// Pool empty (SPT/1.1 §7.2): reserve the flagged reusable
			// last-resort prekey instead, mark the entry so the sender
			// discloses the degraded channel with peer label 12, and
			// count the delivery against the caps. A target past either
			// cap gets no prekey: the sender's seal fails
			// PREKEYS_EXHAUSTED, exactly as before SPT/1.1.
			if lifetime, hourly, err := s.st.RecordLastResortUse(acct.ID, d.DeviceID, requester, now); err == nil &&
				lifetime <= lastResortLifetimeCap && hourly <= lastResortHourlyCap {
				entry.PrekeyID = pk.PrekeyID
				entry.PrekeySPKI = pk.SPKI
				entry.LastResort = true
			}
		}
		entries = append(entries, entry)
	}
	nowSec := uint64(now.Unix())
	resp, err := protocol.EncodeLookupResponse(acct.ID, acct.RootSPKI, acct.ManifestCOSE,
		s.keys.ServerID, s.keys.DescriptorCOSE, entries, nowSec, nowSec+uint64(s.cfg.BundleTTL.Seconds()), acct.ProfileCOSE)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

// handleICEServers returns this relay's STUN/TURN URLs with short-lived
// TURN credentials: {0: [{0: [urls], 1: username, 2: credential}], 1: ttl}.
func (s *Server) handleICEServers() (uint64, *cbor.Map) {
	if s.cfg.ICE == nil || len(s.cfg.ICEURLs) == 0 {
		return protocol.StatusUnsupportedOperation, nil
	}
	const ttl = 12 * time.Hour
	user, cred, err := s.cfg.ICE.Credentials(ttl)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	urls := make([]any, 0, len(s.cfg.ICEURLs))
	for _, u := range s.cfg.ICEURLs {
		urls = append(urls, u)
	}
	entry := cbor.NewMap(cbor.KV{Key: uint64(0), Val: urls}, cbor.KV{Key: uint64(1), Val: user}, cbor.KV{Key: uint64(2), Val: cred})
	return protocol.StatusOK, cbor.NewMap(cbor.KV{Key: uint64(0), Val: []any{entry}}, cbor.KV{Key: uint64(1), Val: uint64(ttl.Seconds())})
}

// handleProfilePublish validates and stores a profile record (§31.6). Any
// failure leaves the stored profile unchanged.
func (s *Server) handleProfilePublish(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	reject := func(reason string, keys []string) (uint64, *cbor.Map) {
		return protocol.StatusProfileRejected, protocol.EncodeProfileRejected(reason, keys)
	}
	record, avatar, err := protocol.ParseProfilePublish(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	acct, err := s.st.AccountByID(req.dev.AccountID)
	if err != nil {
		return protocol.StatusAccountNotFound, nil
	}
	// 1. Signature by this account's root key, under the profile AAD.
	s1, err := cose.Parse(record)
	if err != nil {
		return reject(protocol.ProfileReasonSignature, nil)
	}
	rootPub, err := cryptox.ParseMLDSASPKI(acct.RootSPKI)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	if err := s1.Verify(rootPub, []byte(cryptox.ProfileAAD), cryptox.ContentType); err != nil {
		return reject(protocol.ProfileReasonSignature, nil)
	}
	if kid, err := s1.Kid(); err != nil || !bytes.Equal(kid, cryptox.Fingerprint(acct.RootSPKI)) {
		return reject(protocol.ProfileReasonSignature, nil)
	}
	// 2. Version and account.
	p, err := protocol.ParseProfile(s1.Payload)
	if err != nil {
		return reject(protocol.ProfileReasonInvalid, nil)
	}
	if !bytes.Equal(p.AccountID, acct.ID) {
		return reject(protocol.ProfileReasonAccount, nil)
	}
	// 3. Sequence and issue time.
	if p.Sequence <= acct.ProfileSeq {
		return reject(protocol.ProfileReasonStale, nil)
	}
	if p.IssuedAt > uint64(now.Add(s.cfg.Skew).Unix()) {
		return reject(protocol.ProfileReasonInvalid, nil)
	}
	// 4. Keys and values against the advertised policy. A relay that
	// advertises PRIMARY_RELAY (capability 3, §9.3) accepts the
	// relay.primary key as if it were core, regardless of its own
	// extension policy.
	policy := s.keys.Descriptor.ProfilePolicyOf()
	if s.keys.Descriptor.HasCapability(protocol.CapPrimaryRelay) {
		policy = policy.WithRelayPrimary()
	}
	if reason, keys := protocol.ValidateProfile(p, len(s1.Payload), policy); reason != "" {
		return reject(reason, keys)
	}
	// 5. Avatar bytes bound by digest, length, and type.
	keep := false
	a, hasAvatar := p.Records["avatar"].(*protocol.ProfileAvatar)
	switch {
	case !hasAvatar:
		avatar = nil
	case avatar == nil && acct.Avatar != nil && bytes.Equal(cryptox.Fingerprint(acct.Avatar), a.Digest):
		keep = true
	case avatar == nil,
		uint64(len(avatar)) != a.Length,
		!bytes.Equal(cryptox.Fingerprint(avatar), a.Digest),
		!protocol.AvatarMatchesType(a.MediaType, avatar):
		return reject(protocol.ProfileReasonAvatar, []string{"avatar"})
	}
	// 6. Atomic replace.
	if err := s.st.SetProfile(acct.ID, record, p.Sequence, avatar, keep); err != nil {
		if errors.Is(err, store.ErrStale) {
			return reject(protocol.ProfileReasonStale, nil)
		}
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, cbor.NewMap(cbor.KV{Key: uint64(0), Val: p.Sequence})
}

// handleProfileAvatar serves a local account's current avatar by digest.
func (s *Server) handleProfileAvatar(body *cbor.Map) (uint64, *cbor.Map) {
	accountID, digest, err := protocol.ParseProfileAvatarRequest(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	acct, err := s.st.AccountByID(accountID)
	if err != nil || acct.Avatar == nil || !bytes.Equal(cryptox.Fingerprint(acct.Avatar), digest) {
		return protocol.StatusAccountNotFound, nil
	}
	return protocol.StatusOK, cbor.NewMap(cbor.KV{Key: uint64(0), Val: acct.Avatar})
}

func (s *Server) handlePrekeyUpload(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	records, err := protocol.ParsePrekeyUpload(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	signPub, err := cryptox.ParseMLDSASPKI(req.dev.SigningSPKI)
	if err != nil {
		return protocol.StatusInvalidCertificate, nil
	}
	// An upload is authoritative: it replaces the device's unreserved pool.
	// Appending would leave orphaned prekeys - entries whose private halves
	// the device no longer holds - and every letter sealed to one arrives
	// undecryptable. Reserved prekeys survive the swap.
	recs := make([]*store.PrekeyRec, 0, len(records))
	for _, rec := range records {
		rs, err := cose.Parse(rec)
		if err != nil {
			return protocol.StatusInvalidEnvelope, nil
		}
		p, err := s.verifyPrekeyRec(rs, signPub, req.dev.SigningKID, req.dev.AccountID, req.dev.DeviceID, now)
		if err != nil {
			return protocol.StatusInvalidEnvelope, nil
		}
		recs = append(recs, p)
	}
	if err := s.st.ReplacePrekeys(recs); err != nil {
		return protocol.StatusInternalError, nil
	}
	resp, err := protocol.EncodeAckResponse(uint64(len(recs)))
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

// verifyPrekeyRec checks a signed prekey record against the device's
// signing key and returns the store record, without storing it.
func (s *Server) verifyPrekeyRec(rs *cose.Sign1, signPub *mldsa.PublicKey, expectedKID []byte, accountID, deviceID []byte, now time.Time) (*store.PrekeyRec, error) {
	kid, err := rs.Kid()
	if err != nil || string(kid) != string(expectedKID) {
		return nil, errors.New("api: prekey record signer mismatch")
	}
	if err := rs.Verify(signPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
		return nil, err
	}
	rec, err := protocol.ParsePrekeyRecord(rs.Payload)
	if err != nil {
		return nil, err
	}
	if string(rec.AccountID) != string(accountID) || string(rec.DeviceID) != string(deviceID) {
		return nil, errors.New("api: prekey record does not belong to this device")
	}
	if _, err := cryptox.ParseMLKEMSPKI(rec.SPKI); err != nil {
		return nil, err
	}
	if rec.ExpiresAt <= rec.CreatedAt {
		return nil, errors.New("api: prekey expiry must follow creation")
	}
	// The flagged last-resort prekey gets no longer ceiling than the
	// one-time pool (SPT/1.1 §7.5); the device rotates it after 24 hours
	// and the relay stops offering it after 100 offers.
	maxTTL := s.cfg.PrekeyMaxTTL
	if rec.ExpiresAt > uint64(now.Add(maxTTL).Unix()) {
		return nil, errors.New("api: prekey validity exceeds the maximum")
	}
	return &store.PrekeyRec{
		AccountID:  accountID,
		DeviceID:   deviceID,
		PrekeyID:   rec.PrekeyID,
		SPKI:       rec.SPKI,
		CreatedAt:  now,
		LastResort: rec.LastResort == 1,
		ExpiresAt:  time.Unix(int64(rec.ExpiresAt), 0),
	}, nil
}

func (s *Server) addVerifiedPrekey(accountID, deviceID []byte, signPub *mldsa.PublicKey, expectedKID, recCOSE []byte, now time.Time) error {
	rs, err := cose.Parse(recCOSE)
	if err != nil {
		return err
	}
	p, err := s.verifyPrekeyRec(rs, signPub, expectedKID, accountID, deviceID, now)
	if err != nil {
		return err
	}
	return s.st.AddPrekey(p)
}

// handleAccountDelete erases the authenticated device's account from
// this relay: directory entry, devices, prekeys, queued letters, push
// endpoints, profile, pairing beacons, and owned attachment transfers.
// Every device of the account holds the root key, so any of them may
// end the account - the same authority that created it.
func (s *Server) handleAccountDelete(req *request, now time.Time) (uint64, *cbor.Map) {
	// No account or device identifiers here: this request ends the account,
	// and echoing its identifiers into persistent logs after erasure would
	// partially defeat the deletion the user asked for.
	log.Printf("[api] account delete requested")
	if err := s.st.DeleteAccount(req.dev.AccountID); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return protocol.StatusOK, nil
		}
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, nil
}

func (s *Server) handleSend(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	blobs, err := protocol.ParseSend(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	// The IP limiter counts requests; this counts letters. A fan-out of a
	// 256-member group is legitimate, a blast of ten thousand envelopes
	// from one device is not.
	if ok, retry := s.sendLmt.tryN(hex.EncodeToString(req.dev.DeviceID), len(blobs), now); !ok {
		return rateLimited(retry)
	}
	signPub, err := cryptox.ParseMLDSASPKI(req.dev.SigningSPKI)
	if err != nil {
		return protocol.StatusInvalidCertificate, nil
	}
	nowSec := uint64(now.Unix())
	skewSec := uint64(s.cfg.Skew.Seconds())
	window := s.cfg.QueueTTL + s.cfg.Skew
	var results []*protocol.SendResult
	for _, blob := range blobs {
		results = append(results, s.routePeerEnvelope(req.dev, signPub, blob, now, nowSec, skewSec, window))
	}
	resp, err := protocol.EncodeSendResponse(results)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

// routePeerEnvelope validates one peer envelope and either queues it
// locally or forwards it to the recipient's home server. The peer CMS
// content is never decrypted here (specification §12.2 step 7, §19.3).
func (s *Server) routePeerEnvelope(dev *store.Device, signPub *mldsa.PublicKey, blob []byte,
	now time.Time, nowSec, skewSec uint64, window time.Duration) *protocol.SendResult {

	pEnv, pS1, err := envelope.Open(blob)
	if err != nil || (pEnv.Class != envelope.ClassPeerMessage && pEnv.Class != envelope.ClassCallSignal) {
		return &protocol.SendResult{Status: protocol.StatusInvalidEnvelope}
	}
	if string(pEnv.SenderAccountID) != string(dev.AccountID) ||
		string(pEnv.SenderDeviceID) != string(dev.DeviceID) {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusAuthorizationFailed}
	}
	if err := envelope.Verify(pS1, signPub); err != nil {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusInvalidSignature}
	}
	if !s.checkTimes(pEnv, nowSec, skewSec, uint64(s.cfg.QueueTTL.Seconds())) {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusMessageExpired}
	}
	if s.st.Seen(append([]byte("peer:"), pEnv.MessageID...), window, now) {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusReplayDetected}
	}

	// Local delivery rule (§19.2): the recipient relay, when named, must be
	// this relay. Naming another relay is rejected — the sender needs an
	// account on that relay and must submit there directly.
	if pEnv.RecipientServerID != nil && string(pEnv.RecipientServerID) != string(s.keys.ServerID) {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusServerMismatch}
	}
	seenKey := append([]byte("peer:"), pEnv.MessageID...)
	res := s.queueLocal(pEnv, blob, now)
	if res.Status != protocol.StatusOK {
		// A letter that never reached the queue must stay retryable with the
		// same signed bytes (§15.3, §22.3).
		s.st.Unsee(seenKey)
	}
	return res
}

func (s *Server) queueLocal(pEnv *envelope.Envelope, blob []byte, now time.Time) *protocol.SendResult {
	acct, err := s.st.AccountByID(pEnv.RecipientAccountID)
	if err != nil {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusAccountNotFound}
	}
	rdev, err := s.st.Device(acct.ID, pEnv.RecipientDeviceID)
	if err != nil {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusAccountNotFound}
	}
	if rdev.Status != store.DeviceActive {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusDeviceRevoked}
	}
	queueTTL := now.Add(s.cfg.QueueTTL)
	if pEnv.Class == envelope.ClassCallSignal {
		// A ring is worthless minutes later: keep call signals briefly (§16.1).
		queueTTL = now.Add(s.cfg.CallSignalTTL)
	}
	if envExp := time.Unix(int64(pEnv.ExpiresAt), 0); envExp.Before(queueTTL) {
		queueTTL = envExp
	}
	// Per-device quota (§15.6): one sender cannot fill a device's queue.
	if n, b, err := s.st.QueueStats(acct.ID, rdev.DeviceID, now); err != nil {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusInternalError}
	} else if n >= s.cfg.QueueMaxItems || b+int64(len(blob)) > s.cfg.QueueMaxBytes {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusQueueFull}
	}
	item := &store.QueueItem{
		MessageID:          pEnv.MessageID,
		SenderAccountID:    pEnv.SenderAccountID,
		RecipientAccountID: pEnv.RecipientAccountID,
		RecipientDeviceID:  pEnv.RecipientDeviceID,
		Envelope:           blob,
		QueuedAt:           now,
		ExpiresAt:          queueTTL,
	}
	if err := s.st.QueuePut(item); err != nil {
		return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusInternalError}
	}
	s.hub.wake(acct.ID, rdev.DeviceID) // immediate delivery when online (§15.1)
	// A content-free push nudges offline devices (§20). It must never run
	// on the request path: the sender's queue acknowledgement cannot wait on
	// a third-party push service.
	if pEnv.Class == envelope.ClassCallSignal {
		go s.notifyPush(acct.ID, rdev.DeviceID, "high", "stillpost-call", 10*time.Second, time.Minute)
	} else {
		go s.notifyPush(acct.ID, rdev.DeviceID, "normal", "stillpost-mail", time.Minute, 12*time.Hour)
	}
	return &protocol.SendResult{MessageID: pEnv.MessageID, Status: protocol.StatusOK}
}

func (s *Server) handleFetch(req *request, body *cbor.Map) (uint64, *cbor.Map) {
	max, err := protocol.ParseFetch(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	limit := int(max)
	if limit <= 0 || limit > s.cfg.FetchCap {
		limit = s.cfg.FetchCap
	}
	items, err := s.st.QueueFetch(req.dev.AccountID, req.dev.DeviceID, limit, s.cfg.Clock.Now())
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	left := uint64(0)
	if n, err := s.st.PrekeyCount(req.dev.AccountID, req.dev.DeviceID, s.cfg.Clock.Now()); err == nil {
		left = uint64(n)
	}
	resp, err := protocol.EncodeFetchResponse(s.fetchItems(items), &left)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

// fetchItems attaches each queued envelope's sender bundle.
func (s *Server) fetchItems(items []*store.QueueItem) []*protocol.FetchItem {
	out := make([]*protocol.FetchItem, 0, len(items))
	for _, it := range items {
		fi := &protocol.FetchItem{Envelope: it.Envelope}
		// Attach the sender's public bundle. Senders are local accounts by
		// the relay-local delivery rule (§19.2). Only the outer routing
		// fields are read; the peer CMS is never touched.
		if env, _, err := envelope.Open(it.Envelope); err == nil {
			if acct, err := s.st.AccountByID(env.SenderAccountID); err == nil {
				if dev, err := s.st.Device(acct.ID, env.SenderDeviceID); err == nil {
					fi.SenderUser = acct.Username
					fi.SenderRoot = acct.RootSPKI
					// The sender device's own root-signed manifest (§5.7): the
					// account-level manifest advances every time a device is
					// added, and verifying senders against it would reject
					// every letter from every other device of the account.
					if dev.ManifestCOSE != nil {
						fi.SenderMF = dev.ManifestCOSE
					} else {
						fi.SenderMF = acct.ManifestCOSE
					}
					fi.SenderSigning = dev.SigningSPKI
					fi.SenderProfile = acct.ProfileCOSE
				}
			}
		}
		if fi.SenderRoot == nil {
			continue // sender no longer resolvable; leave queued until expiry
		}
		out = append(out, fi)
	}
	return out
}

func (s *Server) handleAck(req *request, body *cbor.Map) (uint64, *cbor.Map) {
	ids, err := protocol.ParseAck(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	deleted := uint64(0)
	for _, id := range ids {
		if ok, err := s.st.QueueAck(req.dev.AccountID, req.dev.DeviceID, id); err == nil && ok {
			deleted++
		}
	}
	resp, err := protocol.EncodeAckResponse(deleted)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

// ---------------------------------------------------------------------------
// Envelope helpers
// ---------------------------------------------------------------------------

// checkTimes enforces the §22 rules: creation within the skew window of
// now, not yet expired, and lifetime within the class-specific cap.
func (s *Server) checkTimes(env *envelope.Envelope, nowSec, skewSec, maxTTL uint64) bool {
	if env.CreatedAt > nowSec && env.CreatedAt-nowSec > skewSec {
		return false // future-dated beyond skew
	}
	if nowSec > env.ExpiresAt && nowSec-env.ExpiresAt > skewSec {
		return false // expired beyond grace
	}
	if maxTTL > 0 && env.ExpiresAt-env.CreatedAt > maxTTL+skewSec {
		return false // lifetime exceeds the class cap
	}
	return true
}

// reply writes the signed and encrypted CONTROL_RESPONSE envelope. HTTP
// status carries no semantic meaning (§9.8).
func (s *Server) reply(w http.ResponseWriter, reqEnv *envelope.Envelope, recipientSPKI []byte, status uint64, body *cbor.Map, now time.Time) {
	blob, err := s.responseEnvelope(reqEnv.RequestID, reqEnv.SenderAccountID, reqEnv.SenderDeviceID, recipientSPKI, status, body, now)
	if err != nil {
		http.Error(w, "framing error", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(blob)
}

// responseEnvelope builds a signed CONTROL_RESPONSE encrypted to a device.
func (s *Server) responseEnvelope(requestID, account, device, recipientSPKI []byte, status uint64, body *cbor.Map, now time.Time) ([]byte, error) {
	if recipientSPKI == nil {
		return nil, errors.New("api: no recipient key")
	}
	ek, err := cryptox.ParseMLKEMSPKI(recipientSPKI)
	if err != nil {
		return nil, err
	}
	payload, err := protocol.EncodeControl(status, body)
	if err != nil {
		return nil, err
	}
	cmsDER, err := cms.Encrypt(payload, cryptox.Fingerprint(recipientSPKI), ek)
	if err != nil {
		return nil, err
	}
	nowSec := uint64(now.Unix())
	msgID, err := identity.NewID128()
	if err != nil {
		return nil, err
	}
	respEnv := &envelope.Envelope{
		Class:              envelope.ClassControlResponse,
		MessageID:          msgID,
		RequestID:          requestID,
		SenderServerID:     s.keys.ServerID,
		RecipientAccountID: account,
		RecipientDeviceID:  device,
		CreatedAt:          nowSec,
		ExpiresAt:          nowSec + uint64(s.cfg.ControlTTL.Seconds()),
	}
	return envelope.Build(respEnv, cmsDER, s.keys.ServiceSign)
}

// validUsername enforces the opaque-alias form: lowercase Base32, 8..39
// characters (specification §4.5).
// validHandle enforces the chosen-handle form (specification §4.5): 3 to
// 32 characters of [a-z0-9._-], alphanumeric at both ends. Input is
// compared case-insensitively; callers lowercase before storing.
func validHandle(u string) bool {
	u = strings.ToLower(u)
	if len(u) < 3 || len(u) > 32 {
		return false
	}
	alnum := func(c byte) bool { return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') }
	for i := 0; i < len(u); i++ {
		c := u[i]
		if !alnum(c) && c != '.' && c != '_' && c != '-' {
			return false
		}
	}
	return alnum(u[0]) && alnum(u[len(u)-1])
}

// handleStatus reports whether a requested handle can be registered:
// INVALID_ENVELOPE for a malformed handle, USERNAME_UNAVAILABLE when taken.
func (s *Server) handleStatus(u string) uint64 {
	if !validHandle(u) {
		return protocol.StatusInvalidEnvelope
	}
	if _, err := s.st.AccountByUsername(strings.ToLower(u)); !errors.Is(err, store.ErrNotFound) {
		return protocol.StatusUsernameUnavailable
	}
	return protocol.StatusOK
}

func (s *Server) ipOf(r *http.Request) string {
	// Behind Fly's proxy (which terminates TLS) RemoteAddr is the proxy,
	// so every client would share one rate-limit budget. When the operator
	// opts in, the proxy-supplied Fly-Client-IP header is authoritative;
	// it is never trusted without the explicit flag.
	var ipStr string
	if s.cfg.TrustProxyIP {
		if v := r.Header.Get("Fly-Client-IP"); v != "" && net.ParseIP(v) != nil {
			ipStr = v
		}
	}
	if ipStr == "" {
		host, _, err := net.SplitHostPort(r.RemoteAddr)
		if err != nil {
			return r.RemoteAddr
		}
		ipStr = host
	}
	return limiterKey(ipStr)
}

// limiterKey buckets an address for rate-limit keying. IPv4 clients keep
// their full address; IPv6 clients are keyed on their /64 prefix, because
// a single subscriber normally controls a whole /64 and could otherwise
// mint unlimited fresh budgets by rotating addresses inside it.
func limiterKey(ipStr string) string {
	ip := net.ParseIP(ipStr)
	if ip == nil || ip.To4() != nil {
		return ipStr
	}
	return ip.Mask(net.CIDRMask(64, 128)).String() + "/64"
}

// ---------------------------------------------------------------------------
// Rate limiter
// ---------------------------------------------------------------------------

type ipLimiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	hits   map[string][]time.Time
}

func newIPLimiter(max int, window time.Duration) *ipLimiter {
	return &ipLimiter{max: max, window: window, hits: map[string][]time.Time{}}
}

func (l *ipLimiter) allow(ip string, now time.Time) bool {
	return l.allowN(ip, 1, now)
}

// try consumes one hit and reports, when refused, how long until the
// same key is likely to succeed again (SPT/1.1 §12.3).
func (l *ipLimiter) try(ip string, now time.Time) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	kept := l.hits[ip][:0]
	earliest := now.Add(l.window)
	for _, t := range l.hits[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
			if t.Before(earliest) {
				earliest = t
			}
		}
	}
	if len(kept)+1 > l.max {
		l.hits[ip] = kept
		return false, earliest.Add(l.window).Sub(now)
	}
	kept = append(kept, now)
	l.hits[ip] = kept
	return true, 0
}

// rateLimited builds the RATE_LIMITED response with its optional
// retry_after_seconds body (§12.3): at least one second, never a zero.
func rateLimited(retry time.Duration) (uint64, *cbor.Map) {
	secs := int64(retry.Seconds())
	if secs < 1 {
		secs = 1
	}
	return protocol.StatusRateLimited, &cbor.Map{Pairs: []cbor.KV{{Key: uint64(0), Val: uint64(secs)}}}
}

// allowN consumes n hits in one window slot-set; a send of 200 envelopes
// is one request but two hundred letters.
// tryN is allowN (all-or-nothing) with the §12.3 retry hint on refusal.
func (l *ipLimiter) tryN(ip string, n int, now time.Time) (bool, time.Duration) {
	if n < 1 {
		n = 1
	}
	if l.allowN(ip, n, now) {
		return true, 0
	}
	return false, l.retryIn(ip, now)
}

// retryIn reports how long until the key is likely to succeed again,
// without consuming anything (§12.3).
func (l *ipLimiter) retryIn(ip string, now time.Time) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	earliest := now.Add(l.window)
	for _, t := range l.hits[ip] {
		if t.After(cutoff) && t.Before(earliest) {
			earliest = t
		}
	}
	return earliest.Add(l.window).Sub(now)
}

func (l *ipLimiter) allowN(ip string, n int, now time.Time) bool {
	if n < 1 {
		n = 1
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	kept := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept)+n > l.max {
		l.hits[ip] = kept
		return false
	}
	for i := 0; i < n; i++ {
		kept = append(kept, now)
	}
	l.hits[ip] = kept
	if len(l.hits) > 4096 { // crude bound to prevent unbounded growth
		for k, v := range l.hits {
			// Drop empty keys and keys whose newest hit is already outside
			// the window: otherwise distinct stale addresses accumulate
			// forever.
			if len(v) == 0 || !v[len(v)-1].After(cutoff) {
				delete(l.hits, k)
			}
		}
	}
	return true
}

// Last-resort caps (SPT/1.1 §7.4): 30 deliveries per target per hour;
// the flagged key is rotated at 100 reuses. Relays may lower them.
const (
	// manifestMaxValidity is the §6.4 bound: 30 days, in seconds.
	manifestMaxValidity = 30 * 24 * 3600

	lastResortHourlyCap   = 30
	lastResortLifetimeCap = 100
)

// SPT/1.1 §8.5: the sync blob cap matches the §4.7 container budget plus
// margin (512 KiB).
const syncBlobCap = 512 << 10

// manifestExpired reports whether the account's stored manifest validity
// has lapsed (SPT/1.1 §6.2). A missing account is not an expiry.
func (s *Server) manifestExpired(accountID []byte, now time.Time) (bool, error) {
	acct, err := s.st.AccountByID(accountID)
	if err != nil {
		return false, err
	}
	ms, err := cose.Parse(acct.ManifestCOSE)
	if err != nil {
		// Fail closed (SPT/1.1 §6.2): a manifest this relay cannot parse
		// cannot be trusted to be current, and "not expired" would let an
		// undecodable account keep sending. The client repairs it by
		// publishing a fresh set, which is always accepted.
		return true, nil
	}
	mf, err := protocol.ParseManifest(ms.Payload)
	if err != nil {
		return true, nil
	}
	return uint64(now.Unix()) > mf.ValidUntil, nil
}

// handleSyncPut implements SYNC_PUT (SPT/1.1 §8.2): the device stores one
// generation of the account's Note-to-Self slot. The blob is opaque
// ciphertext; the only format defined in this version is the backup
// container (§4). The write counts against the send rate limit; a write at
// or below the current generation with different bytes is SYNC_CONFLICT.
func (s *Server) handleSyncPut(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	genVal, ok := body.GetUint(0)
	if !ok {
		return protocol.StatusInvalidEnvelope, nil
	}
	gen, err := cbor.AsUint(genVal)
	if err != nil || gen < 1 {
		return protocol.StatusInvalidEnvelope, nil
	}
	raw, ok := body.GetUint(1)
	if !ok {
		return protocol.StatusInvalidEnvelope, nil
	}
	blob, err := cbor.AsBytes(raw)
	if err != nil || len(blob) > syncBlobCap {
		return protocol.StatusInvalidEnvelope, nil
	}
	if ok, retry := s.sendLmt.tryN(hex.EncodeToString(req.dev.DeviceID), 1, now); !ok {
		return rateLimited(retry)
	}
	stored, err := s.st.SyncPut(req.dev.AccountID, gen, blob)
	if errors.Is(err, store.ErrSyncConflict) {
		return protocol.StatusSyncConflict, nil
	}
	if errors.Is(err, store.ErrSyncGenerationRange) {
		return protocol.StatusInvalidEnvelope, nil
	}
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, cbor.NewMap(cbor.KV{Key: uint64(0), Val: stored})
}

// handleSyncGet implements SYNC_GET (SPT/1.1 §8.3): the device fetches one
// generation of its account's slot — the current one by default, or a
// specific generation still inside the retained window.
func (s *Server) handleSyncGet(req *request, body *cbor.Map) (uint64, *cbor.Map) {
	want := uint64(0)
	if v, ok := body.GetUint(0); ok {
		if w, err := cbor.AsUint(v); err == nil {
			want = w
		}
	}
	gen, blob, err := s.st.SyncGet(req.dev.AccountID, want)
	if errors.Is(err, store.ErrNotFound) {
		return protocol.StatusSyncNotFound, nil
	}
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, cbor.NewMap(
		cbor.KV{Key: uint64(0), Val: gen},
		cbor.KV{Key: uint64(1), Val: blob},
	)
}

// handleManifestUpdate implements MANIFEST_UPDATE (SPT/1.1 §5.1): the
// device publishes the account's complete root-signed manifest set — one
// manifest per device, all at the same epoch. Revocation (status 1) and
// refresh (status 0 with a fresh validity interval) ride the same
// operation; the relay stores the set, drops queued letters addressed to
// devices that became revoked, and replies OK with the number of
// discarded envelopes.
func (s *Server) handleManifestUpdate(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	raw, ok := body.GetUint(0)
	if !ok {
		return protocol.StatusInvalidEnvelope, nil
	}
	arr, err := cbor.AsArray(raw)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	if len(arr) == 0 {
		return protocol.StatusInvalidEnvelope, nil
	}
	type entry struct {
		raw  []byte
		cose *cose.Sign1
		mf   *protocol.Manifest
	}
	set := make([]*entry, 0, len(arr))
	seenDevices := map[string]bool{}
	var epoch uint64
	for _, v := range arr {
		b, err := cbor.AsBytes(v)
		if err != nil {
			return protocol.StatusInvalidEnvelope, nil
		}
		ms, err := cose.Parse(b)
		if err != nil {
			return protocol.StatusInvalidCertificate, nil
		}
		mf, err := protocol.ParseManifest(ms.Payload)
		if err != nil {
			return protocol.StatusInvalidCertificate, nil
		}
		if string(mf.AccountID) != string(req.dev.AccountID) {
			return protocol.StatusInvalidCertificate, nil
		}
		key := string(mf.DeviceID)
		if seenDevices[key] {
			return protocol.StatusInvalidEnvelope, nil // duplicate device
		}
		seenDevices[key] = true
		if epoch == 0 {
			epoch = mf.Epoch
		} else if mf.Epoch != epoch {
			return protocol.StatusInvalidEnvelope, nil // one epoch per set
		}
		if mf.Status > protocol.DeviceStatusExpired {
			return protocol.StatusInvalidCertificate, nil
		}
		if mf.ValidFrom > uint64(now.Unix())+uint64(s.cfg.Skew.Seconds()) {
			return protocol.StatusInvalidCertificate, nil
		}
		// §6.4: a self-declared validity interval above 30 days is
		// refused, and an interval that is empty or already lapsed
		// could never un-expire the account.
		if mf.ValidUntil <= mf.ValidFrom || mf.ValidUntil-mf.ValidFrom > manifestMaxValidity ||
			mf.ValidUntil+uint64(s.cfg.Skew.Seconds()) < uint64(now.Unix()) {
			return protocol.StatusInvalidCertificate, nil
		}
		set = append(set, &entry{raw: b, cose: ms, mf: mf})
	}
	// Serialise with DEVICE_ADD and other updates: the epoch check, the
	// coverage check and the stores below are one read-modify-write.
	s.pairMu.Lock()
	defer s.pairMu.Unlock()
	acct, err := s.st.AccountByID(req.dev.AccountID)
	if err != nil {
		return protocol.StatusAccountNotFound, nil
	}
	rootPub, err := cryptox.ParseMLDSASPKI(acct.RootSPKI)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	for _, e := range set {
		kid, err := e.cose.Kid()
		if err != nil || string(kid) != string(cryptox.Fingerprint(acct.RootSPKI)) {
			return protocol.StatusInvalidCertificate, nil
		}
		if err := e.cose.Verify(rootPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
			return protocol.StatusInvalidCertificate, nil
		}
	}
	// Epoch must strictly advance on the stored value (§5.3): the set
	// supersedes everything before it, including the account's own
	// manifest, and cannot be replayed.
	if epoch <= acct.ManifestEpoch {
		return protocol.StatusAuthorizationFailed, nil
	}
	// The set must cover every device this relay holds as ACTIVE (§5.1):
	// a device missing from the set would keep its active status
	// invisible. Devices held as revoked or expired may be absent — the
	// relay carries their stored status and manifest forward unchanged,
	// so a client never needs to enumerate devices it can no longer see.
	devs, err := s.st.Devices(acct.ID)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	current := map[string]store.DeviceStatus{}
	storedManifest := map[string][]byte{}
	for _, d := range devs {
		current[string(d.DeviceID)] = d.Status
		storedManifest[string(d.DeviceID)] = d.ManifestCOSE
		if d.Status == store.DeviceActive && !seenDevices[string(d.DeviceID)] {
			return protocol.StatusInvalidEnvelope, nil
		}
	}
	// Legal transitions only (§5.1): active→revoked, active→expired;
	// revoked and expired devices never return to active. The relay does
	// not create, edit or merge manifests (§5.1).
	for _, e := range set {
		st, ok := current[string(e.mf.DeviceID)]
		if !ok {
			return protocol.StatusInvalidEnvelope, nil // unknown device
		}
		if e.mf.Status == protocol.DeviceStatusActive && st != store.DeviceActive {
			return protocol.StatusAuthorizationFailed, nil
		}
	}
	// Store the set, then drop queues for devices that became revoked
	// (§5.2): their letters are sealed to keys the device no longer holds,
	// and disclosure to the sender is the client's job.
	dropped := 0
	for _, e := range set {
		if err := s.st.SetManifestStatus(acct.ID, e.mf.DeviceID, store.DeviceStatus(e.mf.Status), e.raw); err != nil {
			return protocol.StatusInternalError, nil
		}
	}
	for _, e := range set {
		if e.mf.Status == protocol.DeviceStatusRevoked {
			if n, err := s.st.DropQueueForDevice(acct.ID, e.mf.DeviceID); err == nil {
				dropped += n
			}
		}
	}
	first := set[0].raw
	if err := s.st.UpdateManifest(acct.ID, first, epoch); err != nil {
		return protocol.StatusInternalError, nil
	}
	if err := s.st.BumpEpoch(acct.RootSPKI, epoch); err != nil {
		return protocol.StatusInternalError, nil
	}
	out := cbor.NewMap(cbor.KV{Key: uint64(0), Val: uint64(dropped)})
	return protocol.StatusOK, out
}

// handleQuotaGet (SPT/1.1 §12.2): the account's transfer-storage usage
// against its quota. A quota of zero means unlimited.
func (s *Server) handleQuotaGet(req *request, now time.Time) (uint64, *cbor.Map) {
	used, err := s.st.TransferUsage(req.dev.AccountID, now)
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	quota := uint64(s.cfg.TransferQuota)
	if s.cfg.TransferQuota < 0 {
		quota = 0 // §12.2: unlimited reports as zero
	}
	return protocol.StatusOK, &cbor.Map{Pairs: []cbor.KV{
		{Key: uint64(0), Val: uint64(used)},
		{Key: uint64(1), Val: quota},
	}}
}
