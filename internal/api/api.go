// Package api implements the SPT/1 control-plane HTTP surface.
//
// Endpoints:
//
//	GET  /v1/descriptor   public trust metadata (the only unauthenticated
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
// clock-skew window 120s, control-envelope maximum lifetime 600s, WebAuthn
// challenge lifetime 120s, contact-bundle lifetime 600s, queue retention
// 7 days, prekey maximum validity 14 days, replay window = queue retention
// + skew, fetch cap 100, prekey pool cap 500, descriptor cache 10 minutes.
package api

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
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
	"stillpost/server/internal/protocol"
	"stillpost/server/internal/serverkeys"
	"stillpost/server/internal/store"
	"stillpost/server/internal/webauthn"
)

// Config carries the server profile. Zero-value fields are replaced by the
// defaults documented above.
type Config struct {
	BaseURL string
	RPID    string
	Origin  string   // single allowed WebAuthn origin (kept for compatibility)
	Origins []string // allowed WebAuthn client-app origins (§8; see README)
	Clock   store.Clock

	Skew         time.Duration // permitted clock skew
	ControlTTL   time.Duration // max control/federation envelope lifetime
	ChallengeTTL time.Duration
	BundleTTL    time.Duration
	QueueTTL     time.Duration
	PrekeyMaxTTL time.Duration
	FetchCap     int
	PrekeyCap    int
	MaxBody      int64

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

	RequireUserVerification bool
	RateMax                 int
	RateWindow              time.Duration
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
	if c.ChallengeTTL == 0 {
		c.ChallengeTTL = 120 * time.Second
	}
	if c.BundleTTL == 0 {
		c.BundleTTL = 600 * time.Second
	}
	if c.QueueTTL == 0 {
		c.QueueTTL = 7 * 24 * time.Hour
	}
	if c.PrekeyMaxTTL == 0 {
		c.PrekeyMaxTTL = 14 * 24 * time.Hour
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
	if c.RateWindow == 0 {
		c.RateWindow = time.Minute
	}
	if len(c.Origins) == 0 && c.Origin != "" {
		c.Origins = []string{c.Origin}
	}
}

// originAllowed reports whether a WebAuthn clientData origin is one of the
// configured client-app origins. The passkey ceremony runs in the client
// app's page, so the origin is the app's, not the relay's.
func (s *Server) originAllowed(o string) bool {
	for _, a := range s.cfg.Origins {
		if o == a {
			return true
		}
	}
	return false
}

// Server is the SPT control-plane HTTP handler.
type Server struct {
	cfg     Config
	st      store.Store
	keys    *serverkeys.Keys
	mux     *http.ServeMux
	limiter *ipLimiter
	ownHost string // authority (host[:port]) of this relay's base URL
	hub     *hub
}

// New builds the server handler.
func New(cfg Config, st store.Store, keys *serverkeys.Keys) *Server {
	cfg.fill()
	s := &Server{cfg: cfg, st: st, keys: keys, limiter: newIPLimiter(cfg.RateMax, cfg.RateWindow), hub: newHub()}
	if u, err := url.Parse(cfg.BaseURL); err == nil && u.Host != "" {
		s.ownHost = u.Host
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/descriptor", s.handleDescriptor)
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
	if !s.limiter.allow(ipOf(r), now) {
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
	switch op {
	case protocol.OpRegister:
		return protocol.StatusAuthorizationFailed, nil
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
	case protocol.OpAuthChallenge:
		return s.handleAuthChallenge(req.dev.EncryptionSPKI, now)
	case protocol.OpAuthAssert:
		return s.handleAuthAssert(req, body, now)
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
	case protocol.OpSubscribe:
		if req.stream == nil {
			return protocol.StatusUnsupportedOperation, nil // stream only
		}
		return s.handleSubscribe(req)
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
	switch op {
	case protocol.OpAuthChallenge:
		ekSPKI, wanted, err := protocol.ParseAuthChallenge(opBody)
		if err != nil || ekSPKI == nil {
			http.Error(w, "framing error", http.StatusBadRequest)
			return
		}
		if wanted != "" {
			if status := s.handleStatus(wanted); status != protocol.StatusOK {
				s.reply(w, req.env, ekSPKI, status, nil, now)
				return
			}
		}
		status, body := s.handleAuthChallenge(ekSPKI, now)
		s.reply(w, req.env, ekSPKI, status, body, now)
		return
	case protocol.OpRegister:
		s.handleUnregisteredRegister(w, req, opBody, now)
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

	// WebAuthn registration ceremony.
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(reg.ClientDataJSON, &cd); err != nil || cd.Type != "webauthn.create" || !s.originAllowed(cd.Origin) {
		reply(protocol.StatusPasskeyInvalid, nil)
		return
	}
	chRaw, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil {
		reply(protocol.StatusPasskeyInvalid, nil)
		return
	}
	ok, err := s.st.TakeChallenge(chRaw, now)
	if err != nil || !ok {
		reply(protocol.StatusPasskeyInvalid, nil)
		return
	}
	_, _, authData, err := webauthn.ParseAttestationObject(reg.Attestation)
	if err != nil {
		reply(protocol.StatusPasskeyInvalid, nil)
		return
	}
	ad, err := webauthn.VerifyRegistration(s.cfg.RPID, authData, s.cfg.RequireUserVerification)
	if err != nil {
		reply(protocol.StatusPasskeyInvalid, nil)
		return
	}
	credPEM, err := webauthn.MarshalPublicKey(ad.Cred.PublicKey)
	if err != nil {
		reply(protocol.StatusInternalError, nil)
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
	}
	if err := s.st.CreateAccount(acct, dev); err != nil {
		reply(protocol.StatusAuthorizationFailed, nil)
		return
	}
	if err := s.st.CredentialPut(accountID, &store.Credential{
		ID:           ad.Cred.CredentialID,
		PublicKeyPEM: credPEM,
		Alg:          ad.Cred.Alg,
		SignCount:    ad.SignCount,
	}); err != nil {
		reply(protocol.StatusInternalError, nil)
		return
	}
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

func (s *Server) handleAuthChallenge(responseEKSPKI []byte, now time.Time) (uint64, *cbor.Map) {
	ch := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, ch); err != nil {
		return protocol.StatusInternalError, nil
	}
	if err := s.st.SaveChallenge(ch, now.Add(s.cfg.ChallengeTTL)); err != nil {
		return protocol.StatusInternalError, nil
	}
	uv := uint64(0)
	if s.cfg.RequireUserVerification {
		uv = 1
	}
	body, err := protocol.EncodeAuthChallengeResponse(ch, s.cfg.RPID, uv, uint64(s.cfg.ChallengeTTL.Seconds()))
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, body
}

func (s *Server) handleAuthAssert(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	asrt, err := protocol.ParseAuthAssert(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
	}
	acct, err := s.st.AccountByUsername(strings.ToLower(asrt.Username))
	if err != nil {
		return protocol.StatusAccountNotFound, nil
	}
	var cred *store.Credential
	creds, _ := s.st.Credentials(acct.ID)
	for _, c := range creds {
		if string(c.ID) == string(asrt.CredentialID) {
			cp := *c
			cred = &cp
			break
		}
	}
	if cred == nil {
		return protocol.StatusPasskeyInvalid, nil
	}
	// The assertion challenge must match a live stored challenge.
	var cd struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
		Origin    string `json:"origin"`
	}
	if err := json.Unmarshal(asrt.ClientDataJSON, &cd); err != nil || cd.Type != "webauthn.get" || !s.originAllowed(cd.Origin) {
		return protocol.StatusPasskeyInvalid, nil
	}
	chRaw, err := base64.RawURLEncoding.DecodeString(cd.Challenge)
	if err != nil {
		return protocol.StatusPasskeyInvalid, nil
	}
	ok, err := s.st.TakeChallenge(chRaw, now)
	if err != nil || !ok {
		return protocol.StatusPasskeyInvalid, nil
	}
	pub, err := webauthn.ParsePublicKey(cred.PublicKeyPEM)
	if err != nil {
		return protocol.StatusPasskeyInvalid, nil
	}
	newCount, err := webauthn.VerifyAssertion(pub, s.cfg.RPID, cd.Origin, chRaw,
		asrt.AuthenticatorData, asrt.ClientDataJSON, asrt.Signature, s.cfg.RequireUserVerification)
	if err != nil {
		return protocol.StatusPasskeyInvalid, nil
	}
	if newCount <= cred.SignCount {
		return protocol.StatusPasskeyInvalid, nil // clone detection
	}
	if err := s.st.UpdateSignCount(acct.ID, cred.ID, newCount); err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, cbor.NewMap()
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
	return s.lookupBundle(acct, now)
}

func (s *Server) lookupBundle(acct *store.Account, now time.Time) (uint64, *cbor.Map) {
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
		}
		if pk, err := s.st.ReservePrekey(acct.ID, d.DeviceID, now); err == nil {
			entry.PrekeyID = pk.PrekeyID
			entry.PrekeySPKI = pk.SPKI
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
	// 4. Keys and values against the advertised policy.
	if reason, keys := protocol.ValidateProfile(p, len(s1.Payload), s.keys.Descriptor.ProfilePolicyOf()); reason != "" {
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
	count, _ := s.st.PrekeyCount(req.dev.AccountID, req.dev.DeviceID, now)
	added := 0
	for _, rec := range records {
		if count >= s.cfg.PrekeyCap {
			break
		}
		if err := s.addVerifiedPrekey(req.dev.AccountID, req.dev.DeviceID, signPub, req.dev.SigningKID, rec, now); err != nil {
			return protocol.StatusInvalidEnvelope, nil
		}
		count++
		added++
	}
	resp, err := protocol.EncodeAckResponse(uint64(added))
	if err != nil {
		return protocol.StatusInternalError, nil
	}
	return protocol.StatusOK, resp
}

func (s *Server) addVerifiedPrekey(accountID, deviceID []byte, signPub *mldsa.PublicKey, expectedKID, recCOSE []byte, now time.Time) error {
	rs, err := cose.Parse(recCOSE)
	if err != nil {
		return err
	}
	kid, err := rs.Kid()
	if err != nil || string(kid) != string(expectedKID) {
		return errors.New("api: prekey record signer mismatch")
	}
	if err := rs.Verify(signPub, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
		return err
	}
	rec, err := protocol.ParsePrekeyRecord(rs.Payload)
	if err != nil {
		return err
	}
	if string(rec.AccountID) != string(accountID) || string(rec.DeviceID) != string(deviceID) {
		return errors.New("api: prekey record does not belong to this device")
	}
	if _, err := cryptox.ParseMLKEMSPKI(rec.SPKI); err != nil {
		return err
	}
	if rec.ExpiresAt <= rec.CreatedAt {
		return errors.New("api: prekey expiry must follow creation")
	}
	if rec.ExpiresAt > uint64(now.Add(s.cfg.PrekeyMaxTTL).Unix()) {
		return errors.New("api: prekey validity exceeds the maximum")
	}
	return s.st.AddPrekey(&store.PrekeyRec{
		AccountID: accountID,
		DeviceID:  deviceID,
		PrekeyID:  rec.PrekeyID,
		SPKI:      rec.SPKI,
		CreatedAt: now,
		ExpiresAt: time.Unix(int64(rec.ExpiresAt), 0),
	})
}

func (s *Server) handleSend(req *request, body *cbor.Map, now time.Time) (uint64, *cbor.Map) {
	blobs, err := protocol.ParseSend(body)
	if err != nil {
		return protocol.StatusInvalidEnvelope, nil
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
	return s.queueLocal(pEnv, blob, now)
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
	resp, err := protocol.EncodeFetchResponse(s.fetchItems(items))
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
					fi.SenderMF = acct.ManifestCOSE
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

func ipOf(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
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
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	kept := l.hits[ip][:0]
	for _, t := range l.hits[ip] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) >= l.max {
		l.hits[ip] = kept
		return false
	}
	l.hits[ip] = append(kept, now)
	if len(l.hits) > 4096 { // crude bound to prevent unbounded growth
		for k, v := range l.hits {
			if len(v) == 0 {
				delete(l.hits, k)
			}
		}
	}
	return true
}
