// Package webpush sends content-free wake-up pings to browser push
// subscriptions (specification §15.7).
//
// Deliberately minimal: Stillpost pushes carry NO payload. The browser
// wakes the service worker, which tells the user new mail waits on a relay
// and lets the app fetch and decrypt the letters itself. Because there is
// no payload, RFC 8291 content encryption does not apply — the push
// provider learns only that a wake-up happened, and the relay (which
// already knows a letter was queued, since it queued it) reveals nothing
// new. Only the VAPID JWT (RFC 8292) is signed.
package webpush

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// PublicKeySize is the uncompressed P-256 point size.
const PublicKeySize = 65

// Sender signs VAPID JWTs with the relay's P-256 key and posts empty
// push messages. It is safe for concurrent use.
type Sender struct {
	priv    *ecdsa.PrivateKey
	pubB64  string // base64url, 65-byte uncompressed point
	subject string // VAPID "sub" contact, e.g. mailto:
	client  *http.Client

	mu       sync.Mutex
	lastSent map[string]time.Time // endpoint -> last send, for caller pacing
}

// Load reads or creates the VAPID key at <dataDir>/vapid.pem.
func Load(dataDir, subject string) (*Sender, error) {
	path := filepath.Join(dataDir, "vapid.pem")
	if b, err := os.ReadFile(path); err == nil {
		block, _ := pem.Decode(b)
		if block == nil {
			return nil, errors.New("webpush: vapid.pem is not a PEM block")
		}
		key, err := x509.ParseECPrivateKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("webpush: vapid.pem: %w", err)
		}
		return newSender(key, subject), nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return newSender(key, subject), nil
}

func newSender(key *ecdsa.PrivateKey, subject string) *Sender {
	raw := make([]byte, PublicKeySize)
	raw[0] = 4
	key.PublicKey.X.FillBytes(raw[1:33])
	key.PublicKey.Y.FillBytes(raw[33:])
	if subject == "" {
		subject = "mailto:postmaster@localhost"
	}
	return &Sender{
		priv:     key,
		pubB64:   base64.RawURLEncoding.EncodeToString(raw),
		subject:  subject,
		client:   guardedClient(),
		lastSent: map[string]time.Time{},
	}
}

// PublicKeyB64 is the subscription-time applicationServerKey value.
func (s *Sender) PublicKeyB64() string { return s.pubB64 }

// Outcome of one send.
type Outcome int

const (
	Delivered Outcome = iota
	// Gone means the subscription no longer exists: delete it.
	Gone
	// Throttled means the pacing window (Pace) rejected the send.
	Throttled
	// TempFail means the push service answered non-2xx but the
	// subscription may still be live.
	TempFail
)

// Pace suppresses repeat pings to one endpoint inside the window and
// reports whether a send may proceed.
func (s *Sender) Pace(endpoint string, window time.Duration, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.lastSent[endpoint]; ok && now.Sub(t) < window {
		return false
	}
	s.lastSent[endpoint] = now
	return true
}

// vapidJWT builds the RFC 8292 ES256 token for an endpoint origin.
func (s *Sender) vapidJWT(aud string, now time.Time) (string, error) {
	header := `{"alg":"ES256","typ":"JWT"}`
	claims := fmt.Sprintf(`{"aud":%q,"exp":%d,"sub":%q}`, aud, now.Add(12*time.Hour).Unix(), s.subject)
	signingInput := base64.RawURLEncoding.EncodeToString([]byte(header)) +
		"." + base64.RawURLEncoding.EncodeToString([]byte(claims))
	digest := sha256.Sum256([]byte(signingInput))
	r, ss, err := ecdsa.Sign(rand.Reader, s.priv, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	ss.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig), nil
}

// Ping posts one empty push message. ttl seconds bounds how long the push
// service may keep it; urgency is "normal" or "high"; collapse dedups at
// the service (letters share one collapse id per endpoint; calls use their
// own so a ring is never collapsed into a mail ping).
func (s *Sender) Ping(endpoint string, ttl time.Duration, urgency, collapse string) Outcome {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" {
		return Gone
	}
	aud := u.Scheme + "://" + u.Host
	jwt, err := s.vapidJWT(aud, time.Now())
	if err != nil {
		return TempFail
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, strings.NewReader(""))
	if err != nil {
		return Gone
	}
	req.Header.Set("Authorization", fmt.Sprintf("vapid t=%s, k=%s", jwt, s.pubB64))
	req.Header.Set("TTL", fmt.Sprintf("%d", int(ttl.Seconds())))
	req.Header.Set("Urgency", urgency)
	req.Header.Set("Content-Length", "0")
	if collapse != "" {
		req.Header.Set("Collapse-Topic", collapse)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return TempFail
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return Delivered
	case resp.StatusCode == http.StatusGone || resp.StatusCode == http.StatusNotFound:
		return Gone
	default:
		return TempFail
	}
}

// guardedClient is the HTTP client used to reach push services. The endpoint
// URL is chosen by the account holder, so the relay must not become a
// request forger: connections to loopback, private, link-local and other
// non-public addresses are refused at connect time (after DNS resolution,
// so rebinding cannot slip past), and redirects are not followed.
func guardedClient() *http.Client {
	d := &net.Dialer{
		Timeout: 10 * time.Second,
		Control: func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if ip := net.ParseIP(host); ip == nil || !publicIP(ip) {
				return fmt.Errorf("webpush: refusing non-public address %s", host)
			}
			return nil
		},
	}
	return &http.Client{
		Timeout:       10 * time.Second,
		Transport:     &http.Transport{DialContext: d.DialContext, Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func publicIP(ip net.IP) bool {
	return !(ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || ip.IsInterfaceLocalMulticast() ||
		// 100.64.0.0/10 shared address space (carrier NAT, cloud metadata neighbours).
		(ip.To4() != nil && ip[12] == 100 && ip[13]&0xc0 == 64))
}
