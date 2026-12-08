package api

import (
	"net/http/httptest"
	"testing"
	"time"
)

func TestIPofTrustsFlyClientIPOnlyWhenConfigured(t *testing.T) {
	s := &Server{cfg: Config{}}
	r := httptest.NewRequest("POST", "/v1/control", nil)
	r.RemoteAddr = "10.0.0.1:443"
	r.Header.Set("Fly-Client-IP", "203.0.113.7")
	if got := s.ipOf(r); got != "10.0.0.1" {
		t.Fatalf("without the flag the proxy address must be used, got %q", got)
	}
	s.cfg.TrustProxyIP = true
	if got := s.ipOf(r); got != "203.0.113.7" {
		t.Fatalf("with the flag the client IP must be used, got %q", got)
	}
	r.Header.Set("Fly-Client-IP", "not-an-ip")
	if got := s.ipOf(r); got != "10.0.0.1" {
		t.Fatalf("a malformed header must fall back to RemoteAddr, got %q", got)
	}
}

func TestLimiterSweepsFullyExpiredEntries(t *testing.T) {
	l := newIPLimiter(1, time.Minute)
	now := time.Now()
	if !l.allow("a", now) || !l.allow("b", now) {
		t.Fatal("initial allows must succeed")
	}
	if l.allow("a", now) {
		t.Fatal("the cap must hold within the window")
	}
	// Once every entry is outside the window the key must not linger.
	later := now.Add(2 * time.Minute)
	if !l.allow("a", later) {
		t.Fatal("an expired entry must free its budget")
	}
	l.mu.Lock()
	n := len(l.hits)
	l.mu.Unlock()
	if n > 2 {
		t.Fatalf("expired keys must be swept, %d remain", n)
	}
}
