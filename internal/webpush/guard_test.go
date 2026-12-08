package webpush

import (
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestPublicIP(t *testing.T) {
	for ip, want := range map[string]bool{
		"127.0.0.1": false, "10.1.2.3": false, "192.168.0.9": false, "172.16.0.1": false,
		"169.254.169.254": false, "100.64.0.1": false, "0.0.0.0": false, "::1": false,
		"fd00::1": false, "fe80::1": false, "8.8.8.8": true, "2606:4700::1111": true,
	} {
		if got := publicIP(net.ParseIP(ip)); got != want {
			t.Errorf("publicIP(%s) = %v, want %v", ip, got, want)
		}
	}
}

// The guarded client must refuse a loopback server and never follow redirects.
func TestGuardedClientRefusesLoopback(t *testing.T) {
	hit := false
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hit = true }))
	defer ts.Close()
	c := guardedClient()
	c.Timeout = 3 * time.Second
	if resp, err := c.Get(ts.URL); err == nil {
		resp.Body.Close()
		t.Fatal("loopback request was allowed")
	}
	if hit {
		t.Fatal("the server was reached")
	}
}
