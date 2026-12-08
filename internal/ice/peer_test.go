package ice

import (
	"net"
	"testing"
)

func TestPublicPeer(t *testing.T) {
	for ip, want := range map[string]bool{
		"127.0.0.1": false, "10.0.0.1": false, "192.168.1.1": false, "169.254.169.254": false,
		"100.64.0.5": false, "::1": false, "fd00::2": false, "224.0.0.1": false,
		"8.8.8.8": true, "1.1.1.1": true, "2606:4700::1111": true,
	} {
		if got := publicPeer(net.ParseIP(ip)); got != want {
			t.Errorf("publicPeer(%s) = %v, want %v", ip, got, want)
		}
	}
}
