// Package ice runs the relay's STUN/TURN service for calls (specification
// §16.7). Clients learn the server and receive short-lived TURN
// credentials through the authenticated ICE_SERVERS control operation.
//
// TURN authentication here is the standard long-term-credential scheme
// (HMAC-SHA1 over a time-limited username). It only authorises use of the
// relay's bandwidth: media confidentiality rests on DTLS-SRTP and SFrame
// keys that the relay never sees, so a TURN relay forwards ciphertext only.
package ice

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"sync"
	"time"

	"github.com/pion/turn/v4"
)

// Service is a running STUN/TURN server.
type Service struct {
	srv    *turn.Server
	secret string
	URLs   []string
}

// Options configure the service for hosts where the public UDP interface
// is not the default route (for example Fly.io, which delivers UDP only to
// sockets bound to the special fly-global-services address, and only on the
// ports the platform publishes).
type Options struct {
	Listen        string // host:port for STUN/TURN
	RelayIP       string // public IP advertised for relayed media
	Realm         string
	AdvertiseHost string // host clients are told to use
	RelayBind     string // local address relayed sockets bind to ("" = 0.0.0.0)
	MinPort       uint16 // relayed media port range (0 = any ephemeral port)
	MaxPort       uint16
	// AllowPrivatePeers admits loopback and private peer addresses; only for
	// local development, where both ends of a call share a machine or LAN.
	AllowPrivatePeers bool
	// MaxPerIP caps live allocations per client address (0 = 8: one per leg
	// of a full group-call mesh, §16.8).
	MaxPerIP int
}

// Start listens on udpAddr (host:port) and relays through relayIP.
func Start(udpAddr, relayIP, realm, advertiseHost string) (*Service, error) {
	return StartWith(Options{Listen: udpAddr, RelayIP: relayIP, Realm: realm, AdvertiseHost: advertiseHost})
}

// StartWith is Start with explicit options.
func StartWith(o Options) (*Service, error) {
	udpAddr, relayIP, realm, advertiseHost := o.Listen, o.RelayIP, o.Realm, o.AdvertiseHost
	bind := o.RelayBind
	if bind == "" {
		bind = "0.0.0.0"
	}
	var gen turn.RelayAddressGenerator = &turn.RelayAddressGeneratorStatic{RelayAddress: net.ParseIP(relayIP), Address: bind}
	if o.MinPort != 0 {
		gen = &turn.RelayAddressGeneratorPortRange{RelayAddress: net.ParseIP(relayIP), Address: bind, MinPort: o.MinPort, MaxPort: o.MaxPort}
	}
	conn, err := net.ListenPacket("udp4", udpAddr)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	secret := hex.EncodeToString(b) // per process: restarting revokes all credentials
	_, port, _ := net.SplitHostPort(conn.LocalAddr().String())
	maxPer := o.MaxPerIP
	if maxPer <= 0 {
		maxPer = 8
	}
	var mu sync.Mutex
	live := map[string]int{}
	srcIP := func(a net.Addr) string {
		if h, _, err := net.SplitHostPort(a.String()); err == nil {
			return h
		}
		return a.String()
	}
	permit := func(_ net.Addr, peer net.IP) bool { return o.AllowPrivatePeers || publicPeer(peer) }
	srv, err := turn.NewServer(turn.ServerConfig{
		// One client address cannot hold the whole media-port pool.
		QuotaHandler: func(_, _ string, src net.Addr) bool {
			mu.Lock()
			defer mu.Unlock()
			return live[srcIP(src)] < maxPer
		},
		EventHandler: turn.EventHandler{
			OnAllocationCreated: func(src, _ net.Addr, _, _, _ string, _ net.Addr, _ int) {
				mu.Lock()
				live[srcIP(src)]++
				mu.Unlock()
			},
			OnAllocationDeleted: func(src, _ net.Addr, _, _, _ string) {
				mu.Lock()
				defer mu.Unlock()
				k := srcIP(src)
				if live[k]--; live[k] <= 0 {
					delete(live, k)
				}
			},
		},
		Realm:       realm,
		AuthHandler: turn.LongTermTURNRESTAuthHandler(secret, nil),
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            conn,
			RelayAddressGenerator: gen,
			// A relay must not become a way to reach the host's own network.
			PermissionHandler: permit,
		}},
	})
	if err != nil {
		conn.Close()
		return nil, err
	}
	hp := net.JoinHostPort(advertiseHost, port)
	return &Service{srv: srv, secret: secret, URLs: []string{"stun:" + hp, "turn:" + hp + "?transport=udp"}}, nil
}

// Credentials issues a TURN username/password valid for ttl. The user part
// is random, not an account identifier, so TURN logs do not name callers.
func (s *Service) Credentials(ttl time.Duration) (string, string, error) {
	tag := make([]byte, 8)
	if _, err := rand.Read(tag); err != nil {
		return "", "", err
	}
	return turn.GenerateLongTermTURNRESTCredentials(s.secret, hex.EncodeToString(tag), ttl)
}

func (s *Service) Close() error { return s.srv.Close() }

// publicPeer reports whether a peer address is routable on the public
// internet: not loopback, private, link-local, multicast or shared space.
func publicPeer(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1]&0xc0 == 64 {
		return false
	}
	return true
}
