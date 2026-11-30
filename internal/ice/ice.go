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
	"time"

	"github.com/pion/turn/v4"
)

// Service is a running STUN/TURN server.
type Service struct {
	srv    *turn.Server
	secret string
	URLs   []string
}

// Start listens on udpAddr (host:port) and relays through relayIP.
func Start(udpAddr, relayIP, realm, advertiseHost string) (*Service, error) {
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
	srv, err := turn.NewServer(turn.ServerConfig{
		Realm:       realm,
		AuthHandler: turn.LongTermTURNRESTAuthHandler(secret, nil),
		PacketConnConfigs: []turn.PacketConnConfig{{
			PacketConn:            conn,
			RelayAddressGenerator: &turn.RelayAddressGeneratorStatic{RelayAddress: net.ParseIP(relayIP), Address: "0.0.0.0"},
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
