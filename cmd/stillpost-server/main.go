// Command stillpost-server runs a SPT/1 relay: account directory, prekey
// pool, offline queue, and federation, per the Stillpost Protocol
// specification. It never holds user private keys and never decrypts peer
// message content.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"stillpost/server/internal/api"
	"stillpost/server/internal/ice"
	"stillpost/server/internal/serverkeys"
	"stillpost/server/internal/store"
	"stillpost/server/internal/webpush"
)

func main() {
	var (
		addr         = flag.String("addr", ":8443", "listen address")
		dataDir      = flag.String("data", "./data", "data directory for server keys and state")
		baseURL      = flag.String("base-url", "", "public base URL, e.g. https://spt.example.org")
		rpID         = flag.String("rp-id", "localhost", "relay host name: TURN realm (§16.7) and TLS certificate common name")
		certFile     = flag.String("tls-cert", "", "TLS certificate PEM; auto self-signed when empty")
		keyFile      = flag.String("tls-key", "", "TLS private key PEM")
		plaintext    = flag.Bool("plaintext", false, "serve over plain HTTP (development only)")
		storeKind    = flag.String("store", "sqlite", "state store: sqlite (durable, <data>/relay.db) or memory (tests)")
		turnOn       = flag.Bool("turn", true, "run the STUN/TURN service for calls on the same port over UDP")
		pushOn       = flag.Bool("push", true, "accept web-push wake-up subscriptions and ping devices with queued mail (§20)")
		pushSubj     = flag.String("push-subject", "", "VAPID contact for push (mailto:..., default: postmaster@<-rp-id>)")
		quota        = flag.String("transfer-quota", "64GiB", "attachment storage per account, e.g. 500MiB, 64GiB, 1TiB, or \"unlimited\"")
		maxTTL       = flag.Duration("transfer-max-ttl", 168*time.Hour, "cap on requested attachment retention; the spec allows the 7-day queue window (168h)")
		lookupMax    = flag.Int("lookup-max", 0, "contact-bundle lookups per target account per minute; 0 keeps the default (20)")
		rateMax      = flag.Int("rate-max", 0, "requests per IP per minute; 0 keeps the default (240)")
		trustProxyIP = flag.Bool("trust-proxy-ip", false, "key rate limiting on the Fly-Client-IP header (set when running behind Fly's TLS-terminating proxy)")
		ctlMax       = flag.Int("ctl-max", 0, "expensive control ops per device per minute; 0 keeps the default (180)")
		sendMax      = flag.Int("send-max", 0, "peer envelopes per device per minute; 0 keeps the default (1200)")
		caps         = flag.String("capabilities", "", "optional relay services advertised in the descriptor, comma-separated codes, e.g. 1 (empty = none)")
		turnListen   = flag.String("turn-listen", "", "UDP host:port for STUN/TURN (default: the listen address); on Fly.io use fly-global-services:3478")
		turnBind     = flag.String("turn-relay-bind", "", "local address TURN relayed sockets bind to (default 0.0.0.0; on Fly.io fly-global-services)")
		turnPorts    = flag.String("turn-ports", "", "UDP port range for relayed media, e.g. 50000-50100 (default: any)")
		turnPrivate  = flag.Bool("turn-allow-private-peers", false, "let TURN relay to loopback/private peer addresses (local development only)")
		turnHost     = flag.String("turn-host", "", "host name advertised in STUN/TURN URLs (default: the -base-url host); set when the relay endpoint differs from the identity host (SPT/1.1 §13)")
		turnIP       = flag.String("turn-ip", "", "public IP that TURN relays through (default: the listen host, or 127.0.0.1)")
	)
	flag.Parse()

	// Operator-declared optional services (descriptor label 12). Codes are
	// uint64, 1..63 spec-fixed; unknown codes are the operator's promise.
	var capabilities []uint64
	for _, part := range strings.Split(*caps, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		n, err := strconv.ParseUint(part, 10, 64)
		if err != nil {
			log.Fatalf("capabilities: %q is not a code", part)
		}
		capabilities = append(capabilities, n)
	}

	if *baseURL == "" {
		host, port := "localhost", "8443"
		if h, p, err := net.SplitHostPort(*addr); err == nil {
			if h != "" {
				host = h
			}
			if p != "" {
				port = p
			}
		}
		scheme := "https"
		if *plaintext {
			scheme = "http"
		}
		*baseURL = scheme + "://" + net.JoinHostPort(host, port)
	}
	if err := os.MkdirAll(*dataDir, 0o700); err != nil {
		log.Fatalf("data directory: %v", err)
	}

	now := time.Now()
	// Web push is content-free wake-ups (§20). The VAPID key lives beside
	// the relay state so a restart keeps the same push identity.
	var push *webpush.Sender
	vapidPublic := ""
	if *pushOn {
		subject := *pushSubj
		if subject == "" {
			subject = "mailto:postmaster@" + *rpID
		}
		wp, err := webpush.Load(*dataDir, subject)
		if err != nil {
			log.Fatalf("web push: %v", err)
		}
		push = wp
		vapidPublic = wp.PublicKeyB64()
	}
	keys, err := serverkeys.Load(*dataDir, *baseURL, 30*24*time.Hour, now, vapidPublic, capabilities)
	if err != nil {
		log.Fatalf("server keys: %v", err)
	}
	var st store.Store
	switch *storeKind {
	case "memory":
		st = store.NewMemStore()
	case "sqlite":
		sq, err := store.OpenSQLite(filepath.Join(*dataDir, "relay.db"))
		if err != nil {
			log.Fatalf("store: %v", err)
		}
		defer sq.Close()
		st = sq
	default:
		log.Fatalf("unknown -store %q", *storeKind)
	}
	cfg := api.Config{
		BaseURL: *baseURL,
		RPID:    *rpID,
	}
	if *rateMax > 0 {
		cfg.RateMax = *rateMax
	}
	// These are not rate sizes: gating them on -rate-max silently ignored
	// them whenever the default limit was kept, leaving production keyed
	// on the proxy address instead of the client.
	cfg.TrustProxyIP = *trustProxyIP
	cfg.LookupMax = *lookupMax
	if *ctlMax > 0 {
		cfg.CtlMax = *ctlMax
	}
	if *sendMax > 0 {
		cfg.SendMax = *sendMax
	}
	if push != nil {
		cfg.Push = push
	}
	q, err := parseSize(*quota)
	if err != nil {
		log.Fatalf("-transfer-quota: %v", err)
	}
	cfg.TransferQuota = q
	cfg.TransferMaxTTL = *maxTTL
	if *turnOn {
		host, _, _ := net.SplitHostPort(*addr)
		ip := *turnIP
		if ip == "" {
			ip = host
			if ip == "" || ip == "localhost" || ip == "0.0.0.0" {
				ip = "127.0.0.1"
			}
		}
		advertise := ip
		if u, err := url.Parse(*baseURL); err == nil && u.Hostname() != "" {
			advertise = u.Hostname()
		}
		if *turnHost != "" {
			advertise = *turnHost
		}
		o := ice.Options{Listen: *addr, RelayIP: ip, Realm: *rpID, AdvertiseHost: advertise, RelayBind: *turnBind, AllowPrivatePeers: *turnPrivate}
		if *turnListen != "" {
			o.Listen = *turnListen
		}
		if *turnPorts != "" {
			lo, hi, ok := strings.Cut(*turnPorts, "-")
			l, e1 := strconv.ParseUint(lo, 10, 16)
			h, e2 := strconv.ParseUint(hi, 10, 16)
			if !ok || e1 != nil || e2 != nil || l == 0 || h < l {
				log.Fatalf("-turn-ports: want MIN-MAX, e.g. 50000-50100")
			}
			o.MinPort, o.MaxPort = uint16(l), uint16(h)
		}
		svc, err := ice.StartWith(o)
		if err != nil {
			log.Fatalf("turn: %v", err)
		}
		defer svc.Close()
		cfg.ICE = svc
		cfg.ICEURLs = svc.URLs
		fmt.Printf("  calls:          %s\n", strings.Join(svc.URLs, "  "))
	}
	srv := api.New(cfg, st, keys)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv.StartSweeper(ctx, time.Minute)

	handler := http.Server{
		Addr:              *addr,
		Handler:           srv,
		ReadHeaderTimeout: 10 * time.Second,
		// Bodies reach 16 MiB; two minutes still admits slow mobile uplinks
		// while ending slow-drip connections.
		ReadTimeout: 2 * time.Minute,
		IdleTimeout: 2 * time.Minute,
	}

	fmt.Printf("Stillpost Server (SPT/1)\n")
	fmt.Printf("  server id:      %s\n", hex.EncodeToString(keys.ServerID))
	fmt.Printf("  base URL:       %s\n", *baseURL)
	fmt.Printf("  relay host:     %s (TURN realm)\n", *rpID)
	fmt.Printf("  endpoints:      GET %s/v1/descriptor  POST %s/v1/control  GET %s/v1/stream (WebSocket)\n", *baseURL, *baseURL, *baseURL)
	fmt.Printf("  store:          %s\n", *storeKind)
	fmt.Printf("  limits:         %d req/min per IP, %d control ops/min per device, %d envelopes/min per device\n", cfg.RateMax, cfg.CtlMax, cfg.SendMax)

	errCh := make(chan error, 1)
	go func() {
		if *plaintext {
			fmt.Printf("  transport:      plain HTTP (development, or TLS terminated by a proxy)\n")
			errCh <- handler.ListenAndServe()
			return
		}
		cert, key, err := loadOrMakeCert(*dataDir, *certFile, *keyFile, *rpID)
		if err != nil {
			errCh <- err
			return
		}
		handler.TLSConfig = &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{*cert},
		}
		_ = key
		fmt.Printf("  transport:      TLS 1.3\n")
		errCh <- handler.ListenAndServeTLS("", "")
	}()

	go func() {
		<-ctx.Done()
		fmt.Printf("\nshutting down...\n")
		shCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = handler.Shutdown(shCtx)
	}()

	if err := <-errCh; err != nil && err != http.ErrServerClosed {
		log.Fatalf("serve: %v", err)
	}
}

// loadOrMakeCert uses the provided certificate pair when given, otherwise it
// generates or reuses a self-signed development certificate pinned to the
// relying-party ID. Transport security is separate from the cryptographic
// protocol identity: clients and federation peers pin the server root
// fingerprint from the descriptor (specification §7.4), not the TLS
// certificate.
func loadOrMakeCert(dataDir, certFile, keyFile, rpID string) (*tls.Certificate, *ecdsa.PrivateKey, error) {
	if certFile != "" && keyFile != "" {
		cert, err := tls.LoadX509KeyPair(certFile, keyFile)
		if err != nil {
			return nil, nil, err
		}
		return &cert, nil, nil
	}
	certPath := filepath.Join(dataDir, "tls-cert.pem")
	keyPath := filepath.Join(dataDir, "tls-key.pem")
	if _, err := os.Stat(certPath); err == nil {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, nil, err
		}
		return &cert, nil, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return nil, nil, err
	}
	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: rpID},
		DNSNames:     []string{rpID},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().AddDate(1, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		return nil, nil, err
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return nil, nil, err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, err
	}
	return &cert, key, nil
}

// parseSize reads "64GiB", "500MiB", "1TiB", "123" (bytes) or "unlimited" (-1).
func parseSize(v string) (int64, error) {
	v = strings.TrimSpace(strings.ToLower(v))
	if v == "unlimited" || v == "none" {
		return -1, nil
	}
	mult := int64(1)
	for _, u := range []struct {
		s string
		m int64
	}{{"tib", 1 << 40}, {"gib", 1 << 30}, {"mib", 1 << 20}, {"kib", 1 << 10}, {"tb", 1e12}, {"gb", 1e9}, {"mb", 1e6}, {"kb", 1e3}, {"b", 1}} {
		if strings.HasSuffix(v, u.s) {
			v, mult = strings.TrimSpace(strings.TrimSuffix(v, u.s)), u.m
			break
		}
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("not a size: %q", v)
	}
	return int64(n * float64(mult)), nil
}
