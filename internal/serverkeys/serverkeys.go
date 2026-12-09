// Package serverkeys manages the server key hierarchy (specification §7.1):
// an ML-DSA-87 root signing key (offline in production; persisted to the
// data directory in this baseline), an ML-DSA-87 service signing key, and an
// ML-KEM-1024 service encryption key, plus the root-signed descriptor that
// binds them together (§7.3).
package serverkeys

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"stillpost/server/internal/cose"
	"stillpost/server/internal/cryptox"
	"stillpost/server/internal/protocol"
)

// Keys is the live server key material.
type Keys struct {
	Root                  *mldsa.PrivateKey
	ServiceSign           *mldsa.PrivateKey
	ServiceEnc            *mlkem.DecapsulationKey1024
	RootSPKI              []byte
	ServiceSigningSPKI    []byte
	ServiceEncryptionSPKI []byte
	ServerID              []byte
	ServiceSigningKID     []byte
	ServiceEncryptionSKI  []byte
	Descriptor            *protocol.Descriptor
	DescriptorCOSE        []byte
	// ResumeKey (SPT/1.1 §12.1): HMAC-SHA-384 key for stream resume
	// tokens, derived from the service signing seed.
	ResumeKey []byte
}

type persistedKeys struct {
	RootSeed string `json:"root_seed"`
	SignSeed string `json:"sign_seed"`
	EncSeed  string `json:"enc_seed"`
	IssuedAt int64  `json:"issued_at"`
	Sequence uint64 `json:"sequence"`
}

// Load loads the server keys from dataDir, creating and persisting them on
// first start. The root key is generated locally and never leaves the
// deployment; production should move it offline per §9.3 of the product
// plan. vapidPublicKey (base64url, §20) is advertised in the descriptor
// when non-empty so clients can subscribe to this relay's wake-up pings.
func Load(dataDir, baseURL string, lifetime time.Duration, now time.Time, vapidPublicKey string, capabilities []uint64) (*Keys, error) {
	path := filepath.Join(dataDir, "keys.json")
	var pk persistedKeys
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &pk); err != nil {
			return nil, fmt.Errorf("serverkeys: corrupt %s: %w", path, err)
		}
	} else if errors.Is(err, os.ErrNotExist) {
		rootSeed, err := cryptox.NewMLDSA87Seed()
		if err != nil {
			return nil, err
		}
		signSeed, err := cryptox.NewMLDSA87Seed()
		if err != nil {
			return nil, err
		}
		encSeed, err := cryptox.NewMLKEM1024Seed()
		if err != nil {
			return nil, err
		}
		pk = persistedKeys{
			RootSeed: hex.EncodeToString(rootSeed),
			SignSeed: hex.EncodeToString(signSeed),
			EncSeed:  hex.EncodeToString(encSeed),
			IssuedAt: now.Unix(),
			Sequence: 1,
		}
		if err := os.MkdirAll(dataDir, 0o700); err != nil {
			return nil, err
		}
		raw, err := json.MarshalIndent(pk, "", "  ")
		if err != nil {
			return nil, err
		}
		if err := os.WriteFile(path, raw, 0o600); err != nil {
			return nil, err
		}
	} else {
		return nil, err
	}

	rootSeed, err := hex.DecodeString(pk.RootSeed)
	if err != nil {
		return nil, errors.New("serverkeys: bad root seed")
	}
	signSeed, err := hex.DecodeString(pk.SignSeed)
	if err != nil {
		return nil, errors.New("serverkeys: bad sign seed")
	}
	encSeed, err := hex.DecodeString(pk.EncSeed)
	if err != nil {
		return nil, errors.New("serverkeys: bad enc seed")
	}
	root, err := cryptox.MLDSA87FromSeed(rootSeed)
	if err != nil {
		return nil, err
	}
	sign, err := cryptox.MLDSA87FromSeed(signSeed)
	if err != nil {
		return nil, err
	}
	enc, err := cryptox.MLKEM1024FromSeed(encSeed)
	if err != nil {
		return nil, err
	}

	k := &Keys{Root: root, ServiceSign: sign, ServiceEnc: enc}
	k.RootSPKI = cryptox.MLDSASPKI(root.PublicKey())
	k.ServiceSigningSPKI = cryptox.MLDSASPKI(sign.PublicKey())
	k.ServiceEncryptionSPKI = cryptox.MLKEMSPKI(enc.EncapsulationKey())
	k.ServerID = cryptox.ServerID(k.RootSPKI)
	k.ServiceSigningKID = cryptox.Fingerprint(k.ServiceSigningSPKI)
	k.ServiceEncryptionSKI = cryptox.Fingerprint(k.ServiceEncryptionSPKI)
	rk := sha512.Sum384(append([]byte("Stillpost stream resume key"), signSeed...))
	k.ResumeKey = rk[:]

	k.Descriptor = &protocol.Descriptor{
		ProtocolVersion:       1,
		ServerID:              k.ServerID,
		RootSPKI:              k.RootSPKI,
		ServiceSigningSPKI:    k.ServiceSigningSPKI,
		ServiceEncryptionSPKI: k.ServiceEncryptionSPKI,
		Sequence:              pk.Sequence,
		IssuedAt:              uint64(pk.IssuedAt),
		ExpiresAt:             uint64(now.Add(lifetime).Unix()),
		BaseURL:               baseURL,
		Extensions:            nil, // base profile ships no extensions (§30)
		// This relay accepts every well-formed extension profile key (§31.5).
		Profile:        &protocol.ProfilePolicy{AnyKey: true, MaxBytes: 8192},
		VAPIDPublicKey: vapidPublicKey,
		// Optional relay services, operator-declared (§ descriptor label 12);
		// empty until a capability actually exists to advertise.
		Capabilities: capabilities,
	}
	payload, err := protocol.EncodeDescriptor(k.Descriptor)
	if err != nil {
		return nil, err
	}
	// The descriptor is signed by the offline root key (§7.3).
	rootKID := cryptox.Fingerprint(k.RootSPKI)
	k.DescriptorCOSE, err = cose.Sign(k.Root, rootKID, payload, []byte(cryptox.ExternalAAD), cryptox.ContentType)
	if err != nil {
		return nil, err
	}
	return k, nil
}

// VerifyDescriptorSelf validates a descriptor's internal consistency for
// trust-on-first-use: the embedded root SPKI must verify the descriptor
// signature, the service keys must parse, and the descriptor must be
// currently valid. Callers then pin the server ID (specification §7.4).
func VerifyDescriptorSelf(descriptorCOSE []byte, now time.Time) (*protocol.Descriptor, error) {
	s, err := cose.Parse(descriptorCOSE)
	if err != nil {
		return nil, err
	}
	d, err := protocol.ParseDescriptor(s.Payload)
	if err != nil {
		return nil, err
	}
	root, err := cryptox.ParseMLDSASPKI(d.RootSPKI)
	if err != nil {
		return nil, err
	}
	if err := s.Verify(root, []byte(cryptox.ExternalAAD), cryptox.ContentType); err != nil {
		return nil, fmt.Errorf("serverkeys: descriptor signature invalid: %w", err)
	}
	if _, err := cryptox.ParseMLDSASPKI(d.ServiceSigningSPKI); err != nil {
		return nil, fmt.Errorf("serverkeys: bad service signing key: %w", err)
	}
	if _, err := cryptox.ParseMLKEMSPKI(d.ServiceEncryptionSPKI); err != nil {
		return nil, fmt.Errorf("serverkeys: bad service encryption key: %w", err)
	}
	nowSec := uint64(now.Unix())
	if d.ExpiresAt <= nowSec || d.IssuedAt > nowSec+600 {
		return nil, errors.New("serverkeys: descriptor is expired or future-issued")
	}
	if string(cryptox.ServerID(d.RootSPKI)) != string(d.ServerID) {
		return nil, errors.New("serverkeys: descriptor server ID does not match its root")
	}
	return d, nil
}
