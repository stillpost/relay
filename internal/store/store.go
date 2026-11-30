// Package store defines the server persistence interfaces and provides an
// in-memory, mutex-protected implementation suitable for single-host
// operation, development, and tests. A PostgreSQL implementation for
// horizontally scaled deployments follows the same interface (product plan
// §6.4); it is intentionally not required for the first vertical slice.
//
// The store never sees peer-message plaintext or any user private key: it
// holds public identity material, opaque envelope bytes, queue state, and
// operational metadata only.
package store

import (
	"encoding/hex"
	"errors"
	"sync"
	"time"
)

var (
	ErrNotFound = errors.New("store: not found")
	ErrExists   = errors.New("store: already exists")
)

// Clock is the injectable time source (specification §22.2 clock-skew
// policy and queue expiry testing).
type Clock interface{ Now() time.Time }

// RealClock is the wall-clock implementation.
type RealClock struct{}

func (RealClock) Now() time.Time { return time.Now() }

// DeviceStatus mirrors the manifest status values.
type DeviceStatus uint64

const (
	DeviceActive  DeviceStatus = 0
	DeviceRevoked DeviceStatus = 1
	DeviceExpired DeviceStatus = 2
)

// Device is a registered device record. Only public material is stored.
type Device struct {
	AccountID      []byte
	DeviceID       []byte
	SigningSPKI    []byte
	EncryptionSPKI []byte
	SigningKID     []byte // SHA-384 fingerprint of SigningSPKI
	Status         DeviceStatus
	AddedAt        time.Time
}

// Credential is a WebAuthn passkey credential record (public data only).
type Credential struct {
	ID           []byte
	PublicKeyPEM []byte
	Alg          int64
	SignCount    uint32
}

// Account is a registered account record.
type Account struct {
	ID            []byte
	Username      string
	RootSPKI      []byte
	ManifestCOSE  []byte // current account-root-signed manifest
	ManifestEpoch uint64
	CreatedAt     time.Time

	// Profile (§31): root-signed record, its sequence, and avatar bytes.
	ProfileCOSE []byte
	ProfileSeq  uint64
	Avatar      []byte
}

// PrekeyRec is a published one-time prekey record.
type PrekeyRec struct {
	AccountID  []byte
	DeviceID   []byte
	PrekeyID   []byte
	SPKI       []byte
	CreatedAt  time.Time
	ExpiresAt  time.Time
	Reserved   bool
	ReservedAt time.Time
}

// QueueItem is a queued opaque peer envelope.
type QueueItem struct {
	MessageID          []byte
	SenderAccountID    []byte
	RecipientAccountID []byte
	RecipientDeviceID  []byte
	Envelope           []byte
	QueuedAt           time.Time
	ExpiresAt          time.Time
}

// Store is the server persistence surface.
type Store interface {
	// Accounts and devices.
	CreateAccount(a *Account, first *Device) error
	AccountByID(id []byte) (*Account, error)
	AccountByUsername(username string) (*Account, error)
	PutDevice(d *Device) error
	Device(accountID, deviceID []byte) (*Device, error)
	DeviceByKey(kid []byte) (*Device, error)
	Devices(accountID []byte) ([]*Device, error)
	UpdateManifest(accountID []byte, manifestCOSE []byte, epoch uint64) error
	// SetProfile replaces the profile atomically if seq exceeds the stored
	// sequence (ErrStale otherwise). keepAvatar retains the stored bytes.
	SetProfile(accountID, profileCOSE []byte, seq uint64, avatar []byte, keepAvatar bool) error
	SetDeviceStatus(accountID, deviceID []byte, st DeviceStatus) error

	// Prekeys.
	AddPrekey(rec *PrekeyRec) error
	ReservePrekey(accountID, deviceID []byte, now time.Time) (*PrekeyRec, error)
	PrekeyCount(accountID, deviceID []byte, now time.Time) (int, error)

	// Queue.
	QueuePut(item *QueueItem) error
	QueueFetch(accountID, deviceID []byte, max int, now time.Time) ([]*QueueItem, error)
	QueueAck(accountID, deviceID, messageID []byte) (bool, error)
	QueueSweep(now time.Time) (int, error)

	// WebAuthn challenges (single-use).
	SaveChallenge(ch []byte, expiresAt time.Time) error
	TakeChallenge(ch []byte, now time.Time) (bool, error)

	// Replay/deduplication: reports whether key was already seen within the
	// window, and records it.
	Seen(key []byte, window time.Duration, now time.Time) bool

	// Credentials.
	CredentialPut(accountID []byte, c *Credential) error
	Credentials(accountID []byte) ([]*Credential, error)
	UpdateSignCount(accountID, credentialID []byte, count uint32) error
}

// ---------------------------------------------------------------------------
// In-memory implementation
// ---------------------------------------------------------------------------

type deviceKey struct{ acct, dev string }

// MemStore is the in-memory Store implementation.
type MemStore struct {
	mu             sync.RWMutex
	accountsByID   map[string]*Account
	accountsByUser map[string]string // username -> account id hex
	devices        map[deviceKey]*Device
	devicesByKID   map[string]*Device
	prekeys        map[deviceKey][]*PrekeyRec
	queue          map[deviceKey][]*QueueItem
	challenges     map[string]time.Time
	replay         map[string]time.Time
	creds          map[string][]*Credential
}

// NewMemStore builds an empty in-memory store.
func NewMemStore() *MemStore {
	return &MemStore{
		accountsByID:   map[string]*Account{},
		accountsByUser: map[string]string{},
		devices:        map[deviceKey]*Device{},
		devicesByKID:   map[string]*Device{},
		prekeys:        map[deviceKey][]*PrekeyRec{},
		queue:          map[deviceKey][]*QueueItem{},
		challenges:     map[string]time.Time{},
		replay:         map[string]time.Time{},
		creds:          map[string][]*Credential{},
	}
}

func h(b []byte) string { return hex.EncodeToString(b) }

func (s *MemStore) CreateAccount(a *Account, first *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := h(a.ID)
	if _, ok := s.accountsByID[id]; ok {
		return ErrExists
	}
	if a.Username != "" {
		if _, ok := s.accountsByUser[a.Username]; ok {
			return ErrExists
		}
	}
	s.accountsByID[id] = a
	if a.Username != "" {
		s.accountsByUser[a.Username] = id
	}
	if first != nil {
		if err := s.putDeviceLocked(first); err != nil {
			return err
		}
	}
	return nil
}

func (s *MemStore) AccountByID(id []byte) (*Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.accountsByID[h(id)]
	if !ok {
		return nil, ErrNotFound
	}
	return a, nil
}

func (s *MemStore) AccountByUsername(username string) (*Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.accountsByUser[username]
	if !ok {
		return nil, ErrNotFound
	}
	return s.accountsByID[id], nil
}

func (s *MemStore) putDeviceLocked(d *Device) error {
	dk := deviceKey{h(d.AccountID), h(d.DeviceID)}
	if _, ok := s.devices[dk]; ok {
		return ErrExists
	}
	cp := *d
	s.devices[dk] = &cp
	if d.SigningKID != nil {
		s.devicesByKID[h(d.SigningKID)] = &cp
	}
	return nil
}

func (s *MemStore) PutDevice(d *Device) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.putDeviceLocked(d)
}

func (s *MemStore) Device(accountID, deviceID []byte) (*Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devices[deviceKey{h(accountID), h(deviceID)}]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (s *MemStore) DeviceByKey(kid []byte) (*Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	d, ok := s.devicesByKID[h(kid)]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (s *MemStore) Devices(accountID []byte) ([]*Device, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix := h(accountID)
	var out []*Device
	for dk, d := range s.devices {
		if dk.acct == prefix {
			cp := *d
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (s *MemStore) UpdateManifest(accountID []byte, manifestCOSE []byte, epoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accountsByID[h(accountID)]
	if !ok {
		return ErrNotFound
	}
	if epoch < a.ManifestEpoch {
		return errors.New("store: manifest epoch must not regress")
	}
	a.ManifestCOSE = manifestCOSE
	a.ManifestEpoch = epoch
	return nil
}

// ErrStale reports a profile sequence that does not advance.
var ErrStale = errors.New("store: profile sequence must increase")

func (s *MemStore) SetProfile(accountID, profileCOSE []byte, seq uint64, avatar []byte, keepAvatar bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.accountsByID[h(accountID)]
	if !ok {
		return ErrNotFound
	}
	if seq <= a.ProfileSeq {
		return ErrStale
	}
	a.ProfileCOSE = profileCOSE
	a.ProfileSeq = seq
	if !keepAvatar {
		a.Avatar = avatar
	}
	return nil
}

func (s *MemStore) SetDeviceStatus(accountID, deviceID []byte, st DeviceStatus) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceKey{h(accountID), h(deviceID)}]
	if !ok {
		return ErrNotFound
	}
	d.Status = st
	return nil
}

func (s *MemStore) AddPrekey(rec *PrekeyRec) error {
	if len(rec.PrekeyID) != 16 {
		return errors.New("store: prekey id must be 16 octets")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dk := deviceKey{h(rec.AccountID), h(rec.DeviceID)}
	for _, p := range s.prekeys[dk] {
		if h(p.PrekeyID) == h(rec.PrekeyID) {
			return ErrExists
		}
	}
	cp := *rec
	s.prekeys[dk] = append(s.prekeys[dk], &cp)
	return nil
}

// ReservePrekey atomically reserves one unreserved, unexpired prekey for
// the device, per specification §13.1 (concurrent senders cannot reserve
// the same prekey).
func (s *MemStore) ReservePrekey(accountID, deviceID []byte, now time.Time) (*PrekeyRec, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dk := deviceKey{h(accountID), h(deviceID)}
	pool := s.prekeys[dk]
	for _, p := range pool {
		if !p.Reserved && now.Before(p.ExpiresAt) {
			p.Reserved = true
			p.ReservedAt = now
			cp := *p
			return &cp, nil
		}
	}
	return nil, ErrNotFound
}

func (s *MemStore) PrekeyCount(accountID, deviceID []byte, now time.Time) (int, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, p := range s.prekeys[deviceKey{h(accountID), h(deviceID)}] {
		if !p.Reserved && now.Before(p.ExpiresAt) {
			n++
		}
	}
	return n, nil
}

func (s *MemStore) QueuePut(item *QueueItem) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dk := deviceKey{h(item.RecipientAccountID), h(item.RecipientDeviceID)}
	q := s.queue[dk]
	// Idempotent redelivery: replace any same-message entry.
	for i, existing := range q {
		if h(existing.MessageID) == h(item.MessageID) {
			cp := *item
			q[i] = &cp
			return nil
		}
	}
	cp := *item
	s.queue[dk] = append(q, &cp)
	return nil
}

func (s *MemStore) QueueFetch(accountID, deviceID []byte, max int, now time.Time) ([]*QueueItem, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if max <= 0 || max > 100 {
		max = 100
	}
	var out []*QueueItem
	for _, item := range s.queue[deviceKey{h(accountID), h(deviceID)}] {
		if now.Before(item.ExpiresAt) {
			cp := *item
			out = append(out, &cp)
			if len(out) >= max {
				break
			}
		}
	}
	return out, nil
}

func (s *MemStore) QueueAck(accountID, deviceID, messageID []byte) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	dk := deviceKey{h(accountID), h(deviceID)}
	q := s.queue[dk]
	for i, item := range q {
		if h(item.MessageID) == h(messageID) {
			s.queue[dk] = append(q[:i:i], q[i+1:]...)
			return true, nil
		}
	}
	return false, nil
}

func (s *MemStore) QueueSweep(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for dk, q := range s.queue {
		kept := q[:0]
		for _, item := range q {
			if now.Before(item.ExpiresAt) {
				kept = append(kept, item)
			} else {
				n++
			}
		}
		for i := len(kept); i < len(q); i++ {
			q[i] = nil
		}
		s.queue[dk] = kept
	}
	// Also expire stale replay entries and reservations while we are here.
	for k, exp := range s.replay {
		if !now.Before(exp) {
			delete(s.replay, k)
		}
	}
	return n, nil
}

func (s *MemStore) SaveChallenge(ch []byte, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.challenges[h(ch)] = expiresAt
	return nil
}

func (s *MemStore) TakeChallenge(ch []byte, now time.Time) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := h(ch)
	exp, ok := s.challenges[k]
	if !ok {
		return false, nil
	}
	delete(s.challenges, k)
	return now.Before(exp), nil
}

func (s *MemStore) Seen(key []byte, window time.Duration, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := h(key)
	if exp, ok := s.replay[k]; ok && now.Before(exp) {
		return true
	}
	s.replay[k] = now.Add(window)
	return false
}

func (s *MemStore) CredentialPut(accountID []byte, c *Credential) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := h(accountID)
	for _, existing := range s.creds[id] {
		if h(existing.ID) == h(c.ID) {
			return ErrExists
		}
	}
	cp := *c
	s.creds[id] = append(s.creds[id], &cp)
	return nil
}

func (s *MemStore) Credentials(accountID []byte) ([]*Credential, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]*Credential, 0, len(s.creds[h(accountID)]))
	for _, c := range s.creds[h(accountID)] {
		cp := *c
		out = append(out, &cp)
	}
	return out, nil
}

func (s *MemStore) UpdateSignCount(accountID, credentialID []byte, count uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.creds[h(accountID)] {
		if h(c.ID) == h(credentialID) {
			c.SignCount = count
			return nil
		}
	}
	return ErrNotFound
}
