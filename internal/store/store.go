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
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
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
	// ManifestCOSE is this device's own account-root-signed manifest
	// (§17.1), published in LOOKUP entries so senders verify each device
	// individually.
	ManifestCOSE []byte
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
	// LastResort (SPT/1.1 §7): the flagged reusable last-resort prekey.
	LastResort bool
	UseCount   int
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

// Transfer is an encrypted attachment upload (§14.5). The relay holds only
// file-level ciphertext; the transfer ID is a random capability distinct
// from the private file ID.
type Transfer struct {
	ID         []byte
	Owner      []byte // uploading account
	ChunkCount uint32
	Received   uint32
	Bytes      int64
	CreatedAt  time.Time
	ExpiresAt  time.Time
}

// Complete reports whether every chunk has been stored.
func (t *Transfer) Complete() bool { return t.Received == t.ChunkCount }

// Pairing is one live device-provisioning beacon (§17.1): opaque,
// client-sealed blobs keyed by SHA-256 of an out-of-band pairing secret.
// The relay stores bytes it cannot open and forgets them at expiry.
type Pairing struct {
	Key       []byte
	AccountID []byte // beacon owner (published it via PAIRING_OPEN)
	Beacon    []byte
	Request   []byte
	Response  []byte
	ExpiresAt time.Time
}

// Store is the server persistence surface.
type Store interface {
	// Accounts and devices.
	CreateAccount(a *Account, first *Device) error
	// DeleteAccount removes every trace of the account: the directory
	// entry, devices, prekeys, queued letters, push endpoints, profile
	// and avatar, pairing beacons, and owned attachment transfers. The
	// username becomes free for the next registrant.
	DeleteAccount(accountID []byte) error
	AccountByID(id []byte) (*Account, error)
	AccountByUsername(username string) (*Account, error)
	PutDevice(d *Device) error
	Device(accountID, deviceID []byte) (*Device, error)
	DeviceByKey(kid []byte) (*Device, error)
	Devices(accountID []byte) ([]*Device, error)
	UpdateManifest(accountID []byte, manifestCOSE []byte, epoch uint64) error
	// SetManifestStatus rewrites one device's stored status and its own
	// manifest COSE (SPT/1.1 §5.1); every other device column is kept.
	SetManifestStatus(accountID, deviceID []byte, st DeviceStatus, manifestCOSE []byte) error
	// SetProfile replaces the profile atomically if seq exceeds the stored
	// sequence (ErrStale otherwise). keepAvatar retains the stored bytes.
	SetProfile(accountID, profileCOSE []byte, seq uint64, avatar []byte, keepAvatar bool) error
	SetDeviceStatus(accountID, deviceID []byte, st DeviceStatus) error

	// Device pairing (§17.1): short-lived opaque blobs keyed by a hash of
	// the out-of-band pairing secret. The store never sees the secret.
	PairingPut(p *Pairing) error
	Pairing(key []byte, now time.Time) (*Pairing, error)
	// PairingSetRequest is capability-authorised: the new device is not yet
	// registered, so possession of the 160-bit beacon key is the credential.
	PairingSetRequest(key, blob []byte, now time.Time) error
	PairingSetResponse(key, blob []byte, accountID []byte, now time.Time) error
	PairingSweep(now time.Time) (int, error)

	// Push subscriptions (§20): one live endpoint per device.
	PushPut(accountID, deviceID []byte, endpoint string) error
	PushDelete(accountID, deviceID []byte) error
	PushForDevice(accountID, deviceID []byte) (string, bool, error)

	// Prekeys.
	AddPrekey(rec *PrekeyRec) error
	// ReserveLastResort reserves the flagged reusable last-resort prekey
	// (SPT/1.1 §7.2); RecordLastResortUse counts a delivery against its
	// lifetime and hourly caps. An offer to a requester that already has one
	// inside the hour is the same offer, not a new one: repeated lookups by
	// one account must not burn the caps.
	ReserveLastResort(accountID, deviceID []byte, now time.Time) (*PrekeyRec, error)
	RecordLastResortUse(accountID, deviceID, requester []byte, now time.Time) (lifetime, hourly int, err error)
	// ReplacePrekeys swaps the device's unreserved pool for the given
	// records in one transaction: reserved prekeys (already promised to a
	// sender) survive, everything unreserved is discarded. Uploads are
	// therefore authoritative - a re-upload clears orphans whose private
	// halves a device no longer holds.
	ReplacePrekeys(recs []*PrekeyRec) error
	ReservePrekey(accountID, deviceID []byte, now time.Time) (*PrekeyRec, error)
	PrekeyCount(accountID, deviceID []byte, now time.Time) (int, error)

	// Queue.
	QueuePut(item *QueueItem) error
	QueueFetch(accountID, deviceID []byte, max int, now time.Time) ([]*QueueItem, error)
	QueueAck(accountID, deviceID, messageID []byte) (bool, error)
	// QueueSweep deletes every expired queue entry, transfer (with its
	// chunks), prekey, and replay record (§15.2, §14.6).
	QueueSweep(now time.Time) (int, error)
	// QueueStats reports live queued entries and bytes for one device.
	QueueStats(accountID, deviceID []byte, now time.Time) (count int, bytes int64, err error)
	// DropQueueForDevice deletes every queued letter addressed to one
	// device and returns how many were discarded (SPT/1.1 §5.2).
	DropQueueForDevice(accountID, deviceID []byte) (int, error)
	// BumpEpoch records the highest manifest epoch ever accepted for an
	// account root; EpochTombstone reads it back (SPT/1.1 §5.3). The row
	// survives account deletion.
	BumpEpoch(rootSPKI []byte, epoch uint64) error
	EpochTombstone(rootSPKI []byte) (uint64, error)

	// Note-to-Self sync slot (SPT/1.1 §8): one slot per account holding at
	// most SyncGenerations generations of one opaque blob. SyncPut accepts a
	// strictly higher generation (pruning the window) or an identical
	// re-write of the current one; anything else is ErrSyncConflict.
	SyncPut(accountID []byte, generation uint64, blob []byte) (uint64, error)
	// SyncGet serves the current generation, or a specific one still inside
	// the retained window (ErrNotFound otherwise).
	SyncGet(accountID []byte, generation uint64) (uint64, []byte, error)

	// Attachment transfers (§14.5).
	TransferCreate(t *Transfer) error
	Transfer(id []byte) (*Transfer, error)
	// ChunkPut stores one chunk once (ErrExists on a second write) and
	// counts it toward the transfer.
	ChunkPut(id []byte, index uint32, data []byte) error
	Chunk(id []byte, index uint32) ([]byte, error)
	// TransferUsage is the live stored bytes owned by an account.
	TransferUsage(owner []byte, now time.Time) (int64, error)

	// Replay/deduplication: reports whether key was already seen within the
	// window, and records it.
	Seen(key []byte, window time.Duration, now time.Time) bool
	// Unsee forgets a key recorded by Seen, so a delivery that failed before
	// reaching the queue can be retried with the same signed bytes.
	Unsee(key []byte)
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
	epochs         map[string]uint64     // root hex -> highest accepted epoch
	lrUses         map[deviceKey][]lrUse // last-resort offers
	replay         map[string]time.Time
	transfers      map[string]*Transfer
	chunks         map[string][]byte            // transfer hex + ":" + index
	sync           map[string]map[uint64][]byte // account hex -> generation -> blob (SPT/1.1 §8)
	pairings       map[string]*Pairing
	push           map[deviceKey]string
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
		epochs:         map[string]uint64{},
		lrUses:         map[deviceKey][]lrUse{},
		replay:         map[string]time.Time{},
		transfers:      map[string]*Transfer{},
		chunks:         map[string][]byte{},
		pairings:       map[string]*Pairing{},
		push:           map[deviceKey]string{},
		sync:           map[string]map[uint64][]byte{},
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

// lrUse is one last-resort offer: when, and to which requesting account.
type lrUse struct {
	at        time.Time
	requester string
}

// ErrSyncConflict reports a SYNC_PUT at or below the current generation
// whose bytes differ from it (SPT/1.1 §8.2).
var ErrSyncConflict = errors.New("store: sync generation conflicts with the current one")

// ErrSyncGenerationRange reports a SYNC_PUT whose generation lies beyond
// what a conforming client writes: above SyncMaxGeneration, or more than
// SyncMaxJump above the stored highest. Without the bound one write at a
// huge generation would leave every later honest write at or below it.
var ErrSyncGenerationRange = errors.New("store: sync generation out of range")

// SyncMaxGeneration is the largest generation a slot accepts (2^32 - 1).
const SyncMaxGeneration = 1<<32 - 1

// SyncMaxJump is how far above the stored highest generation a write may
// land: the window size, so a client that fell a full window behind can
// still catch up in one write.
const SyncMaxJump = 16

// SyncGenerations is the sync-slot window: the most recent generations the
// relay retains per account (SPT/1.1 §8.4).
const SyncGenerations = 16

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

func (s *MemStore) SetManifestStatus(accountID, deviceID []byte, st DeviceStatus, manifestCOSE []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	d, ok := s.devices[deviceKey{h(accountID), h(deviceID)}]
	if !ok {
		return ErrNotFound
	}
	d.Status = st
	d.ManifestCOSE = manifestCOSE
	return nil
}

// ReserveLastResort reserves the flagged reusable last-resort prekey
// (SPT/1.1 §7.2). One-time prekeys are consumed; this one is not, so a
// concurrent sender can share it — the use_count and the hourly window
// exist to bound that reuse, and the caller enforces both caps.
func (s *MemStore) ReserveLastResort(accountID, deviceID []byte, now time.Time) (*PrekeyRec, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, p := range s.prekeys[deviceKey{h(accountID), h(deviceID)}] {
		if p.LastResort && p.ExpiresAt.After(now) {
			q := *p
			q.Reserved, q.ReservedAt = true, now
			return &q, nil
		}
	}
	return nil, ErrNotFound
}

// RecordLastResortUse counts one delivery against the flagged key: the
// lifetime counter that forces rotation at 100 (§7.4) and the hourly
// window the caller checks against the 30/hour cap.
func (s *MemStore) RecordLastResortUse(accountID, deviceID, requester []byte, now time.Time) (lifetime, hourly int, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := deviceKey{h(accountID), h(deviceID)}
	var lr *PrekeyRec
	for _, p := range s.prekeys[k] {
		if p.LastResort && p.ExpiresAt.After(now) {
			lr = p
			break
		}
	}
	if lr == nil {
		return 0, 0, ErrNotFound
	}
	cutoff := now.Add(-time.Hour)
	rk := h(requester)
	keep := make([]lrUse, 0, len(s.lrUses[k])+1)
	seen := false
	for _, u := range s.lrUses[k] {
		if u.at.After(cutoff) {
			keep = append(keep, u)
			if u.requester == rk {
				seen = true
			}
		}
	}
	if !seen {
		lr.UseCount++
		keep = append(keep, lrUse{at: now, requester: rk})
	}
	s.lrUses[k] = keep
	return lr.UseCount, len(keep), nil
}

// DropQueueForDevice deletes every queued letter addressed to one device
// and returns how many were discarded (SPT/1.1 §5.2): a revoked device's
// queue must never be delivered, and its letters are sealed to its keys.
func (s *MemStore) DropQueueForDevice(accountID, deviceID []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := deviceKey{h(accountID), h(deviceID)}
	n := len(s.queue[k])
	delete(s.queue, k)
	return n, nil
}

// BumpEpoch records the highest manifest epoch ever accepted for an
// account root (SPT/1.1 §5.3). The row survives account deletion.
func (s *MemStore) BumpEpoch(rootSPKI []byte, epoch uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := h(rootSPKI)
	if epoch > s.epochs[k] {
		s.epochs[k] = epoch
	}
	return nil
}

// EpochTombstone returns the highest epoch ever accepted for the root, 0
// when none was.
func (s *MemStore) EpochTombstone(rootSPKI []byte) (uint64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.epochs[h(rootSPKI)], nil
}

// ---------------------------------------------------------------------------
// Note-to-Self sync slot (SPT/1.1 §8)
// ---------------------------------------------------------------------------

func (s *MemStore) SyncPut(accountID []byte, generation uint64, blob []byte) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if generation < 1 {
		return 0, errors.New("store: sync generation must be at least 1")
	}
	ak := h(accountID)
	slot, ok := s.sync[ak]
	if !ok {
		slot = map[uint64][]byte{}
		s.sync[ak] = slot
	}
	var highest uint64
	for g := range slot {
		if g > highest {
			highest = g
		}
	}
	if generation > SyncMaxGeneration || (highest > 0 && generation > highest+SyncMaxJump) {
		return highest, ErrSyncGenerationRange
	}
	if highest > 0 {
		if generation < highest {
			return highest, ErrSyncConflict
		}
		if generation == highest {
			if bytes.Equal(slot[highest], blob) {
				return highest, nil
			}
			return highest, ErrSyncConflict
		}
	}
	slot[generation] = append([]byte(nil), blob...)
	// Prune beyond the retained window (§8.4): keep the SyncGenerations
	// newest.
	for len(slot) > SyncGenerations {
		lowest := uint64(0)
		for g := range slot {
			if lowest == 0 || g < lowest {
				lowest = g
			}
		}
		delete(slot, lowest)
	}
	return generation, nil
}

func (s *MemStore) SyncGet(accountID []byte, generation uint64) (uint64, []byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	slot, ok := s.sync[h(accountID)]
	if !ok || len(slot) == 0 {
		return 0, nil, ErrNotFound
	}
	var highest uint64
	for g := range slot {
		if g > highest {
			highest = g
		}
	}
	if generation == 0 || generation == highest {
		return highest, append([]byte(nil), slot[highest]...), nil
	}
	blob, ok := slot[generation]
	if !ok {
		return 0, nil, ErrNotFound
	}
	return generation, append([]byte(nil), blob...), nil
}

// ---------------------------------------------------------------------------
// Device pairing (§17.1)
// ---------------------------------------------------------------------------

func (s *MemStore) PairingPut(p *Pairing) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cp := *p
	s.pairings[h(p.Key)] = &cp
	return nil
}

func (s *MemStore) Pairing(key []byte, now time.Time) (*Pairing, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.pairings[h(key)]
	if !ok || !now.Before(p.ExpiresAt) {
		return nil, ErrNotFound
	}
	cp := *p
	return &cp, nil
}

func (s *MemStore) PairingSetRequest(key, blob []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairings[h(key)]
	if !ok || !now.Before(p.ExpiresAt) {
		return ErrNotFound
	}
	p.Request = append([]byte(nil), blob...)
	return nil
}

func (s *MemStore) PairingSetResponse(key, blob []byte, accountID []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.pairings[h(key)]
	if !ok || !now.Before(p.ExpiresAt) || h(p.AccountID) != h(accountID) {
		return ErrNotFound
	}
	p.Response = append([]byte(nil), blob...)
	return nil
}

func (s *MemStore) PairingSweep(now time.Time) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for k, p := range s.pairings {
		if !now.Before(p.ExpiresAt) {
			delete(s.pairings, k)
			n++
		}
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Push subscriptions (§20)
// ---------------------------------------------------------------------------

func (s *MemStore) PushPut(accountID, deviceID []byte, endpoint string) error {
	if endpoint == "" {
		return errors.New("store: empty push endpoint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.push[deviceKey{h(accountID), h(deviceID)}] = endpoint
	return nil
}

// DeleteAccount wipes every trace of the account from the memory store.
func (s *MemStore) DeleteAccount(accountID []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	ak := h(accountID)
	if _, ok := s.accountsByID[ak]; !ok {
		return ErrNotFound
	}
	for u, idHex := range s.accountsByUser {
		if idHex == ak {
			delete(s.accountsByUser, u)
		}
	}
	delete(s.accountsByID, ak)
	for dk, d := range s.devices {
		if h(d.AccountID) == ak {
			delete(s.devices, dk)
		}
	}
	for k, d := range s.devicesByKID {
		if h(d.AccountID) == ak {
			delete(s.devicesByKID, k)
		}
	}
	for k := range s.prekeys {
		if k.acct == ak {
			delete(s.prekeys, k)
		}
	}
	for k := range s.queue {
		if k.acct == ak {
			delete(s.queue, k)
		}
	}
	for k := range s.push {
		if k.acct == ak {
			delete(s.push, k)
		}
	}
	delete(s.sync, ak)
	for id, t := range s.transfers {
		if h(t.Owner) == ak {
			delete(s.transfers, id)
			for ck := range s.chunks {
				if strings.HasPrefix(ck, id+":") {
					delete(s.chunks, ck)
				}
			}
		}
	}
	for k, p := range s.pairings {
		if p.AccountID != nil && h(p.AccountID) == ak {
			delete(s.pairings, k)
		}
	}
	return nil
}

func (s *MemStore) PushDelete(accountID, deviceID []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.push, deviceKey{h(accountID), h(deviceID)})
	return nil
}

func (s *MemStore) PushForDevice(accountID, deviceID []byte) (string, bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	e, ok := s.push[deviceKey{h(accountID), h(deviceID)}]
	return e, ok, nil
}

// ReplacePrekeys swaps the device's unreserved pool for recs, keeping
// reserved prekeys (promised to in-flight senders) intact.
func (s *MemStore) ReplacePrekeys(recs []*PrekeyRec) error {
	if len(recs) == 0 {
		return errors.New("store: replace with no records")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	dk := deviceKey{h(recs[0].AccountID), h(recs[0].DeviceID)}
	kept := s.prekeys[dk][:0:0]
	for _, p := range s.prekeys[dk] {
		// The flagged last-resort key survives pool replacements (SPT/1.1
		// §7.3): it is neither reserved nor replaced by an upload.
		if p.Reserved || p.LastResort {
			kept = append(kept, p)
		}
	}
	for _, rec := range recs {
		cp := *rec
		kept = append(kept, &cp)
	}
	s.prekeys[dk] = kept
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
		// The flagged last-resort key is never part of the one-time pool
		// (SPT/1.1 §7.2); it is served by ReserveLastResort alone.
		if !p.Reserved && !p.LastResort && now.Before(p.ExpiresAt) {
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
	// Also expire stale replay entries, prekeys and transfers.
	for k, exp := range s.replay {
		if !now.Before(exp) {
			delete(s.replay, k)
		}
	}
	for dk, pool := range s.prekeys {
		kept := pool[:0]
		for _, p := range pool {
			if now.Before(p.ExpiresAt) {
				kept = append(kept, p)
			}
		}
		s.prekeys[dk] = kept
	}
	for id, t := range s.transfers {
		if !now.Before(t.ExpiresAt) {
			for i := uint32(0); i < t.ChunkCount; i++ {
				delete(s.chunks, fmt.Sprintf("%s:%d", id, i))
			}
			delete(s.transfers, id)
			n++
		}
	}
	return n, nil
}

func (s *MemStore) QueueStats(accountID, deviceID []byte, now time.Time) (int, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n, b := 0, int64(0)
	for _, it := range s.queue[deviceKey{h(accountID), h(deviceID)}] {
		if now.Before(it.ExpiresAt) {
			n++
			b += int64(len(it.Envelope))
		}
	}
	return n, b, nil
}

func (s *MemStore) TransferCreate(t *Transfer) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.transfers[h(t.ID)]; ok {
		return ErrExists
	}
	cp := *t
	s.transfers[h(t.ID)] = &cp
	return nil
}

func (s *MemStore) Transfer(id []byte) (*Transfer, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	t, ok := s.transfers[h(id)]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *t
	return &cp, nil
}

func (s *MemStore) ChunkPut(id []byte, index uint32, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.transfers[h(id)]
	if !ok {
		return ErrNotFound
	}
	if index >= t.ChunkCount {
		return errors.New("store: chunk index out of range")
	}
	k := fmt.Sprintf("%s:%d", h(id), index)
	if _, ok := s.chunks[k]; ok {
		return ErrExists
	}
	s.chunks[k] = append([]byte(nil), data...)
	t.Received++
	t.Bytes += int64(len(data))
	return nil
}

func (s *MemStore) Chunk(id []byte, index uint32) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.chunks[fmt.Sprintf("%s:%d", h(id), index)]
	if !ok {
		return nil, ErrNotFound
	}
	return append([]byte(nil), c...), nil
}

func (s *MemStore) TransferUsage(owner []byte, now time.Time) (int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var b int64
	for _, t := range s.transfers {
		if h(t.Owner) == h(owner) && now.Before(t.ExpiresAt) {
			b += t.Bytes
		}
	}
	return b, nil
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

func (s *MemStore) Unsee(key []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.replay, h(key))
}
