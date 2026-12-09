package store

// Durable Store on SQLite (pure Go, no cgo). Suited to a single-node relay;
// the schema keeps to portable SQL so a PostgreSQL implementation of the
// same interface can follow (product plan §6.4).
//
// Deletion is meant to be real (§15.2): secure_delete overwrites freed
// pages, so an expired queue payload or attachment chunk is not left behind
// in the database file. Backups remain the operator's responsibility and
// must honour the same window.

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"time"

	_ "modernc.org/sqlite"
)

const sqliteSchema = `
CREATE TABLE IF NOT EXISTS accounts (
	id BLOB PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	root_spki BLOB NOT NULL,
	manifest BLOB NOT NULL,
	manifest_epoch INTEGER NOT NULL,
	created INTEGER NOT NULL,
	profile BLOB,
	profile_seq INTEGER NOT NULL DEFAULT 0,
	avatar BLOB
);
CREATE TABLE IF NOT EXISTS devices (
	account BLOB NOT NULL,
	device BLOB NOT NULL,
	signing_spki BLOB NOT NULL,
	encryption_spki BLOB NOT NULL,
	kid BLOB NOT NULL UNIQUE,
	status INTEGER NOT NULL,
	added INTEGER NOT NULL,
	manifest BLOB,
	PRIMARY KEY (account, device)
);
CREATE TABLE IF NOT EXISTS prekeys (
	account BLOB NOT NULL,
	device BLOB NOT NULL,
	prekey_id BLOB NOT NULL,
	spki BLOB NOT NULL,
	created INTEGER NOT NULL,
	expires INTEGER NOT NULL,
	reserved INTEGER NOT NULL DEFAULT 0,
	reserved_at INTEGER NOT NULL DEFAULT 0,
	last_resort INTEGER NOT NULL DEFAULT 0,
	use_count INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (account, device, prekey_id)
);
CREATE INDEX IF NOT EXISTS prekeys_free ON prekeys (account, device, reserved, expires);
-- SPT/1.1 §5.3: the highest manifest epoch ever accepted for an account
-- root, kept when the account is deleted so a re-registration cannot
-- resurrect revoked devices with a stale manifest.
CREATE TABLE IF NOT EXISTS epochs (
	root_spki BLOB PRIMARY KEY,
	max_epoch INTEGER NOT NULL
);
-- SPT/1.1 §7.2: last-resort deliveries, for the per-target hourly cap.
CREATE TABLE IF NOT EXISTS last_resort_uses (
	account BLOB NOT NULL,
	device BLOB NOT NULL,
	ts INTEGER NOT NULL,
	requester BLOB
);
CREATE INDEX IF NOT EXISTS last_resort_window ON last_resort_uses (account, device, ts);
CREATE TABLE IF NOT EXISTS queue (
	seq INTEGER PRIMARY KEY AUTOINCREMENT,
	account BLOB NOT NULL,
	device BLOB NOT NULL,
	message_id BLOB NOT NULL,
	sender BLOB,
	envelope BLOB NOT NULL,
	queued INTEGER NOT NULL,
	expires INTEGER NOT NULL,
	UNIQUE (account, device, message_id)
);
CREATE INDEX IF NOT EXISTS queue_expiry ON queue (expires);
CREATE TABLE IF NOT EXISTS replay (k BLOB PRIMARY KEY, expires INTEGER NOT NULL);
-- SPT/1.1 §8: the Note-to-Self sync slot, at most SyncGenerations
-- generations of one opaque blob per account.
CREATE TABLE IF NOT EXISTS sync_slots (
	account BLOB NOT NULL,
	generation INTEGER NOT NULL,
	blob BLOB NOT NULL,
	PRIMARY KEY (account, generation)
);
CREATE TABLE IF NOT EXISTS pairings (
	key BLOB PRIMARY KEY,
	account BLOB NOT NULL,
	beacon BLOB NOT NULL,
	request BLOB,
	response BLOB,
	expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS push_subs (
	account BLOB NOT NULL,
	device BLOB NOT NULL,
	endpoint TEXT NOT NULL,
	created INTEGER NOT NULL,
	PRIMARY KEY (account, device)
);
CREATE TABLE IF NOT EXISTS transfers (
	id BLOB PRIMARY KEY,
	owner BLOB NOT NULL,
	chunk_count INTEGER NOT NULL,
	received INTEGER NOT NULL DEFAULT 0,
	bytes INTEGER NOT NULL DEFAULT 0,
	created INTEGER NOT NULL,
	expires INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS chunks (
	transfer BLOB NOT NULL,
	idx INTEGER NOT NULL,
	data BLOB NOT NULL,
	PRIMARY KEY (transfer, idx)
);
`

// SQLiteStore is the durable Store implementation.
type SQLiteStore struct{ db *sql.DB }

// OpenSQLite opens (creating if needed) the store at path.
func OpenSQLite(path string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", "file:"+path+"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=secure_delete(on)&_pragma=foreign_keys(on)&_pragma=synchronous(full)")
	if err != nil {
		return nil, err
	}
	// One connection serialises writers; every multi-step operation below is
	// a single statement or a transaction, so atomicity holds.
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(sqliteSchema); err != nil {
		db.Close()
		return nil, fmt.Errorf("store: schema: %w", err)
	}
	// Additive columns on stores created before SPT/1.1: the flagged
	// last-resort prekey and its reuse counter. The schema's CREATE TABLE
	// IF NOT EXISTS covers the new tables; these ALTERs cover old ones.
	for _, stmt := range []string{
		`ALTER TABLE prekeys ADD COLUMN last_resort INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE prekeys ADD COLUMN use_count INTEGER NOT NULL DEFAULT 0`,
		`ALTER TABLE last_resort_uses ADD COLUMN requester BLOB`,
	} {
		if _, err := db.Exec(stmt); err != nil && !contains(err.Error(), "duplicate column") {
			db.Close()
			return nil, fmt.Errorf("store: migrate: %w", err)
		}
	}
	return &SQLiteStore{db: db}, nil
}

func (s *SQLiteStore) Close() error { return s.db.Close() }

func ns(t time.Time) int64     { return t.UnixNano() }
func fromNS(v int64) time.Time { return time.Unix(0, v).UTC() }

func notFound(err error) error {
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNotFound
	}
	return err
}

func isConstraint(err error) bool {
	return err != nil && (contains(err.Error(), "UNIQUE constraint") || contains(err.Error(), "PRIMARY KEY"))
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func (s *SQLiteStore) CreateAccount(a *Account, first *Device) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`INSERT INTO accounts (id, username, root_spki, manifest, manifest_epoch, created) VALUES (?,?,?,?,?,?)`,
		a.ID, a.Username, a.RootSPKI, a.ManifestCOSE, a.ManifestEpoch, ns(a.CreatedAt)); err != nil {
		if isConstraint(err) {
			return ErrExists
		}
		return err
	}
	if first != nil {
		if err := putDevice(tx, first); err != nil {
			return err
		}
	}
	return tx.Commit()
}

const accountCols = `id, username, root_spki, manifest, manifest_epoch, created, profile, profile_seq, avatar`

func scanAccount(row interface{ Scan(...any) error }) (*Account, error) {
	a := &Account{}
	var created int64
	if err := row.Scan(&a.ID, &a.Username, &a.RootSPKI, &a.ManifestCOSE, &a.ManifestEpoch, &created, &a.ProfileCOSE, &a.ProfileSeq, &a.Avatar); err != nil {
		return nil, notFound(err)
	}
	a.CreatedAt = fromNS(created)
	return a, nil
}

func (s *SQLiteStore) AccountByID(id []byte) (*Account, error) {
	return scanAccount(s.db.QueryRow(`SELECT `+accountCols+` FROM accounts WHERE id = ?`, id))
}

func (s *SQLiteStore) AccountByUsername(username string) (*Account, error) {
	return scanAccount(s.db.QueryRow(`SELECT `+accountCols+` FROM accounts WHERE username = ?`, username))
}

type execer interface {
	Exec(string, ...any) (sql.Result, error)
}

func putDevice(x execer, d *Device) error {
	_, err := x.Exec(`INSERT INTO devices (account, device, signing_spki, encryption_spki, kid, status, added, manifest) VALUES (?,?,?,?,?,?,?,?)
		ON CONFLICT (account, device) DO UPDATE SET signing_spki = excluded.signing_spki, encryption_spki = excluded.encryption_spki,
		kid = excluded.kid, status = excluded.status, manifest = excluded.manifest`,
		d.AccountID, d.DeviceID, d.SigningSPKI, d.EncryptionSPKI, d.SigningKID, uint64(d.Status), ns(d.AddedAt), d.ManifestCOSE)
	if isConstraint(err) {
		return ErrExists
	}
	return err
}

func (s *SQLiteStore) PutDevice(d *Device) error { return putDevice(s.db, d) }

func scanDevice(row interface{ Scan(...any) error }) (*Device, error) {
	d := &Device{}
	var st uint64
	var added int64
	if err := row.Scan(&d.AccountID, &d.DeviceID, &d.SigningSPKI, &d.EncryptionSPKI, &d.SigningKID, &st, &added, &d.ManifestCOSE); err != nil {
		return nil, notFound(err)
	}
	d.Status = DeviceStatus(st)
	d.AddedAt = fromNS(added)
	return d, nil
}

const deviceCols = `account, device, signing_spki, encryption_spki, kid, status, added, manifest`

func (s *SQLiteStore) Device(accountID, deviceID []byte) (*Device, error) {
	return scanDevice(s.db.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE account = ? AND device = ?`, accountID, deviceID))
}

func (s *SQLiteStore) DeviceByKey(kid []byte) (*Device, error) {
	return scanDevice(s.db.QueryRow(`SELECT `+deviceCols+` FROM devices WHERE kid = ?`, kid))
}

func (s *SQLiteStore) Devices(accountID []byte) ([]*Device, error) {
	rows, err := s.db.Query(`SELECT `+deviceCols+` FROM devices WHERE account = ? ORDER BY added`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) UpdateManifest(accountID []byte, manifestCOSE []byte, epoch uint64) error {
	res, err := s.db.Exec(`UPDATE accounts SET manifest = ?, manifest_epoch = ? WHERE id = ? AND manifest_epoch <= ?`, manifestCOSE, epoch, accountID, epoch)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.AccountByID(accountID); err != nil {
			return err
		}
		return errors.New("store: manifest epoch must not regress")
	}
	return nil
}

func (s *SQLiteStore) SetProfile(accountID, profileCOSE []byte, seq uint64, avatar []byte, keepAvatar bool) error {
	q := `UPDATE accounts SET profile = ?, profile_seq = ?, avatar = ? WHERE id = ? AND profile_seq < ?`
	args := []any{profileCOSE, seq, avatar, accountID, seq}
	if keepAvatar {
		q = `UPDATE accounts SET profile = ?, profile_seq = ? WHERE id = ? AND profile_seq < ?`
		args = []any{profileCOSE, seq, accountID, seq}
	}
	res, err := s.db.Exec(q, args...)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		if _, err := s.AccountByID(accountID); err != nil {
			return err
		}
		return ErrStale
	}
	return nil
}

func (s *SQLiteStore) SetManifestStatus(accountID, deviceID []byte, st DeviceStatus, manifestCOSE []byte) error {
	_, err := s.db.Exec(`UPDATE devices SET status = ?, manifest = ? WHERE account = ? AND device = ?`,
		st, manifestCOSE, accountID, deviceID)
	return err
}

func (s *SQLiteStore) SetDeviceStatus(accountID, deviceID []byte, st DeviceStatus) error {
	res, err := s.db.Exec(`UPDATE devices SET status = ? WHERE account = ? AND device = ?`, uint64(st), accountID, deviceID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// ReplacePrekeys swaps the device's unreserved pool for recs in one
// transaction. Reserved prekeys survive: a sender that already reserved
// one is mid-flight and its letter must stay openable.
func (s *SQLiteStore) ReplacePrekeys(recs []*PrekeyRec) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if len(recs) > 0 {
		if _, err := tx.Exec(`DELETE FROM prekeys WHERE account = ? AND device = ? AND reserved = 0 AND last_resort = 0`, recs[0].AccountID, recs[0].DeviceID); err != nil {
			return err
		}
	}
	for _, rec := range recs {
		if rec.LastResort {
			// SPT/1.1 §7.4: at most one last-resort prekey per device is
			// held; a newly uploaded flagged record replaces the previous
			// one outright (the device keeps the old private half only for
			// its letters' retention window).
			if _, err := tx.Exec(`DELETE FROM prekeys WHERE account = ? AND device = ? AND last_resort = 1 AND prekey_id != ?`,
				rec.AccountID, rec.DeviceID, rec.PrekeyID); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(`INSERT INTO prekeys (account, device, prekey_id, spki, created, expires, last_resort) VALUES (?,?,?,?,?,?,?)
			ON CONFLICT(account, device, prekey_id) DO UPDATE SET expires = excluded.expires WHERE excluded.last_resort = 1 OR last_resort = 0`,
			rec.AccountID, rec.DeviceID, rec.PrekeyID, rec.SPKI, ns(rec.CreatedAt), ns(rec.ExpiresAt), b2i(rec.LastResort)); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteAccount wipes every trace of the account in one transaction:
// directory entry, devices, prekeys, queued letters, push endpoints,
// profile and avatar, pairing beacons, and owned attachment transfers
// with their chunks. The username becomes free for the next registrant.
func (s *SQLiteStore) DeleteAccount(accountID []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM accounts WHERE id = ?`, accountID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	for _, stmt := range []string{
		`DELETE FROM devices WHERE account = ?`,
		`DELETE FROM prekeys WHERE account = ?`,
		`DELETE FROM queue WHERE account = ?`,
		`DELETE FROM push_subs WHERE account = ?`,
		`DELETE FROM pairings WHERE account = ?`,
		`DELETE FROM sync_slots WHERE account = ?`,
	} {
		if _, err := tx.Exec(stmt, accountID); err != nil {
			return err
		}
	}
	rows, err := tx.Query(`SELECT id FROM transfers WHERE owner = ?`, accountID)
	if err != nil {
		return err
	}
	var ids [][]byte
	for rows.Next() {
		var id []byte
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return err
		}
		ids = append(ids, id)
	}
	rows.Close()
	for _, id := range ids {
		if _, err := tx.Exec(`DELETE FROM chunks WHERE transfer = ?`, id); err != nil {
			return err
		}
		if _, err := tx.Exec(`DELETE FROM transfers WHERE id = ?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) AddPrekey(rec *PrekeyRec) error {
	if len(rec.PrekeyID) != 16 {
		return errors.New("store: prekey id must be 16 octets")
	}
	_, err := s.db.Exec(`INSERT INTO prekeys (account, device, prekey_id, spki, created, expires, last_resort) VALUES (?,?,?,?,?,?,?)`,
		rec.AccountID, rec.DeviceID, rec.PrekeyID, rec.SPKI, ns(rec.CreatedAt), ns(rec.ExpiresAt), b2i(rec.LastResort))
	if isConstraint(err) {
		return ErrExists
	}
	return err
}

// ReservePrekey reserves one free prekey in a single statement, so
// concurrent senders can never receive the same one (§13.1).
func (s *SQLiteStore) ReservePrekey(accountID, deviceID []byte, now time.Time) (*PrekeyRec, error) {
	p := &PrekeyRec{Reserved: true, ReservedAt: now}
	var created, expires int64
	err := s.db.QueryRow(`UPDATE prekeys SET reserved = 1, reserved_at = ?
		WHERE rowid = (SELECT rowid FROM prekeys WHERE account = ? AND device = ? AND reserved = 0 AND last_resort = 0 AND expires > ? ORDER BY created LIMIT 1)
		RETURNING account, device, prekey_id, spki, created, expires`,
		ns(now), accountID, deviceID, ns(now)).Scan(&p.AccountID, &p.DeviceID, &p.PrekeyID, &p.SPKI, &created, &expires)
	if err != nil {
		return nil, notFound(err)
	}
	p.CreatedAt, p.ExpiresAt = fromNS(created), fromNS(expires)
	return p, nil
}

func (s *SQLiteStore) PrekeyCount(accountID, deviceID []byte, now time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(`SELECT COUNT(*) FROM prekeys WHERE account = ? AND device = ? AND reserved = 0 AND last_resort = 0 AND expires > ?`, accountID, deviceID, ns(now)).Scan(&n)
	return n, err
}

// QueuePut is idempotent per (recipient device, message ID): a redelivery
// replaces the entry but keeps its queue position.
func (s *SQLiteStore) QueuePut(it *QueueItem) error {
	_, err := s.db.Exec(`INSERT INTO queue (account, device, message_id, sender, envelope, queued, expires) VALUES (?,?,?,?,?,?,?)
		ON CONFLICT (account, device, message_id) DO UPDATE SET envelope = excluded.envelope, expires = excluded.expires`,
		it.RecipientAccountID, it.RecipientDeviceID, it.MessageID, it.SenderAccountID, it.Envelope, ns(it.QueuedAt), ns(it.ExpiresAt))
	return err
}

func (s *SQLiteStore) QueueFetch(accountID, deviceID []byte, max int, now time.Time) ([]*QueueItem, error) {
	if max <= 0 || max > 100 {
		max = 100
	}
	rows, err := s.db.Query(`SELECT message_id, sender, envelope, queued, expires FROM queue
		WHERE account = ? AND device = ? AND expires > ? ORDER BY seq LIMIT ?`, accountID, deviceID, ns(now), max)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*QueueItem
	for rows.Next() {
		it := &QueueItem{RecipientAccountID: accountID, RecipientDeviceID: deviceID}
		var q, e int64
		if err := rows.Scan(&it.MessageID, &it.SenderAccountID, &it.Envelope, &q, &e); err != nil {
			return nil, err
		}
		it.QueuedAt, it.ExpiresAt = fromNS(q), fromNS(e)
		out = append(out, it)
	}
	return out, rows.Err()
}

func (s *SQLiteStore) QueueAck(accountID, deviceID, messageID []byte) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM queue WHERE account = ? AND device = ? AND message_id = ?`, accountID, deviceID, messageID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *SQLiteStore) QueueSweep(now time.Time) (int, error) {
	t := ns(now)
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	res, err := tx.Exec(`DELETE FROM queue WHERE expires <= ?`, t)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	if _, err := tx.Exec(`DELETE FROM chunks WHERE transfer IN (SELECT id FROM transfers WHERE expires <= ?)`, t); err != nil {
		return 0, err
	}
	res, err = tx.Exec(`DELETE FROM transfers WHERE expires <= ?`, t)
	if err != nil {
		return 0, err
	}
	m, _ := res.RowsAffected()
	for _, q := range []string{
		`DELETE FROM replay WHERE expires <= ?`,
		`DELETE FROM prekeys WHERE expires <= ?`,
	} {
		if _, err := tx.Exec(q, t); err != nil {
			return 0, err
		}
	}
	return int(n + m), tx.Commit()
}

func (s *SQLiteStore) QueueStats(accountID, deviceID []byte, now time.Time) (int, int64, error) {
	var n int
	var b sql.NullInt64
	err := s.db.QueryRow(`SELECT COUNT(*), SUM(LENGTH(envelope)) FROM queue WHERE account = ? AND device = ? AND expires > ?`, accountID, deviceID, ns(now)).Scan(&n, &b)
	return n, b.Int64, err
}

// Seen records key and reports whether it was already live, atomically.
func (s *SQLiteStore) Seen(key []byte, window time.Duration, now time.Time) bool {
	t := ns(now)
	// Insert, or revive an expired record; a live record leaves no rows
	// changed, which is the "seen" case.
	res, err := s.db.Exec(`INSERT INTO replay (k, expires) VALUES (?, ?)
		ON CONFLICT (k) DO UPDATE SET expires = excluded.expires WHERE replay.expires <= ?`, key, ns(now.Add(window)), t)
	if err != nil {
		return true // fail closed: treat as a replay
	}
	n, _ := res.RowsAffected()
	return n == 0
}

// ---------------------------------------------------------------------------
// Device pairing (§17.1)
// ---------------------------------------------------------------------------

func (s *SQLiteStore) PairingPut(p *Pairing) error {
	_, err := s.db.Exec(`INSERT INTO pairings (key, account, beacon, request, response, expires) VALUES (?,?,?,?,?,?)
		ON CONFLICT (key) DO UPDATE SET account = excluded.account, beacon = excluded.beacon,
		request = NULL, response = NULL, expires = excluded.expires`,
		p.Key, p.AccountID, p.Beacon, p.Request, p.Response, ns(p.ExpiresAt))
	return err
}

func (s *SQLiteStore) Pairing(key []byte, now time.Time) (*Pairing, error) {
	p := &Pairing{}
	var exp int64
	err := s.db.QueryRow(`SELECT key, account, beacon, request, response, expires FROM pairings WHERE key = ? AND expires > ?`, key, ns(now)).
		Scan(&p.Key, &p.AccountID, &p.Beacon, &p.Request, &p.Response, &exp)
	if err != nil {
		return nil, notFound(err)
	}
	p.ExpiresAt = fromNS(exp)
	return p, nil
}

func (s *SQLiteStore) PairingSetRequest(key, blob []byte, now time.Time) error {
	res, err := s.db.Exec(`UPDATE pairings SET request = ? WHERE key = ? AND expires > ?`, blob, key, ns(now))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) PairingSetResponse(key, blob []byte, accountID []byte, now time.Time) error {
	res, err := s.db.Exec(`UPDATE pairings SET response = ? WHERE key = ? AND account = ? AND expires > ?`, blob, key, accountID, ns(now))
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *SQLiteStore) PairingSweep(now time.Time) (int, error) {
	res, err := s.db.Exec(`DELETE FROM pairings WHERE expires <= ?`, ns(now))
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// ---------------------------------------------------------------------------
// Push subscriptions (§20)
// ---------------------------------------------------------------------------

func (s *SQLiteStore) PushPut(accountID, deviceID []byte, endpoint string) error {
	if endpoint == "" {
		return errors.New("store: empty push endpoint")
	}
	_, err := s.db.Exec(`INSERT INTO push_subs (account, device, endpoint, created) VALUES (?,?,?,?)
		ON CONFLICT (account, device) DO UPDATE SET endpoint = excluded.endpoint`, accountID, deviceID, endpoint, ns(time.Now().UTC()))
	return err
}

func (s *SQLiteStore) PushDelete(accountID, deviceID []byte) error {
	_, err := s.db.Exec(`DELETE FROM push_subs WHERE account = ? AND device = ?`, accountID, deviceID)
	return err
}

func (s *SQLiteStore) PushForDevice(accountID, deviceID []byte) (string, bool, error) {
	var endpoint string
	err := s.db.QueryRow(`SELECT endpoint FROM push_subs WHERE account = ? AND device = ?`, accountID, deviceID).Scan(&endpoint)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return endpoint, true, nil
}

func (s *SQLiteStore) TransferCreate(t *Transfer) error {
	_, err := s.db.Exec(`INSERT INTO transfers (id, owner, chunk_count, created, expires) VALUES (?,?,?,?,?)`,
		t.ID, t.Owner, t.ChunkCount, ns(t.CreatedAt), ns(t.ExpiresAt))
	if isConstraint(err) {
		return ErrExists
	}
	return err
}

func (s *SQLiteStore) Transfer(id []byte) (*Transfer, error) {
	t := &Transfer{}
	var c, e int64
	err := s.db.QueryRow(`SELECT id, owner, chunk_count, received, bytes, created, expires FROM transfers WHERE id = ?`, id).
		Scan(&t.ID, &t.Owner, &t.ChunkCount, &t.Received, &t.Bytes, &c, &e)
	if err != nil {
		return nil, notFound(err)
	}
	t.CreatedAt, t.ExpiresAt = fromNS(c), fromNS(e)
	return t, nil
}

func (s *SQLiteStore) ChunkPut(id []byte, index uint32, data []byte) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var count uint32
	if err := tx.QueryRow(`SELECT chunk_count FROM transfers WHERE id = ?`, id).Scan(&count); err != nil {
		return notFound(err)
	}
	if index >= count {
		return errors.New("store: chunk index out of range")
	}
	if _, err := tx.Exec(`INSERT INTO chunks (transfer, idx, data) VALUES (?,?,?)`, id, index, data); err != nil {
		if isConstraint(err) {
			return ErrExists
		}
		return err
	}
	if _, err := tx.Exec(`UPDATE transfers SET received = received + 1, bytes = bytes + ? WHERE id = ?`, len(data), id); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLiteStore) Chunk(id []byte, index uint32) ([]byte, error) {
	var b []byte
	err := s.db.QueryRow(`SELECT data FROM chunks WHERE transfer = ? AND idx = ?`, id, index).Scan(&b)
	return b, notFound(err)
}

func (s *SQLiteStore) TransferUsage(owner []byte, now time.Time) (int64, error) {
	var b sql.NullInt64
	err := s.db.QueryRow(`SELECT SUM(bytes) FROM transfers WHERE owner = ? AND expires > ?`, owner, ns(now)).Scan(&b)
	return b.Int64, err
}

var _ Store = (*SQLiteStore)(nil)
var _ Store = (*MemStore)(nil)

func (s *SQLiteStore) Unsee(key []byte) {
	_, _ = s.db.Exec(`DELETE FROM replay WHERE k = ?`, key)
}

func b2i(b bool) int64 {
	if b {
		return 1
	}
	return 0
}

// ReserveLastResort reserves the device's flagged reusable last-resort
// prekey (SPT/1.1 §7.2). One-time prekeys are consumed; this one is not,
// so a concurrent sender can share it — the use_count and the hourly
// window exist to bound that reuse, and the caller enforces both caps
// before calling.
func (s *SQLiteStore) ReserveLastResort(accountID, deviceID []byte, now time.Time) (*PrekeyRec, error) {
	p := &PrekeyRec{Reserved: true, ReservedAt: now, LastResort: true}
	var created, expires int64
	var uses int
	err := s.db.QueryRow(`SELECT prekey_id, spki, created, expires, use_count FROM prekeys
		WHERE account = ? AND device = ? AND last_resort = 1 AND expires > ?`,
		accountID, deviceID, ns(now)).Scan(&p.PrekeyID, &p.SPKI, &created, &expires, &uses)
	if err != nil {
		return nil, notFound(err)
	}
	p.CreatedAt, p.ExpiresAt, p.UseCount = fromNS(created), fromNS(expires), uses
	return p, nil
}

// RecordLastResortUse counts one delivery against the flagged key: the
// lifetime counter that forces rotation at 100 (§7.4) and the hourly
// window the caller checks against the 30/hour cap.
func (s *SQLiteStore) RecordLastResortUse(accountID, deviceID, requester []byte, now time.Time) (lifetime int, hourly int, err error) {
	tx, err := s.db.Begin()
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback()
	// The same requester asking again inside the hour is the same offer.
	var already int
	if err = tx.QueryRow(`SELECT COUNT(*) FROM last_resort_uses WHERE account = ? AND device = ? AND requester = ? AND ts > ?`,
		accountID, deviceID, requester, ns(now.Add(-time.Hour))).Scan(&already); err != nil {
		return 0, 0, err
	}
	if already == 0 {
		if _, err = tx.Exec(`UPDATE prekeys SET use_count = use_count + 1
			WHERE account = ? AND device = ? AND last_resort = 1`, accountID, deviceID); err != nil {
			return 0, 0, err
		}
		if _, err = tx.Exec(`INSERT INTO last_resort_uses (account, device, ts, requester) VALUES (?,?,?,?)`, accountID, deviceID, ns(now), requester); err != nil {
			return 0, 0, err
		}
	}
	// The table only feeds the one-hour window below; the lifetime count
	// lives on the prekey row's use_count. Prune rows older than the
	// window so it cannot grow without bound.
	if _, err = tx.Exec(`DELETE FROM last_resort_uses WHERE ts < ?`, ns(now.Add(-time.Hour))); err != nil {
		return 0, 0, err
	}
	if err = tx.QueryRow(`SELECT use_count FROM prekeys WHERE account = ? AND device = ? AND last_resort = 1`, accountID, deviceID).Scan(&lifetime); err != nil {
		return 0, 0, err
	}
	err = tx.QueryRow(`SELECT COUNT(*) FROM last_resort_uses WHERE account = ? AND device = ? AND ts > ?`,
		accountID, deviceID, ns(now.Add(-time.Hour))).Scan(&hourly)
	if err != nil {
		return 0, 0, err
	}
	return lifetime, hourly, tx.Commit()
}

// DropQueueForDevice deletes every queued letter addressed to one device
// and returns how many were discarded (SPT/1.1 §5.2): a revoked device's
// queue must never be delivered, and its letters are sealed to its keys.
func (s *SQLiteStore) DropQueueForDevice(accountID, deviceID []byte) (int, error) {
	res, err := s.db.Exec(`DELETE FROM queue WHERE account = ? AND device = ?`, accountID, deviceID)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// BumpEpoch records the highest manifest epoch ever accepted for an
// account root (SPT/1.1 §5.3). The row survives account deletion.
func (s *SQLiteStore) BumpEpoch(rootSPKI []byte, epoch uint64) error {
	_, err := s.db.Exec(`INSERT INTO epochs (root_spki, max_epoch) VALUES (?,?)
		ON CONFLICT(root_spki) DO UPDATE SET max_epoch = MAX(max_epoch, excluded.max_epoch)`,
		rootSPKI, epoch)
	return err
}

// EpochTombstone returns the highest epoch ever accepted for the root, 0
// when none was.
func (s *SQLiteStore) EpochTombstone(rootSPKI []byte) (uint64, error) {
	var e uint64
	err := s.db.QueryRow(`SELECT max_epoch FROM epochs WHERE root_spki = ?`, rootSPKI).Scan(&e)
	if err == sql.ErrNoRows {
		return 0, nil
	}
	return e, err
}

// ---------------------------------------------------------------------------
// Note-to-Self sync slot (SPT/1.1 §8)
// ---------------------------------------------------------------------------

func (s *SQLiteStore) SyncPut(accountID []byte, generation uint64, blob []byte) (uint64, error) {
	if generation < 1 {
		return 0, errors.New("store: sync generation must be at least 1")
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var highest uint64
	err = tx.QueryRow(`SELECT COALESCE(MAX(generation), 0) FROM sync_slots WHERE account = ?`, accountID).Scan(&highest)
	if err != nil {
		return 0, err
	}
	if generation > SyncMaxGeneration || (highest > 0 && generation > highest+SyncMaxJump) {
		return highest, ErrSyncGenerationRange
	}
	if highest > 0 {
		if generation < highest {
			return highest, ErrSyncConflict
		}
		if generation == highest {
			var current []byte
			if err := tx.QueryRow(`SELECT blob FROM sync_slots WHERE account = ? AND generation = ?`, accountID, generation).Scan(&current); err != nil {
				return 0, err
			}
			if bytes.Equal(current, blob) {
				return highest, nil
			}
			return highest, ErrSyncConflict
		}
	}
	if _, err := tx.Exec(`INSERT INTO sync_slots (account, generation, blob) VALUES (?, ?, ?)`, accountID, generation, blob); err != nil {
		return 0, err
	}
	// Prune beyond the retained window (§8.4): keep the SyncGenerations
	// newest.
	if _, err := tx.Exec(`DELETE FROM sync_slots WHERE account = ? AND generation NOT IN (
		SELECT generation FROM sync_slots WHERE account = ? ORDER BY generation DESC LIMIT ?)`,
		accountID, accountID, SyncGenerations); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return generation, nil
}

func (s *SQLiteStore) SyncGet(accountID []byte, generation uint64) (uint64, []byte, error) {
	var target uint64
	if generation == 0 {
		if err := s.db.QueryRow(`SELECT COALESCE(MAX(generation), 0) FROM sync_slots WHERE account = ?`, accountID).Scan(&target); err != nil {
			return 0, nil, err
		}
		if target == 0 {
			return 0, nil, ErrNotFound
		}
	} else {
		target = generation
	}
	var blob []byte
	err := s.db.QueryRow(`SELECT generation, blob FROM sync_slots WHERE account = ? AND generation = ?`, accountID, target).Scan(&target, &blob)
	if err == sql.ErrNoRows {
		return 0, nil, ErrNotFound
	}
	if err != nil {
		return 0, nil, err
	}
	return target, blob, nil
}
