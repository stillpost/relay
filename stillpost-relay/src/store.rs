//! Durable PAMP state: a write-through SQLite store.
//!
//! The relay serves from memory and writes every mutation here first, so
//! a restart or a deploy loses nothing a client was told succeeded. At
//! startup the whole state is loaded back. What is stored is exactly
//! what the home holds in memory and nothing more (relay draft): mailbox
//! tokens and sequence counters, capability HASHES with their scope and
//! expiry, sealed envelopes with the hashes of the devices that
//! acknowledged them, single-use hop hashes, push endpoints, and the key
//! transparency log's records, pending queue and contact index. No
//! capability, account, root key or plaintext is ever written.
//!
//! Log leaves are not stored: each is recomputed from its record at
//! load, so a restarted log has the same root, and a client's remembered
//! head stays consistent with it.

use std::path::Path;
use std::sync::Mutex;

use rusqlite::{Connection, OptionalExtension, params};

/// A store failure, reported to clients as `internal`.
#[derive(Debug)]
pub struct StoreError(pub String);

impl From<rusqlite::Error> for StoreError {
    fn from(e: rusqlite::Error) -> Self {
        StoreError(e.to_string())
    }
}

pub type StoreResult<T> = Result<T, StoreError>;

/// Capability scopes as the relay draft numbers them.
pub const SCOPE_DEPOSIT: u64 = 1;
pub const SCOPE_DEVICE: u64 = 2;

pub struct StoredMailbox {
    pub token: [u8; 32],
    pub next_seq: u64,
    /// `(scope, hash, expiry)`.
    pub caps: Vec<(u64, [u8; 32], u64)>,
    /// `(seq, envelope CBOR, acked-by hashes, retention mark)`.
    pub entries: Vec<(u64, Vec<u8>, Vec<[u8; 32]>, bool)>,
}

/// Everything the relay holds, as loaded at startup.
pub struct Snapshot {
    pub mailboxes: Vec<StoredMailbox>,
    /// `(hash, expiry, used)`.
    pub hops: Vec<([u8; 32], u64, bool)>,
    /// `(token, endpoint)`.
    pub pushes: Vec<PushRow>,
    /// Record CBOR, in leaf order.
    pub kt_leaves: Vec<Vec<u8>>,
    /// `(record CBOR, merge_at)`, in commit order.
    pub kt_pending: Vec<(Vec<u8>, u64)>,
    /// `(contact token, label)`.
    pub kt_index: Vec<([u8; 32], [u8; 32])>,
}

pub struct Store {
    conn: Mutex<Connection>,
}

const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
PRAGMA synchronous = FULL;
PRAGMA foreign_keys = ON;
CREATE TABLE IF NOT EXISTS mailbox (
  token BLOB PRIMARY KEY,
  next_seq INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS cap (
  token BLOB NOT NULL REFERENCES mailbox(token) ON DELETE CASCADE,
  scope INTEGER NOT NULL,
  hash BLOB NOT NULL,
  expiry INTEGER NOT NULL,
  PRIMARY KEY (token, scope, hash)
);
CREATE TABLE IF NOT EXISTS entry (
  token BLOB NOT NULL REFERENCES mailbox(token) ON DELETE CASCADE,
  seq INTEGER NOT NULL,
  envelope BLOB NOT NULL,
  acked_by BLOB NOT NULL,
  PRIMARY KEY (token, seq)
);
CREATE TABLE IF NOT EXISTS hop (
  hash BLOB PRIMARY KEY,
  expiry INTEGER NOT NULL,
  used INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS push (
  token BLOB PRIMARY KEY,
  endpoint BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS push_sub (
  token BLOB PRIMARY KEY,
  device BLOB NOT NULL,
  endpoint TEXT NOT NULL,
  keys BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS statement (
  ord INTEGER PRIMARY KEY AUTOINCREMENT,
  kind INTEGER NOT NULL,
  signed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS hop_key (
  day INTEGER PRIMARY KEY,
  seed BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kt_leaf (
  idx INTEGER PRIMARY KEY,
  record BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS kt_pending (
  ord INTEGER PRIMARY KEY,
  record BLOB NOT NULL,
  merge_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS kt_index (
  token BLOB PRIMARY KEY,
  label BLOB NOT NULL
);
";

/// One push subscription: the wake token the home returned, the hash
/// of the device capability it was made under, the push endpoint and
/// the subscription keys (kept for sealed push; a wake-up has no body).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushRow {
    pub token: [u8; 32],
    pub device: [u8; 32],
    pub endpoint: String,
    pub keys: Vec<u8>,
}

fn arr32(b: Vec<u8>) -> StoreResult<[u8; 32]> {
    b.try_into()
        .map_err(|_| StoreError("store: a 32-byte field has the wrong size".into()))
}

fn join(hashes: &[[u8; 32]]) -> Vec<u8> {
    hashes.concat()
}

fn split(b: &[u8]) -> StoreResult<Vec<[u8; 32]>> {
    if b.len() % 32 != 0 {
        return Err(StoreError("store: acked-by is not a list of hashes".into()));
    }
    Ok(b.chunks(32)
        .map(|c| {
            let mut h = [0u8; 32];
            h.copy_from_slice(c);
            h
        })
        .collect())
}

impl Store {
    /// Opens (creating if needed) the store at `path`.
    pub fn open(path: &Path) -> StoreResult<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        // 0.8: the retention mark. Stores from 0.7 and earlier gain the
        // column with every envelope unmarked.
        let has_mark = conn
            .prepare("SELECT 1 FROM pragma_table_info('entry') WHERE name = 'marked'")?
            .exists([])?;
        if !has_mark {
            conn.execute_batch("ALTER TABLE entry ADD COLUMN marked INTEGER NOT NULL DEFAULT 0")?;
        }
        Ok(Store {
            conn: Mutex::new(conn),
        })
    }

    fn with<T>(&self, f: impl FnOnce(&mut Connection) -> StoreResult<T>) -> StoreResult<T> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| StoreError("store: lock poisoned".into()))?;
        f(&mut conn)
    }

    /// Creates a mailbox with its first device capabilities, atomically.
    pub fn create_mailbox(&self, token: &[u8; 32], devices: &[([u8; 32], u64)]) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO mailbox (token, next_seq) VALUES (?1, 0)",
                params![token.as_slice()],
            )?;
            for (hash, expiry) in devices {
                tx.execute(
                    "INSERT OR REPLACE INTO cap (token, scope, hash, expiry) VALUES (?1, ?2, ?3, ?4)",
                    params![token.as_slice(), SCOPE_DEVICE as i64, hash.as_slice(), *expiry as i64],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn put_cap(
        &self,
        token: &[u8; 32],
        scope: u64,
        hash: &[u8; 32],
        expiry: u64,
    ) -> StoreResult<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO cap (token, scope, hash, expiry) VALUES (?1, ?2, ?3, ?4)",
                params![
                    token.as_slice(),
                    scope as i64,
                    hash.as_slice(),
                    expiry as i64
                ],
            )?;
            Ok(())
        })
    }

    /// Removes a capability hash from the given mailboxes.
    pub fn del_cap(&self, tokens: &[[u8; 32]], hash: &[u8; 32]) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            for token in tokens {
                tx.execute(
                    "DELETE FROM cap WHERE token = ?1 AND hash = ?2",
                    params![token.as_slice(), hash.as_slice()],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Stores a deposited envelope and advances the mailbox counter.
    pub fn put_entry(&self, token: &[u8; 32], seq: u64, envelope: &[u8]) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT INTO entry (token, seq, envelope, acked_by) VALUES (?1, ?2, ?3, x'')",
                params![token.as_slice(), seq as i64, envelope],
            )?;
            tx.execute(
                "UPDATE mailbox SET next_seq = ?2 WHERE token = ?1",
                params![token.as_slice(), seq as i64],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Records acknowledgements and deletes envelopes every bound device
    /// has acknowledged, atomically. `acks` is `(seq, acked-by)` for the
    /// entries that remain; `gone` the sequence numbers deleted.
    pub fn ack(
        &self,
        token: &[u8; 32],
        acks: &[(u64, Vec<[u8; 32]>)],
        gone: &[u64],
    ) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            for (seq, by) in acks {
                tx.execute(
                    "UPDATE entry SET acked_by = ?3 WHERE token = ?1 AND seq = ?2",
                    params![token.as_slice(), *seq as i64, join(by)],
                )?;
            }
            for seq in gone {
                tx.execute(
                    "DELETE FROM entry WHERE token = ?1 AND seq = ?2",
                    params![token.as_slice(), *seq as i64],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn delete_mailbox(&self, token: &[u8; 32]) -> StoreResult<()> {
        self.with(|c| {
            c.execute(
                "DELETE FROM mailbox WHERE token = ?1",
                params![token.as_slice()],
            )?;
            Ok(())
        })
    }

    pub fn put_hop(&self, hash: &[u8; 32], expiry: u64, used: bool) -> StoreResult<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO hop (hash, expiry, used) VALUES (?1, ?2, ?3)",
                params![hash.as_slice(), expiry as i64, used as i64],
            )?;
            Ok(())
        })
    }

    /// Stores a push subscription under its wake token, replacing any
    /// earlier subscriptions in `replaced` in the same transaction. (The
    /// pre-0.7 `push` table, which held one shared all-zero token, is
    /// left unread.)
    pub fn put_push(&self, sub: &PushRow, replaced: &[[u8; 32]]) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            for token in replaced {
                tx.execute(
                    "DELETE FROM push_sub WHERE token = ?1",
                    params![token.as_slice()],
                )?;
            }
            tx.execute(
                "INSERT OR REPLACE INTO push_sub (token, device, endpoint, keys) VALUES (?1, ?2, ?3, ?4)",
                params![
                    sub.token.as_slice(),
                    sub.device.as_slice(),
                    sub.endpoint,
                    sub.keys
                ],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// The retention sweep (relay draft, "ack": "or at its retention
    /// limit"): deletes every entry marked at the previous sweep, marks
    /// the rest, and records the sweep time, in one transaction. An
    /// envelope therefore lives between one and two retention periods,
    /// and the home keeps a single bit per envelope, never a timestamp.
    pub fn sweep(&self, now: u64) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute("DELETE FROM entry WHERE marked = 1", [])?;
            tx.execute("UPDATE entry SET marked = 1", [])?;
            tx.execute(
                "INSERT OR REPLACE INTO meta (key, value) VALUES ('last_sweep', ?1)",
                params![now as i64],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Stores the onion channel key seed for a day and deletes seeds
    /// older than `keep_from` (onion draft, "Choosing hops": rotate
    /// daily, keep the previous key one more day).
    pub fn put_hop_key(&self, day: u64, seed: &[u8], keep_from: u64) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            tx.execute(
                "INSERT OR REPLACE INTO hop_key (day, seed) VALUES (?1, ?2)",
                params![day as i64, seed],
            )?;
            tx.execute(
                "DELETE FROM hop_key WHERE day < ?1",
                params![keep_from as i64],
            )?;
            tx.commit()?;
            Ok(())
        })
    }

    /// Every stored channel key seed, `(day, seed)`.
    pub fn hop_keys(&self) -> StoreResult<Vec<(u64, Vec<u8>)>> {
        self.with(|c| {
            let mut stmt = c.prepare("SELECT day, seed FROM hop_key ORDER BY day")?;
            let rows = stmt.query_map([], |r| {
                Ok((r.get::<_, i64>(0)? as u64, r.get::<_, Vec<u8>>(1)?))
            })?;
            rows.collect::<Result<_, _>>().map_err(Into::into)
        })
    }

    /// Deletes onion capability hashes past their expiry.
    pub fn del_hops(&self, hashes: &[[u8; 32]]) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            for h in hashes {
                tx.execute("DELETE FROM hop WHERE hash = ?1", params![h.as_slice()])?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// The last sweep time, if any sweep has run.
    pub fn last_sweep(&self) -> StoreResult<Option<u64>> {
        self.with(|c| {
            let v: Option<i64> = c
                .query_row("SELECT value FROM meta WHERE key = 'last_sweep'", [], |r| {
                    r.get(0)
                })
                .optional()?;
            Ok(v.map(|v| v as u64))
        })
    }

    /// Appends a signed statement (1 canary, 2 seizure disclosure).
    pub fn put_statement(&self, kind: u64, signed: &[u8]) -> StoreResult<u64> {
        self.with(|c| {
            c.execute(
                "INSERT INTO statement (kind, signed) VALUES (?1, ?2)",
                params![kind as i64, signed],
            )?;
            Ok(c.last_insert_rowid() as u64)
        })
    }

    /// Signed statements after `ord`, as `(ord, kind, signed)`.
    pub fn statements_after(&self, ord: u64) -> StoreResult<Vec<(u64, u64, Vec<u8>)>> {
        self.with(|c| {
            let mut stmt =
                c.prepare("SELECT ord, kind, signed FROM statement WHERE ord > ?1 ORDER BY ord")?;
            let rows = stmt.query_map(params![ord as i64], |r| {
                Ok((
                    r.get::<_, i64>(0)? as u64,
                    r.get::<_, i64>(1)? as u64,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            })?;
            rows.collect::<Result<_, _>>().map_err(Into::into)
        })
    }

    /// Deletes push subscriptions (gone at the push service, or their
    /// device capability revoked).
    pub fn del_push(&self, tokens: &[[u8; 32]]) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            for token in tokens {
                tx.execute(
                    "DELETE FROM push_sub WHERE token = ?1",
                    params![token.as_slice()],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    /// Appends merged log leaves (their records) and replaces the
    /// pending queue, atomically, so a crash never leaves a record both
    /// merged and pending.
    pub fn kt_merge(
        &self,
        first_index: u64,
        leaves: &[Vec<u8>],
        pending: &[(Vec<u8>, u64)],
    ) -> StoreResult<()> {
        self.with(|c| {
            let tx = c.transaction()?;
            for (i, record) in leaves.iter().enumerate() {
                tx.execute(
                    "INSERT INTO kt_leaf (idx, record) VALUES (?1, ?2)",
                    params![(first_index + i as u64) as i64, record],
                )?;
            }
            tx.execute("DELETE FROM kt_pending", [])?;
            for (ord, (record, merge_at)) in pending.iter().enumerate() {
                tx.execute(
                    "INSERT INTO kt_pending (ord, record, merge_at) VALUES (?1, ?2, ?3)",
                    params![ord as i64, record, *merge_at as i64],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
    }

    pub fn kt_index(&self, token: &[u8; 32], label: &[u8; 32]) -> StoreResult<()> {
        self.with(|c| {
            c.execute(
                "INSERT OR REPLACE INTO kt_index (token, label) VALUES (?1, ?2)",
                params![token.as_slice(), label.as_slice()],
            )?;
            Ok(())
        })
    }

    /// Reads everything back.
    pub fn load(&self) -> StoreResult<Snapshot> {
        self.with(|c| {
            let mut mailboxes = Vec::new();
            {
                let mut stmt = c.prepare("SELECT token, next_seq FROM mailbox")?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
                for row in rows {
                    let (token, next_seq) = row?;
                    mailboxes.push(StoredMailbox {
                        token: arr32(token)?,
                        next_seq: next_seq as u64,
                        caps: Vec::new(),
                        entries: Vec::new(),
                    });
                }
            }
            for mb in mailboxes.iter_mut() {
                let mut stmt = c.prepare("SELECT scope, hash, expiry FROM cap WHERE token = ?1")?;
                let rows = stmt.query_map(params![mb.token.as_slice()], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?;
                for row in rows {
                    let (scope, hash, expiry) = row?;
                    mb.caps.push((scope as u64, arr32(hash)?, expiry as u64));
                }
                let mut stmt = c.prepare(
                    "SELECT seq, envelope, acked_by, marked FROM entry WHERE token = ?1 ORDER BY seq",
                )?;
                let rows = stmt.query_map(params![mb.token.as_slice()], |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, Vec<u8>>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })?;
                for row in rows {
                    let (seq, env, by, marked) = row?;
                    mb.entries.push((seq as u64, env, split(&by)?, marked != 0));
                }
            }
            let mut hops = Vec::new();
            {
                let mut stmt = c.prepare("SELECT hash, expiry, used FROM hop")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, i64>(1)?,
                        r.get::<_, i64>(2)?,
                    ))
                })?;
                for row in rows {
                    let (hash, expiry, used) = row?;
                    hops.push((arr32(hash)?, expiry as u64, used != 0));
                }
            }
            let mut pushes = Vec::new();
            {
                let mut stmt = c.prepare("SELECT token, device, endpoint, keys FROM push_sub")?;
                let rows = stmt.query_map([], |r| {
                    Ok((
                        r.get::<_, Vec<u8>>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ))
                })?;
                for row in rows {
                    let (token, device, endpoint, keys) = row?;
                    pushes.push(PushRow {
                        token: arr32(token)?,
                        device: arr32(device)?,
                        endpoint,
                        keys,
                    });
                }
            }
            let mut kt_leaves = Vec::new();
            {
                let mut stmt = c.prepare("SELECT idx, record FROM kt_leaf ORDER BY idx")?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?)))?;
                for (expected, row) in rows.enumerate() {
                    let (idx, record) = row?;
                    if idx as usize != expected {
                        return Err(StoreError("store: the log has a gap".into()));
                    }
                    kt_leaves.push(record);
                }
            }
            let mut kt_pending = Vec::new();
            {
                let mut stmt = c.prepare("SELECT record, merge_at FROM kt_pending ORDER BY ord")?;
                let rows =
                    stmt.query_map([], |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, i64>(1)?)))?;
                for row in rows {
                    let (record, merge_at) = row?;
                    kt_pending.push((record, merge_at as u64));
                }
            }
            let mut kt_index = Vec::new();
            {
                let mut stmt = c.prepare("SELECT token, label FROM kt_index")?;
                let rows = stmt.query_map([], |r| {
                    Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?;
                for row in rows {
                    let (token, label) = row?;
                    kt_index.push((arr32(token)?, arr32(label)?));
                }
            }
            Ok(Snapshot {
                mailboxes,
                hops,
                pushes,
                kt_leaves,
                kt_pending,
                kt_index,
            })
        })
    }

    /// The number of stored mailboxes (diagnostics and tests).
    pub fn mailbox_count(&self) -> StoreResult<u64> {
        self.with(|c| {
            let n: Option<i64> = c
                .query_row("SELECT COUNT(*) FROM mailbox", [], |r| r.get(0))
                .optional()?;
            Ok(n.unwrap_or(0) as u64)
        })
    }
}
