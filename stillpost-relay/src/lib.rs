//! Reference relay for the Private Asynchronous Messaging Protocol.
//!
//! This slice implements the HTTPS binding of the relay draft: mailbox
//! creation and capability registration (capability-issue, scopes 1, 2
//! and the single-use hop form), deposit with signed time-bucketed
//! acknowledgements, fetch, per-device ack, mailbox-delete and
//! push-subscribe over deterministic CBOR. `prekey-count` is reserved
//! and answers `not_found`. The locator operations front an in-process
//! key transparency log (see the `locator` module). `onion-forward`
//! (op 12) is not implemented yet, though its single-use hop hashes can
//! be registered.
//!
//! Everything outside `/pamp` is forwarded to the legacy SPT/1 and SPT/1.1
//! relay at `--legacy-upstream`, including `/v1/control`, `/v1/stream` and
//! the descriptor. That keeps older clients on the same origin; the PAMP
//! routes always win.
//!
//! `/v1/stream` is a WebSocket. The relay completes the handshake with the
//! legacy relay for the client, then copies bytes both ways without reading
//! them, so SPT/1 and SPT/1.1 clients keep their live delivery. The
//! upstream may be `http://`, `ws://`, `https://` or `wss://`; a private CA
//! for a development relay goes in `STILLPOST_LEGACY_CA` (PEM file).
//!
//! The relay serves from memory. With a store (`Relay::with_store`,
//! `PAMP_STORE` in the binary) every mutation is written to SQLite
//! first, so a restart loses nothing; without one, state is memory
//! only. The home holds capability hashes, mailbox tokens, sealed
//! envelopes and the transparency log. It never holds an account, a
//! root key, a capability or plaintext.

pub mod locator;
pub mod onion;
pub mod push;
pub mod store;

use std::collections::HashMap;
use std::sync::Mutex;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get as axum_get, post};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::crypto::{RootPublicKey, RootSecretKey, root_keygen, root_sign};
use pamp::{DepositAck, DepositRequest, Envelope, FetchRequest, RelayError};
use sha2::{Digest, Sha512};
use std::time::{SystemTime, UNIX_EPOCH};

/// The binding's frame ceiling: a 1 MiB envelope plus 4 KiB (https
/// draft, the capabilities block).
const MAX_FRAME: usize = 1_052_672;
const FETCH_CAP: usize = 100;

/// The home's signing key. The relay signs every deposit acknowledgement
/// with it; clients fetch the public key from `/pamp/v1/home-key`, pin it
/// and verify every ack. The key material is the composite ML-DSA-87 plus
/// Ed448 suite of the core document.
pub struct HomeKey {
    sk: RootSecretKey,
    /// Canonical public key encoding, served verbatim at `/pamp/v1/home-key`.
    pk: Vec<u8>,
    /// SHA-512 of `pk`, cut to 32 bytes; goes into every signed ack.
    id: [u8; 32],
}

impl HomeKey {
    /// Generates an ephemeral key. Fine for development; production sets
    /// `PAMP_HOME_KEY` so the key survives a restart.
    pub fn generate() -> Self {
        let (sk, pk) = root_keygen().expect("home keygen");
        Self::new(sk, pk)
    }

    /// Derives the key from a 153-byte seed: 57 Ed448, 32 ML-DSA, 64 ML-KEM.
    pub fn from_seed(seed: &[u8]) -> Result<Self, String> {
        let sk = RootSecretKey::from_seed(seed).map_err(|e| e.to_string())?;
        let pk = sk.public();
        Ok(Self::new(sk, pk))
    }

    fn new(sk: RootSecretKey, pk: RootPublicKey) -> Self {
        let pk = pk.to_bytes();
        let digest = Sha512::digest(&pk);
        let mut id = [0u8; 32];
        id.copy_from_slice(&digest[..32]);
        Self { sk, pk, id }
    }
}

/// One stored envelope.
#[derive(Clone)]
pub struct Entry {
    pub seq: u64,
    pub envelope: Envelope,
    /// Hashes of the device capabilities that have acknowledged it
    /// (relay draft, "ack": the envelope is deleted once every bound
    /// device capability has acknowledged).
    pub acked_by: Vec<[u8; 32]>,
    /// Marked at the last retention sweep; the next sweep deletes it.
    pub marked: bool,
}

/// One mailbox. The home stores capability HASHES, never capabilities:
/// "the home stores only that hash, bound to the mailbox token, the
/// scope and the expiry" (relay draft, "capability-issue").
#[derive(Default)]
pub struct Mailbox {
    pub next_seq: u64,
    pub entries: Vec<Entry>,
    /// Device capability hashes bound to this mailbox (scope 2), with
    /// expiry in unix seconds (0 = none).
    pub devices: HashMap<[u8; 32], u64>,
    /// Deposit capability hashes valid for this mailbox (scope 1).
    pub deposits: HashMap<[u8; 32], u64>,
}

/// The relay state. Everything is memory-resident.
pub struct Relay {
    mailboxes: Mutex<HashMap<[u8; 32], Mailbox>>,
    /// Push subscriptions by wake token (https draft, "Push wake-up").
    pushes: push::Subscriptions,
    /// Admits `http` and non-public addresses for every outbound
    /// request: push endpoints and onion next hops (development only).
    insecure_outbound: bool,
    /// Onion channel keys by unix day (onion draft, "Choosing hops").
    hop_keys: Mutex<std::collections::BTreeMap<u64, std::sync::Arc<pamp::crypto::KemSecretKey>>>,
    /// This home's public base URL, for its hop record.
    public_url: Option<String>,
    /// Per-source request counts in the current minute, for
    /// `onion-forward` and hop-form `capability-issue` (onion draft: "a
    /// hop MUST rate-limit by source address").
    limiter: Mutex<(u64, HashMap<String, u32>)>,
    /// Requests per source per minute for those two operations.
    rate_per_minute: u32,
    /// A header carrying the client address set by a trusted proxy
    /// (`Fly-Client-IP` on Fly); without it, the TCP peer address.
    client_ip_header: Option<String>,
    /// Single-use onion capability hashes (scope 3): (expiry, used).
    /// onion-forward is not implemented; the registry is.
    hops: Mutex<HashMap<[u8; 32], (u64, bool)>>,
    /// Base URL of the legacy SPT relay. `None` disables the fallback.
    legacy: Option<String>,
    home: HomeKey,
    /// The operator's canary key, public half only (PAMP_CANARY_KEY):
    /// when set, canaries must be signed by it, offline, and this home
    /// cannot sign one itself.
    canary_pk: Option<pamp::crypto::RootPublicKey>,
    /// The key transparency log this home fronts.
    kt: Mutex<locator::LocatorLog>,
    /// Write-through persistence; `None` keeps everything in memory.
    store: Option<std::sync::Arc<store::Store>>,
    /// Signed canaries and seizure disclosures (relay draft, "Canary
    /// and seizure disclosure").
    statements: Mutex<Statements>,
    /// The retention period in seconds: an undelivered envelope lives
    /// between one and two periods (relay draft, "ack").
    retention: u64,
    /// Unix seconds of the last retention sweep.
    last_sweep: Mutex<u64>,
    /// How often the maintenance task runs.
    maintenance: std::time::Duration,
}

/// The statements a home has signed, as served.
#[derive(Default)]
struct Statements {
    /// The highest store row applied (statements signed by the operator
    /// command land in the store and are picked up by the server).
    applied: u64,
    /// The latest canary, encoded.
    canary: Option<Vec<u8>>,
    /// Every seizure disclosure, encoded, oldest first.
    disclosures: Vec<Vec<u8>>,
}

/// The default retention period: 7 days, so an envelope nobody fetches
/// is gone within 14.
pub const DEFAULT_RETENTION_SECS: u64 = 7 * 24 * 3600;

impl Relay {
    pub fn new() -> Self {
        Self::default()
    }

    /// Serves the legacy SPT/1 and SPT/1.1 relay from this upstream.
    pub fn with_legacy(mut self, upstream: impl Into<String>) -> Self {
        self.legacy = Some(upstream.into().trim_end_matches('/').to_string());
        self
    }

    /// Sets the home signing key from a 153-byte seed. Without it the relay
    /// generates an ephemeral key at startup.
    pub fn with_home_key(mut self, seed: &[u8]) -> Result<Self, String> {
        self.home = HomeKey::from_seed(seed)?;
        Ok(self)
    }

    /// Admits `http` push endpoints and non-public addresses. For local
    /// development and tests: a deployed home leaves this off, or a
    /// client could aim its wake-ups at the home's own network.
    pub fn with_insecure_push(mut self) -> Self {
        self.insecure_outbound = true;
        self
    }

    /// The same switch under its general name: `http` and non-public
    /// addresses for push endpoints and onion next hops alike.
    pub fn with_insecure_outbound(self) -> Self {
        self.with_insecure_push()
    }

    /// This home's public base URL, which its signed hop record names
    /// (onion draft, "Choosing hops"). Without it no hop record is
    /// served; `onion-forward` works either way.
    pub fn with_public_url(mut self, url: impl Into<String>) -> Self {
        self.public_url = Some(url.into().trim_end_matches('/').to_string());
        self
    }

    /// Requests per source address per minute for `onion-forward` and
    /// hop-form `capability-issue` (default 60).
    /// Verifies canaries against the operator's key instead of this
    /// home's (pinned for -01): the key stays off the server, so a
    /// seizure cannot produce a fresh canary.
    pub fn with_canary_key(mut self, pk: pamp::crypto::RootPublicKey) -> Self {
        self.canary_pk = Some(pk);
        self
    }

    /// The key canaries must verify under: the operator's when set,
    /// else this home's.
    pub fn canary_key(&self) -> Option<&pamp::crypto::RootPublicKey> {
        self.canary_pk.as_ref()
    }

    /// Takes an already-signed canary (from `canary-sign` on the
    /// operator's machine), verifies it under the canary key and the
    /// chain against the last one, and stores it. Returns its chain mark.
    pub fn accept_signed_canary(&self, raw: &[u8]) -> Result<(u64, [u8; 32]), String> {
        let signed = pamp::SignedStatement::decode(raw).map_err(|e| e.to_string())?;
        if !matches!(signed.statement, pamp::Statement::Canary { .. }) {
            return Err("not a canary".into());
        }
        let pk = self
            .canary_key()
            .ok_or_else(|| "PAMP_CANARY_KEY is not set".to_string())?;
        signed
            .verify(pk)
            .map_err(|e| format!("the canary does not verify under the canary key: {e}"))?;
        let last = self.latest_canary().and_then(|c| c.canary_mark());
        signed.canary_follows(last).map_err(|e| e.to_string())?;
        let mark = signed
            .canary_mark()
            .ok_or_else(|| "a chained canary has a sequence".to_string())?;
        let store = self
            .store
            .as_ref()
            .ok_or_else(|| "PAMP_STORE is required".to_string())?;
        store.put_statement(1, raw).map_err(|e| e.0.to_string())?;
        self.apply_statements().map_err(|f| f.detail)?;
        Ok(mark)
    }

    pub fn with_rate_limit(mut self, per_minute: u32) -> Self {
        self.rate_per_minute = per_minute.max(1);
        self
    }

    /// Reads the client address from this header, set by a trusted
    /// proxy in front of the home (`fly-client-ip` on Fly). Never set it
    /// for a home that is reachable directly: the header is then the
    /// client's to forge.
    pub fn with_client_ip_header(mut self, name: impl Into<String>) -> Self {
        self.client_ip_header = Some(name.into().to_ascii_lowercase());
        self
    }

    /// Sets the log's merge delay in seconds (locator draft, "Merge
    /// delay"; default 24 hours). Zero merges at publish, which tests
    /// and single-operator development use.
    pub fn with_merge_delay(self, seconds: u64) -> Self {
        if let Ok(mut kt) = self.kt.lock() {
            kt.set_merge_delay(seconds);
        }
        self
    }

    /// Opens the SQLite store at `path` (creating it if needed), loads
    /// every mailbox, capability hash, envelope, hop hash, push endpoint
    /// and the transparency log back into memory, and writes through to
    /// it from now on.
    pub fn with_store(mut self, path: impl AsRef<std::path::Path>) -> Result<Self, String> {
        let store = std::sync::Arc::new(store::Store::open(path.as_ref()).map_err(|e| e.0)?);
        let snap = store.load().map_err(|e| e.0)?;
        {
            let mut boxes = self.mailboxes.lock().map_err(|_| "store lock")?;
            for mb in snap.mailboxes {
                let mut mailbox = Mailbox {
                    next_seq: mb.next_seq,
                    ..Mailbox::default()
                };
                for (scope, hash, expiry) in mb.caps {
                    match scope {
                        store::SCOPE_DEPOSIT => mailbox.deposits.insert(hash, expiry),
                        store::SCOPE_DEVICE => mailbox.devices.insert(hash, expiry),
                        other => return Err(format!("store: unknown scope {other}")),
                    };
                }
                for (seq, env, acked_by, marked) in mb.entries {
                    let value = decode(&env).map_err(|e| format!("store: envelope: {e}"))?;
                    let envelope = Envelope::from_value(&value)
                        .map_err(|e| format!("store: envelope: {e}"))?;
                    mailbox.entries.push(Entry {
                        seq,
                        envelope,
                        acked_by,
                        marked,
                    });
                }
                boxes.insert(mb.token, mailbox);
            }
        }
        {
            let mut hops = self.hops.lock().map_err(|_| "store lock")?;
            for (hash, expiry, used) in snap.hops {
                hops.insert(hash, (expiry, used));
            }
        }
        {
            let mut pushes = self.pushes.lock().map_err(|_| "store lock")?;
            for row in snap.pushes {
                pushes.insert(row.token, row);
            }
        }
        self.kt
            .lock()
            .map_err(|_| "store lock")?
            .restore(
                store.clone(),
                &snap.kt_leaves,
                &snap.kt_pending,
                &snap.kt_index,
            )
            .map_err(|e| format!("store: log: {e:?}"))?;
        {
            let mut keys = self.hop_keys.lock().map_err(|_| "store lock")?;
            for (day, seed) in store.hop_keys().map_err(|e| e.0)? {
                let key = pamp::crypto::KemSecretKey::from_seed(&seed)
                    .map_err(|e| format!("store: hop key: {e}"))?;
                keys.insert(day, std::sync::Arc::new(key));
            }
        }
        if let Some(at) = store.last_sweep().map_err(|e| e.0)? {
            *self.last_sweep.lock().map_err(|_| "store lock")? = at;
        }
        self.store = Some(store);
        self.apply_statements().map_err(|f| f.detail)?;
        Ok(self)
    }

    /// Sets the retention period in seconds (an undelivered envelope is
    /// deleted after between one and two periods).
    pub fn with_retention(mut self, seconds: u64) -> Self {
        self.retention = seconds.max(1);
        self
    }

    /// Sets how often the maintenance task (retention sweep, statements
    /// signed by the operator command) runs. Default one minute.
    pub fn with_maintenance_interval(mut self, every: std::time::Duration) -> Self {
        self.maintenance = every;
        self
    }

    /// Signs a statement with the home key, stores it and applies it:
    /// a canary becomes the one served, a seizure disclosure burns the
    /// mailboxes it names (relay draft, "Canary and seizure
    /// disclosure"). The operator runs this; a server that signs
    /// canaries on its own would keep signing under compulsion, which
    /// is exactly what a canary must not do.
    pub fn publish_statement(&self, statement: pamp::Statement) -> Result<Vec<u8>, String> {
        if self.canary_pk.is_some() && matches!(statement, pamp::Statement::Canary { .. }) {
            return Err(
                "this home's canary is signed by the operator's key: use canary-sign and canary-submit"
                    .into(),
            );
        }
        let kind = match statement {
            pamp::Statement::Canary { .. } => 1,
            pamp::Statement::Seizure { .. } => 2,
        };
        let signed = pamp::SignedStatement::sign(statement, &self.home.sk)
            .and_then(|s| s.encode())
            .map_err(|e| e.to_string())?;
        match &self.store {
            Some(store) => {
                store.put_statement(kind, &signed).map_err(|e| e.0)?;
                self.apply_statements().map_err(|f| f.detail)?;
            }
            None => {
                self.apply_one(kind, &signed).map_err(|f| f.detail)?;
            }
        }
        Ok(signed)
    }

    /// The latest signed canary, if one is applied: the operator command
    /// chains the next one onto it, and `canary-age` reads its bucket.
    pub fn latest_canary(&self) -> Option<pamp::SignedStatement> {
        let statements = self.statements.lock().ok()?;
        let raw = statements.canary.as_ref()?;
        pamp::SignedStatement::decode(raw).ok()
    }

    /// The latest canary's time bucket, if one is applied: for
    /// `stillpost-relay canary-age`, which reminds the operator and
    /// never signs (a canary signed without a person at the controls
    /// means nothing).
    pub fn canary_bucket(&self) -> Option<u64> {
        let statements = self.statements.lock().ok()?;
        let raw = statements.canary.as_ref()?;
        let signed = pamp::SignedStatement::decode(raw).ok()?;
        match signed.statement {
            pamp::Statement::Canary { bucket, .. } => Some(bucket),
            _ => None,
        }
    }

    /// Applies statements the store holds past the last one applied.
    fn apply_statements(&self) -> Result<(), Failure> {
        let Some(store) = &self.store else {
            return Ok(());
        };
        let applied = self
            .statements
            .lock()
            .map_err(|_| Failure::internal("store lock"))?
            .applied;
        let fresh = store
            .statements_after(applied)
            .map_err(|e| Failure::internal(e.0))?;
        for (ord, kind, signed) in fresh {
            self.apply_one(kind, &signed)?;
            self.statements
                .lock()
                .map_err(|_| Failure::internal("store lock"))?
                .applied = ord;
        }
        Ok(())
    }

    fn apply_one(&self, kind: u64, signed: &[u8]) -> Result<(), Failure> {
        let parsed =
            pamp::SignedStatement::decode(signed).map_err(|e| Failure::internal(e.to_string()))?;
        // A canary must verify under the canary key (the operator's when
        // set), a disclosure under this home's key.
        let home_pk = || {
            pamp::crypto::RootPublicKey::from_bytes(&self.home.pk)
                .map_err(|e| Failure::internal(e.to_string()))
        };
        let key = match parsed.statement {
            pamp::Statement::Canary { .. } => match &self.canary_pk {
                Some(pk) => pk.clone(),
                None => home_pk()?,
            },
            pamp::Statement::Seizure { .. } => home_pk()?,
        };
        parsed
            .verify(&key)
            .map_err(|e| Failure::internal(format!("a stored statement does not verify: {e}")))?;
        if let pamp::Statement::Seizure { tokens, .. } = &parsed.statement {
            let mut boxes = self
                .mailboxes
                .lock()
                .map_err(|_| Failure::internal("store lock"))?;
            for token in tokens {
                if boxes.contains_key(token) {
                    persist(self, |st| st.delete_mailbox(token))?;
                    boxes.remove(token);
                }
            }
        }
        let mut st = self
            .statements
            .lock()
            .map_err(|_| Failure::internal("store lock"))?;
        match kind {
            1 => st.canary = Some(signed.to_vec()),
            _ => st.disclosures.push(signed.to_vec()),
        }
        Ok(())
    }

    /// One maintenance pass: statements signed by the operator command,
    /// then the retention sweep when a period has passed.
    fn maintain(&self) -> Result<(), Failure> {
        self.apply_statements()?;
        // Daily channel key rotation, and onion capability hashes past
        // their expiry dropped (the hop keeps them "until the capability
        // expires", onion draft, "Peeling").
        onion::current_key(self).map_err(Failure::internal)?;
        {
            let now = now_secs();
            let mut hops = self
                .hops
                .lock()
                .map_err(|_| Failure::internal("store lock"))?;
            let expired: Vec<[u8; 32]> = hops
                .iter()
                .filter(|(_, (exp, _))| !live(*exp, now))
                .map(|(h, _)| *h)
                .collect();
            if !expired.is_empty() {
                persist(self, |st| st.del_hops(&expired))?;
                for h in &expired {
                    hops.remove(h);
                }
            }
        }
        let now = now_secs();
        let mut last = self
            .last_sweep
            .lock()
            .map_err(|_| Failure::internal("store lock"))?;
        if now.saturating_sub(*last) < self.retention {
            return Ok(());
        }
        let mut boxes = self
            .mailboxes
            .lock()
            .map_err(|_| Failure::internal("store lock"))?;
        persist(self, |st| st.sweep(now))?;
        for mailbox in boxes.values_mut() {
            mailbox.entries.retain(|e| !e.marked);
            for e in mailbox.entries.iter_mut() {
                e.marked = true;
            }
        }
        *last = now;
        Ok(())
    }

    /// Builds the HTTP router. PAMP paths go to this crate; every other
    /// path goes to the legacy relay.
    pub fn router(self) -> Router {
        let relay = std::sync::Arc::new(self);
        // The maintenance task holds a weak reference, so a dropped
        // router stops it.
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let weak = std::sync::Arc::downgrade(&relay);
            let every = relay.maintenance;
            rt.spawn(async move {
                let mut tick = tokio::time::interval(every);
                tick.tick().await;
                loop {
                    tick.tick().await;
                    let Some(relay) = weak.upgrade() else { break };
                    let _ = tokio::task::spawn_blocking(move || relay.maintain()).await;
                }
            });
        }
        Router::new()
            .route("/pamp/v1/{op}", post(handle))
            .route("/pamp/v1/home-key", axum_get(home_key))
            .route("/pamp/v1/home-custody", axum_get(home_custody))
            .route("/pamp/v1/canary", axum_get(canary))
            .route("/pamp/v1/disclosures", axum_get(disclosures))
            .route("/pamp/v1/hop-record", axum_get(hop_record))
            .fallback(legacy)
            .with_state(relay)
    }
}

impl Default for Relay {
    fn default() -> Self {
        Self {
            mailboxes: Mutex::new(HashMap::new()),
            pushes: std::sync::Arc::new(Mutex::new(HashMap::new())),
            insecure_outbound: false,
            hop_keys: Mutex::new(std::collections::BTreeMap::new()),
            public_url: None,
            limiter: Mutex::new((0, HashMap::new())),
            rate_per_minute: 60,
            client_ip_header: None,
            hops: Mutex::new(HashMap::new()),
            legacy: None,
            home: HomeKey::generate(),
            kt: Mutex::new(locator::LocatorLog::default()),
            store: None,
            canary_pk: None,
            statements: Mutex::new(Statements::default()),
            retention: DEFAULT_RETENTION_SECS,
            last_sweep: Mutex::new(now_secs()),
            maintenance: std::time::Duration::from_secs(60),
        }
    }
}

#[derive(Debug)]
struct Failure {
    status: StatusCode,
    code: u64,
    title: &'static str,
    detail: String,
}

impl Failure {
    fn new(status: StatusCode, code: u64, title: &'static str, detail: impl Into<String>) -> Self {
        Failure {
            status,
            code,
            title,
            detail: detail.into(),
        }
    }

    fn invalid(detail: impl Into<String>) -> Self {
        Failure::new(
            StatusCode::BAD_REQUEST,
            ERR_CAPABILITY_INVALID,
            "capability_invalid",
            detail,
        )
    }

    fn too_large() -> Self {
        Failure::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            ERR_TOO_LARGE,
            "too_large",
            "frame exceeds the binding ceiling of 1052672 bytes",
        )
    }

    fn internal(detail: impl Into<String>) -> Self {
        Failure::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            ERR_INTERNAL,
            "internal",
            detail,
        )
    }
}

const ERR_CAPABILITY_MISSING: u64 = 1;
const ERR_CAPABILITY_INVALID: u64 = 2;
const ERR_TOO_LARGE: u64 = 3;
const ERR_SIZE_MISMATCH: u64 = 4;
const ERR_PROOF_INVALID: u64 = 7;
const ERR_VERSION_STALE: u64 = 8;
const ERR_RATE_LIMITED: u64 = 6;
const ERR_NOT_FOUND: u64 = 9;
const ERR_INTERNAL: u64 = 10;
const ERR_UNSUPPORTED_MEDIA_TYPE: u64 = 12;

fn problem(f: Failure) -> Response {
    let limited = f.status == StatusCode::TOO_MANY_REQUESTS;
    let body = RelayError {
        code: f.code,
        title: f.title.to_string(),
        detail: f.detail,
    };
    let mut response = cbor_response(f.status, body.to_value());
    if limited {
        // https draft, "Errors": a 429 carries Retry-After; the window
        // resets on the next minute.
        let wait = 60 - now_secs() % 60;
        if let Ok(v) = axum::http::HeaderValue::from_str(&wait.to_string()) {
            response.headers_mut().insert(header::RETRY_AFTER, v);
        }
    }
    response
}

fn cbor_response(status: StatusCode, value: Value) -> Response {
    let body = encode(&value).unwrap_or_default();
    (
        status,
        [
            (header::CONTENT_TYPE, "application/cbor"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response()
}

async fn handle(
    State(relay): State<std::sync::Arc<Relay>>,
    axum::extract::Path(op): axum::extract::Path<String>,
    request: axum::extract::Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let headers = parts.headers;
    let source = source_of(&relay, &headers, &parts.extensions);
    let body = match axum::body::to_bytes(body, MAX_FRAME + 1).await {
        Ok(b) => b,
        Err(_) => return problem(Failure::too_large()),
    };
    if op == "onion-forward" {
        return onion_forward(relay, &source, &headers, body).await;
    }
    match dispatch(&relay, &op, &headers, &body, &source) {
        Ok(value) => cbor_response(StatusCode::OK, value),
        Err(f) => problem(f),
    }
}

/// The address a request came from: the trusted proxy header when one
/// is configured, else the TCP peer, else one shared bucket.
fn source_of(relay: &Relay, headers: &HeaderMap, ext: &axum::http::Extensions) -> String {
    if let Some(name) = &relay.client_ip_header {
        if let Some(v) = headers.get(name.as_str()).and_then(|v| v.to_str().ok()) {
            return v.trim().to_string();
        }
    }
    ext.get::<axum::extract::ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.ip().to_string())
        .unwrap_or_else(|| "unknown".into())
}

/// Counts one request from `source`; refuses past the per-minute limit
/// with `rate_limited` (relay error 6, HTTP 429 with Retry-After).
fn rate_check(relay: &Relay, source: &str) -> Result<(), Failure> {
    let minute = now_secs() / 60;
    let mut lim = relay
        .limiter
        .lock()
        .map_err(|_| Failure::internal("limiter lock"))?;
    if lim.0 != minute {
        *lim = (minute, HashMap::new());
    }
    let n = lim.1.entry(source.to_string()).or_insert(0);
    *n += 1;
    if *n > relay.rate_per_minute {
        return Err(Failure::new(
            StatusCode::TOO_MANY_REQUESTS,
            ERR_RATE_LIMITED,
            "rate_limited",
            "too many requests from this address",
        ));
    }
    Ok(())
}

/// onion-forward (onion draft, "Peeling"; relay operation 12): the
/// answer is an empty map, given before the layer is peeled, whatever
/// the layer holds. Only the media type, the size and the rate limit
/// are refused up front: none of them depends on the layer's content.
async fn onion_forward(
    relay: std::sync::Arc<Relay>,
    source: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Response {
    if !is_cbor(headers) {
        return problem(Failure::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ERR_UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/cbor",
        ));
    }
    if body.len() > MAX_FRAME {
        return problem(Failure::too_large());
    }
    if let Err(f) = rate_check(&relay, source) {
        return problem(f);
    }
    tokio::task::spawn_blocking(move || onion::process(&relay, &body));
    cbor_response(StatusCode::OK, Value::Map(Vec::new()))
}

/// The signed hop record (onion draft, "Choosing hops"; path pinned for
/// -01 in the onion module).
async fn hop_record(State(relay): State<std::sync::Arc<Relay>>) -> Response {
    let rec = tokio::task::spawn_blocking(move || onion::hop_record(&relay)).await;
    match rec {
        Ok(Ok(Some(bytes))) => {
            ([(header::CONTENT_TYPE, "application/cbor")], bytes).into_response()
        }
        Ok(Ok(None)) => problem(Failure::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "not_found",
            "this home has no public URL and forwards no onions by record",
        )),
        Ok(Err(e)) => problem(Failure::internal(e)),
        Err(e) => problem(Failure::internal(e.to_string())),
    }
}

/// Serves the home's canonical public key. Clients pin it and verify every
/// deposit acknowledgement against it.
async fn home_key(State(relay): State<std::sync::Arc<Relay>>) -> Response {
    (
        [(header::CONTENT_TYPE, "application/octet-stream")],
        relay.home.pk.clone(),
    )
        .into_response()
}

/// The latest signed canary, deterministic CBOR (`signed-statement`).
/// The relay draft says the home "publishes the signed statement" but
/// names no path; this one is pinned for -01. No canary yet is
/// `not_found`, which a client treats as a late canary.
async fn canary(State(relay): State<std::sync::Arc<Relay>>) -> Response {
    let latest = relay.statements.lock().ok().and_then(|s| s.canary.clone());
    match latest {
        Some(bytes) => ([(header::CONTENT_TYPE, "application/cbor")], bytes).into_response(),
        None => problem(Failure::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "not_found",
            "this home has published no canary",
        )),
    }
}

/// Every seizure disclosure this home has signed, as a CBOR array of
/// `signed-statement` (empty when there are none). Path pinned for -01.
async fn disclosures(State(relay): State<std::sync::Arc<Relay>>) -> Response {
    let items: Vec<Value> = relay
        .statements
        .lock()
        .map(|s| {
            s.disclosures
                .iter()
                .filter_map(|b| decode(b).ok())
                .collect()
        })
        .unwrap_or_default();
    match encode(&Value::Array(items)) {
        Ok(bytes) => ([(header::CONTENT_TYPE, "application/cbor")], bytes).into_response(),
        Err(e) => problem(Failure::internal(e.to_string())),
    }
}

/// A home under threshold custody serves its declaration here; this
/// reference home is not under custody, so it answers `not_found`
/// (threshold draft, "Home custody"; relay draft, "deposit").
async fn home_custody() -> Response {
    problem(Failure::new(
        StatusCode::NOT_FOUND,
        ERR_NOT_FOUND,
        "not_found",
        "this home is not under threshold custody",
    ))
}

fn dispatch(
    relay: &Relay,
    op: &str,
    headers: &HeaderMap,
    body: &[u8],
    source: &str,
) -> Result<Value, Failure> {
    if body.len() > MAX_FRAME {
        return Err(Failure::too_large());
    }
    if !is_cbor(headers) {
        return Err(Failure::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ERR_UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "Content-Type must be application/cbor",
        ));
    }
    let value = decode(body).map_err(|e| Failure::invalid(e.to_string()))?;
    match op {
        "deposit" => deposit(relay, headers, &value),
        "fetch" => fetch(relay, headers, &value),
        "ack" => ack(relay, headers, &value),
        "capability-issue" => capability_issue(relay, headers, &value, source),
        "capability-revoke" => capability_revoke(relay, headers, &value),
        "mailbox-delete" => mailbox_delete(relay, headers, &value),
        "prekey-count" => Err(Failure::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "not_found",
            "prekey-count is reserved in this revision",
        )),
        "locator-get" => locator_get(relay, &value),
        "locator-resolve" => locator_resolve(relay, &value),
        "locator-publish" => locator_publish(relay, &value),
        "push-subscribe" => push_subscribe(relay, headers, &value),
        _ => Err(Failure::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "not_found",
            format!("unknown operation {op}"),
        )),
    }
}

fn locator_failure(e: locator::LocatorError) -> Failure {
    use locator::LocatorError as E;
    match e {
        E::Invalid(d) => Failure::new(
            StatusCode::BAD_REQUEST,
            ERR_PROOF_INVALID,
            "proof_invalid",
            d,
        ),
        E::Stale => Failure::new(
            StatusCode::CONFLICT,
            ERR_VERSION_STALE,
            "version_stale",
            "the locator version is not above every version seen",
        ),
        E::NotFound => Failure::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "not_found",
            "no locator record for this label or token",
        ),
        E::Malformed(d) => Failure::invalid(d),
        E::Internal(d) => Failure::internal(d),
    }
}

/// Runs a write against the store when one is configured. Every caller
/// writes durably BEFORE changing memory, so a failed write leaves the
/// relay exactly as it was and the client sees `internal`.
fn persist(
    relay: &Relay,
    write: impl FnOnce(&store::Store) -> store::StoreResult<()>,
) -> Result<(), Failure> {
    match &relay.store {
        Some(store) => write(store).map_err(|e| Failure::internal(e.0)),
        None => Ok(()),
    }
}

fn lock_kt(relay: &Relay) -> Result<std::sync::MutexGuard<'_, locator::LocatorLog>, Failure> {
    relay
        .kt
        .lock()
        .map_err(|_| Failure::internal("the log lock is poisoned"))
}

/// locator-get (relay draft): the record in effect, its proof, the
/// signed head, and any staged update.
fn locator_get(relay: &Relay, value: &Value) -> Result<Value, Failure> {
    let req =
        pamp::LocatorGetRequest::from_value(value).map_err(|e| Failure::invalid(e.to_string()))?;
    let resp = lock_kt(relay)?
        .get(&req, now_secs(), &relay.home.sk)
        .map_err(locator_failure)?;
    Ok(resp.to_value())
}

/// locator-resolve (relay draft): contact token to label.
fn locator_resolve(relay: &Relay, value: &Value) -> Result<Value, Failure> {
    let token = locator::resolve_token(value).map_err(locator_failure)?;
    let resp = lock_kt(relay)?
        .resolve(&token, now_secs(), &relay.home.sk)
        .map_err(locator_failure)?;
    Ok(resp.to_value())
}

/// locator-publish (relay draft): commit a signed record to the log.
fn locator_publish(relay: &Relay, value: &Value) -> Result<Value, Failure> {
    let record = locator::publish_record(value).map_err(locator_failure)?;
    let resp = lock_kt(relay)?
        .publish(record, now_secs())
        .map_err(locator_failure)?;
    Ok(resp.to_value())
}

fn is_cbor(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/cbor"))
}

/// Reads the bearer capability from the Authorization header. The
/// binding carries the capability here and never in the body (https
/// draft, "Operation paths").
fn capability(headers: &HeaderMap, missing: u64) -> Result<[u8; 32], Failure> {
    let raw = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| {
            Failure::new(
                StatusCode::UNAUTHORIZED,
                missing,
                "capability_missing",
                "no Authorization header",
            )
        })?;
    let token = raw
        .strip_prefix("PAMP ")
        .ok_or_else(|| Failure::invalid("Authorization must use the PAMP scheme"))?;
    let bytes = URL_SAFE_NO_PAD
        .decode(token.trim())
        .map_err(|_| Failure::invalid("capability is not base64url"))?;
    if bytes.len() < 32 {
        return Err(Failure::invalid("capability is shorter than 32 bytes"));
    }
    let mut cap = [0u8; 32];
    cap.copy_from_slice(&bytes[..32]);
    Ok(cap)
}

/// The stored form of a capability: SHA-512 cut to 32. The home never
/// holds a capability, only its hash (relay draft, "capability-issue").
fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    let d = Sha512::digest(cap);
    let mut h = [0u8; 32];
    h.copy_from_slice(&d[..32]);
    h
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn live(expiry: u64, now: u64) -> bool {
    expiry == 0 || expiry > now
}

/// capability-issue (relay draft, "capability-issue"): register the
/// SHA-512/32 hash of a new capability under a scope. Scopes 1 and 2
/// are issued under the device capability in the Authorization header
/// and name a mailbox token; scope 3 is the hop form, with neither. A
/// mailbox is created by the first scope-2 issue that presents an
/// unknown token together with a device capability: the first claim
/// wins, so a recipient creates each mailbox before announcing its
/// epoch, and the intro mailbox is created before the locator that
/// names it is published.
fn capability_issue(
    relay: &Relay,
    headers: &HeaderMap,
    value: &Value,
    source: &str,
) -> Result<Value, Failure> {
    let map = as_map(value)?;
    let scope = as_uint(get(map, 3)?)?;
    let expiry = as_uint(get(map, 4)?)?;
    let hash = as_hash(get(map, 5)?)?;
    let now = now_secs();
    match scope {
        1 | 2 => {
            let dev = capability(headers, ERR_CAPABILITY_MISSING)?;
            let dev_hash = cap_hash(&dev);
            let token = as_token(get(map, 2)?)?;
            let mut boxes = relay
                .mailboxes
                .lock()
                .map_err(|_| Failure::internal("store lock"))?;
            if scope == 2 && !boxes.contains_key(&token) {
                // Creation: the home binds the token to the issuer's
                // device capability, then registers the new one.
                persist(relay, |st| {
                    st.create_mailbox(&token, &[(dev_hash, 0), (hash, expiry)])
                })?;
                let mailbox = boxes.entry(token).or_default();
                mailbox.devices.insert(dev_hash, 0);
                mailbox.devices.insert(hash, expiry);
                return Ok(Value::Map(Vec::new()));
            }
            let mailbox = boxes
                .get_mut(&token)
                .ok_or_else(|| Failure::invalid("capability does not match this mailbox"))?;
            match mailbox.devices.get(&dev_hash) {
                Some(&exp) if live(exp, now) => {}
                _ => return Err(Failure::invalid("capability does not match this mailbox")),
            }
            persist(relay, |st| st.put_cap(&token, scope, &hash, expiry))?;
            if scope == 2 {
                mailbox.devices.insert(hash, expiry);
            } else {
                mailbox.deposits.insert(hash, expiry);
            }
            Ok(Value::Map(Vec::new()))
        }
        3 => {
            // Hop form: no device capability and no mailbox token, only
            // the hash of a single-use onion capability (onion draft).
            if map.iter().any(|(k, _)| *k == Value::Uint(2)) {
                return Err(Failure::invalid("the hop form carries no mailbox token"));
            }
            // "The hop stores the hash with an expiry, rate-limited by
            // source address" (onion draft, "Capabilities and spam").
            rate_check(relay, source)?;
            let mut hops = relay
                .hops
                .lock()
                .map_err(|_| Failure::internal("store lock"))?;
            persist(relay, |st| st.put_hop(&hash, expiry, false))?;
            hops.insert(hash, (expiry, false));
            Ok(Value::Map(Vec::new()))
        }
        _ => Err(Failure::invalid("unknown scope")),
    }
}

/// capability-revoke (relay draft, "capability-revoke"): delete the
/// stored hash from every mailbox the issuer's device capability is
/// bound to. Revocation is silent: the correspondent is not notified
/// by the home.
fn capability_revoke(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let map = as_map(value)?;
    let dev = capability(headers, ERR_CAPABILITY_MISSING)?;
    let dev_hash = cap_hash(&dev);
    let hash = as_hash(get(map, 2)?)?;
    let now = now_secs();
    let mut boxes = relay
        .mailboxes
        .lock()
        .map_err(|_| Failure::internal("store lock"))?;
    let tokens: Vec<[u8; 32]> = boxes
        .iter()
        .filter(|(_, mailbox)| {
            mailbox
                .devices
                .get(&dev_hash)
                .is_some_and(|&exp| live(exp, now))
        })
        .map(|(token, _)| *token)
        .collect();
    persist(relay, |st| st.del_cap(&tokens, &hash))?;
    for token in &tokens {
        if let Some(mailbox) = boxes.get_mut(token) {
            mailbox.devices.remove(&hash);
            mailbox.deposits.remove(&hash);
        }
    }
    drop(boxes);
    // A revoked device capability's push subscriptions go with it, but
    // only when the revoker holds a live device capability somewhere
    // (the same authority the deletion above needed).
    if !tokens.is_empty() {
        let mut subs = relay
            .pushes
            .lock()
            .map_err(|_| Failure::internal("store lock"))?;
        let gone: Vec<[u8; 32]> = subs
            .values()
            .filter(|s| s.device == hash)
            .map(|s| s.token)
            .collect();
        if !gone.is_empty() {
            persist(relay, |st| st.del_push(&gone))?;
            for t in &gone {
                subs.remove(t);
            }
        }
    }
    Ok(Value::Map(Vec::new()))
}

/// deposit (relay draft, "deposit"). The delivery capability travels
/// in the Authorization header; the body's optional capability field,
/// when present, must match it. The home checks the capability against
/// its stored hash, checks the size class against the bytes, stores
/// the envelope and returns a signed acknowledgement. An unknown token
/// and an unregistered capability are refused alike, so the relay is
/// no existence oracle for tokens.
fn deposit(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let req = DepositRequest::from_value(value).map_err(|e| {
        Failure::new(
            StatusCode::BAD_REQUEST,
            ERR_SIZE_MISMATCH,
            "size_mismatch",
            e.to_string(),
        )
    })?;
    let header_cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    if let Some(body_cap) = req.capability {
        if body_cap != header_cap {
            return Err(Failure::invalid("header and body capability differ"));
        }
    }
    if !fits_class(req.envelope.body.len(), req.envelope.size_class) {
        return Err(Failure::new(
            StatusCode::BAD_REQUEST,
            ERR_SIZE_MISMATCH,
            "size_mismatch",
            "envelope does not fit its size class",
        ));
    }
    let hash = cap_hash(&header_cap);
    let now = now_secs();
    let body = req.envelope.body.clone();
    let mut boxes = relay
        .mailboxes
        .lock()
        .map_err(|_| Failure::internal("store lock"))?;
    let mailbox = boxes
        .get_mut(&req.mailbox_token)
        .ok_or_else(|| Failure::invalid("capability does not match this mailbox"))?;
    match mailbox.deposits.get(&hash) {
        Some(&exp) if live(exp, now) => {}
        _ => return Err(Failure::invalid("capability does not match this mailbox")),
    }
    if let Some(entry) = mailbox
        .entries
        .iter()
        .find(|e| e.envelope.body == req.envelope.body)
    {
        let seq = entry.seq;
        return Ok(ack_value(&relay.home, seq, &req.mailbox_token, &body));
    }
    let seq = mailbox.next_seq + 1;
    let stored = encode(&req.envelope.to_value()).map_err(|e| Failure::internal(e.to_string()))?;
    persist(relay, |st| st.put_entry(&req.mailbox_token, seq, &stored))?;
    mailbox.next_seq = seq;
    mailbox.entries.push(Entry {
        seq,
        envelope: req.envelope,
        acked_by: Vec::new(),
        marked: false,
    });
    // Wake every device subscribed under a capability live on this
    // mailbox. A duplicate deposit (above) wakes nobody: nothing new
    // arrived.
    let live_devices: Vec<[u8; 32]> = mailbox
        .devices
        .iter()
        .filter(|(_, exp)| live(**exp, now))
        .map(|(h, _)| *h)
        .collect();
    drop(boxes);
    let targets: Vec<([u8; 32], String)> = relay
        .pushes
        .lock()
        .map(|subs| {
            subs.values()
                .filter(|s| live_devices.contains(&s.device))
                .map(|s| (s.token, s.endpoint.clone()))
                .collect()
        })
        .unwrap_or_default();
    push::wake(
        targets,
        relay.pushes.clone(),
        relay.store.clone(),
        relay.insecure_outbound,
    );
    Ok(ack_value(&relay.home, seq, &req.mailbox_token, &body))
}

/// The signed deposit acknowledgement: `{1: seq, 2: sig,
/// 3: time-bucket}` (relay draft, "deposit"; envelope.cddl
/// `deposit-ack`). The signature covers the six-field ack-input,
/// which binds the mailbox commitment.
fn ack_value(home: &HomeKey, seq: u64, token: &[u8; 32], envelope: &[u8]) -> Value {
    let bucket = now_secs() / 60;
    let msg = pamp::ack_input(&home.id, seq, envelope, bucket, token).expect("ack input encodes");
    let sig = root_sign(&home.sk, &msg);
    DepositAck {
        seq,
        sig,
        time_bucket: bucket,
    }
    .to_value()
}

/// The signed ack input, exposed so clients and tests can verify a
/// signature without guessing the encoding: the six-field map of the
/// relay draft's deposit section, deterministically encoded.
pub fn ack_input(
    home_id: &[u8; 32],
    seq: u64,
    envelope: &[u8],
    bucket: u64,
    mailbox_token: &[u8; 32],
) -> Vec<u8> {
    pamp::ack_input(home_id, seq, envelope, bucket, mailbox_token).expect("ack input encodes")
}

/// fetch (relay draft, "fetch"). The device capability travels in the
/// header; the home returns the envelopes past the cursor, with the
/// next cursor. A device that holds no valid capability cannot fetch.
fn fetch(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let req = FetchRequest::from_value(value).map_err(|e| Failure::invalid(e.to_string()))?;
    let cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    let hash = cap_hash(&cap);
    let now = now_secs();
    let boxes = relay
        .mailboxes
        .lock()
        .map_err(|_| Failure::internal("store lock"))?;
    let mailbox = match boxes.get(&req.mailbox_token) {
        Some(m) => m,
        None => {
            return Ok(Value::Map(vec![
                (Value::Uint(1), Value::Array(Vec::new())),
                (Value::Uint(2), Value::Uint(req.from_counter)),
            ]));
        }
    };
    match mailbox.devices.get(&hash) {
        Some(&exp) if live(exp, now) => {}
        _ => return Err(Failure::invalid("capability does not match this mailbox")),
    }
    let mut out = Vec::new();
    let mut cursor = req.from_counter;
    for entry in mailbox
        .entries
        .iter()
        .filter(|e| e.seq > req.from_counter)
        .take(FETCH_CAP)
    {
        out.push(Value::Map(vec![
            (Value::Uint(1), Value::Uint(entry.seq)),
            (Value::Uint(2), entry.envelope.to_value()),
        ]));
        cursor = entry.seq;
    }
    Ok(Value::Map(vec![
        (Value::Uint(1), Value::Array(out)),
        (Value::Uint(2), Value::Uint(cursor)),
    ]))
}

/// ack (relay draft, "ack"). The home deletes the envelope once every
/// device capability bound to the token has acknowledged it. An ack
/// for an envelope that does not exist returns success, so that a
/// retry after a network failure does not produce an error.
fn ack(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let map = as_map(value)?;
    let token = as_token(get(map, 1)?)?;
    let seq = as_uint(get(map, 3)?)?;
    let cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    let hash = cap_hash(&cap);
    let now = now_secs();
    if let Ok(mut boxes) = relay.mailboxes.lock() {
        if let Some(mailbox) = boxes.get_mut(&token) {
            match mailbox.devices.get(&hash) {
                Some(&exp) if live(exp, now) => {}
                _ => return Err(Failure::invalid("capability does not match this mailbox")),
            }
            // Plan the change first: the acknowledging device joins the
            // entry's acked-by list, and every entry all bound devices
            // have acknowledged is deleted.
            let devices: Vec<[u8; 32]> = mailbox.devices.keys().copied().collect();
            let mut acks = Vec::new();
            let mut gone = Vec::new();
            for entry in &mailbox.entries {
                let mut by = entry.acked_by.clone();
                if entry.seq == seq && !by.contains(&hash) {
                    by.push(hash);
                }
                if devices.iter().all(|d| by.contains(d)) {
                    gone.push(entry.seq);
                } else if by.len() != entry.acked_by.len() {
                    acks.push((entry.seq, by));
                }
            }
            persist(relay, |st| st.ack(&token, &acks, &gone))?;
            for entry in mailbox.entries.iter_mut() {
                if let Some((_, by)) = acks.iter().find(|(s, _)| *s == entry.seq) {
                    entry.acked_by = by.clone();
                }
            }
            mailbox.entries.retain(|e| !gone.contains(&e.seq));
        }
    }
    Ok(Value::Map(Vec::new()))
}

fn mailbox_delete(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let map = as_map(value)?;
    let token = as_token(get(map, 2)?)?;
    let cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    let hash = cap_hash(&cap);
    let now = now_secs();
    if let Ok(mut boxes) = relay.mailboxes.lock() {
        if let Some(mailbox) = boxes.get(&token) {
            match mailbox.devices.get(&hash) {
                Some(&exp) if live(exp, now) => {}
                _ => return Err(Failure::invalid("capability does not match this mailbox")),
            }
        }
        persist(relay, |st| st.delete_mailbox(&token))?;
        boxes.remove(&token);
    }
    Ok(Value::Map(Vec::new()))
}

/// push-subscribe (https draft, "Push wake-up"). The device capability
/// in the header must be live on at least one mailbox; the home answers
/// with a fresh random wake token bound to that capability's hash. The
/// same device subscribing the same endpoint again replaces its earlier
/// subscription, and a device keeps at most `push::MAX_PER_DEVICE`.
fn push_subscribe(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let req = pamp::PushSubscribeRequest::from_value(value)
        .map_err(|e| Failure::invalid(e.to_string()))?;
    let cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    if let Some(body_cap) = req.capability {
        if body_cap != cap {
            return Err(Failure::invalid("header and body capability differ"));
        }
    }
    let device = cap_hash(&cap);
    let now = now_secs();
    let bound = relay
        .mailboxes
        .lock()
        .map_err(|_| Failure::internal("store lock"))?
        .values()
        .any(|m| m.devices.get(&device).is_some_and(|&exp| live(exp, now)));
    if !bound {
        return Err(Failure::invalid("capability does not match this mailbox"));
    }
    push::check_endpoint(&req.endpoint, relay.insecure_outbound).map_err(Failure::invalid)?;
    let mut token = [0u8; 32];
    getrandom::fill(&mut token).map_err(|e| Failure::internal(e.to_string()))?;
    let row = store::PushRow {
        token,
        device,
        endpoint: req.endpoint,
        keys: req.keys,
    };
    let mut subs = relay
        .pushes
        .lock()
        .map_err(|_| Failure::internal("store lock"))?;
    let mut mine: Vec<&store::PushRow> = subs.values().filter(|s| s.device == device).collect();
    let mut replaced: Vec<[u8; 32]> = mine
        .iter()
        .filter(|s| s.endpoint == row.endpoint)
        .map(|s| s.token)
        .collect();
    mine.retain(|s| s.endpoint != row.endpoint);
    if mine.len() >= push::MAX_PER_DEVICE {
        // Over the cap: the lexicographically first tokens go, which is
        // arbitrary but deterministic (tokens are random).
        mine.sort_by_key(|s| s.token);
        let excess = mine.len() + 1 - push::MAX_PER_DEVICE;
        replaced.extend(mine.iter().take(excess).map(|s| s.token));
    }
    persist(relay, |st| st.put_push(&row, &replaced))?;
    for t in &replaced {
        subs.remove(t);
    }
    subs.insert(token, row);
    Ok(pamp::PushSubscribeResponse {
        wake_token: token.to_vec(),
    }
    .to_value())
}

fn fits_class(len: usize, class: u64) -> bool {
    let max = match class {
        0 => 256,
        1 => 1_024,
        2 => 4_096,
        3 => 16_384,
        4 => 65_536,
        5 => 262_144,
        6 => 1_048_576,
        _ => return false,
    };
    len <= max
}

fn get(map: &[(Value, Value)], key: u64) -> Result<&Value, Failure> {
    map.iter()
        .find(|(k, _)| *k == Value::Uint(key))
        .map(|(_, v)| v)
        .ok_or_else(|| Failure::invalid(format!("missing field {key}")))
}

fn as_map(value: &Value) -> Result<&[(Value, Value)], Failure> {
    match value {
        Value::Map(m) => Ok(m),
        _ => Err(Failure::invalid("expected a map")),
    }
}

fn as_uint(value: &Value) -> Result<u64, Failure> {
    match value {
        Value::Uint(n) => Ok(*n),
        _ => Err(Failure::invalid("expected a uint")),
    }
}

fn as_bytes(value: &Value) -> Result<&[u8], Failure> {
    match value {
        Value::Bytes(b) => Ok(b),
        _ => Err(Failure::invalid("expected bytes")),
    }
}

fn as_token(value: &Value) -> Result<[u8; 32], Failure> {
    as_bytes(value)?
        .try_into()
        .map_err(|_| Failure::invalid("bad mailbox token"))
}

fn as_hash(value: &Value) -> Result<[u8; 32], Failure> {
    as_bytes(value)?
        .try_into()
        .map_err(|_| Failure::invalid("bad capability hash"))
}

/// One legacy upstream: the Host to send, the address to connect to, an
/// optional path prefix, and whether the connection uses TLS.
struct Upstream {
    authority: String,
    host: String,
    connect: String,
    prefix: String,
    tls: bool,
}

fn upstream(base: &str) -> Result<Upstream, String> {
    let (rest, tls, default_port) = if let Some(rest) = base.strip_prefix("http://") {
        (rest, false, 80)
    } else if let Some(rest) = base.strip_prefix("https://") {
        (rest, true, 443)
    } else if let Some(rest) = base.strip_prefix("ws://") {
        (rest, false, 80)
    } else if let Some(rest) = base.strip_prefix("wss://") {
        (rest, true, 443)
    } else {
        return Err("legacy upstream must start with http://, https://, ws:// or wss://".into());
    };
    let (authority, prefix) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    if authority.contains('@') || authority.is_empty() {
        return Err("legacy upstream has no plain host".into());
    }
    let host = host_of(authority);
    let has_port = if authority.starts_with('[') {
        authority.contains("]:")
    } else {
        authority.contains(':')
    };
    let connect = if has_port {
        authority.to_string()
    } else {
        format!("{authority}:{default_port}")
    };
    Ok(Upstream {
        authority: authority.to_string(),
        host,
        connect,
        prefix: prefix.trim_end_matches('/').to_string(),
        tls,
    })
}

/// The host part of an authority, without the port and without IPv6
/// brackets, as a TLS server name needs it.
fn host_of(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
            host.to_string()
        }
        _ => authority.to_string(),
    }
}

/// A bidirectional byte stream: a plain TCP socket or a TLS session.
trait Tunnel: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send> Tunnel for T {}

/// Builds the TLS client configuration. Public roots always apply; a
/// development relay's own certificate is added from `STILLPOST_LEGACY_CA`.
fn tls_config() -> Result<rustls::ClientConfig, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Ok(path) = std::env::var("STILLPOST_LEGACY_CA") {
        let pem = std::fs::read(&path).map_err(|e| format!("STILLPOST_LEGACY_CA {path}: {e}"))?;
        let mut added = 0usize;
        for cert in rustls_pemfile::certs(&mut std::io::BufReader::new(&pem[..])) {
            let cert = cert.map_err(|e| format!("STILLPOST_LEGACY_CA {path}: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| format!("STILLPOST_LEGACY_CA {path}: {e}"))?;
            added += 1;
        }
        if added == 0 {
            return Err(format!("STILLPOST_LEGACY_CA {path}: no certificates"));
        }
    }
    let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(config)
}

/// Opens the connection to the legacy relay, with TLS when the upstream is
/// `https://` or `wss://`.
async fn connect_upstream(target: &Upstream) -> Result<Box<dyn Tunnel>, String> {
    let tcp = tokio::net::TcpStream::connect(&target.connect)
        .await
        .map_err(|e| format!("connect {}: {e}", target.connect))?;
    let _ = tcp.set_nodelay(true);
    if !target.tls {
        return Ok(Box::new(tcp));
    }
    let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_config()?));
    let name = rustls::pki_types::ServerName::try_from(target.host.clone())
        .map_err(|_| format!("bad TLS server name {}", target.host))?;
    let stream = connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("TLS to {}: {e}", target.authority))?;
    Ok(Box::new(stream))
}

/// Finds the end of an HTTP head (`\r\n\r\n`).
fn head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Tunnels one WebSocket upgrade to the legacy relay. The relay performs
/// the handshake on the client's behalf and then copies bytes both ways,
/// so it never parses, re-frames or re-signs a stream frame.
async fn websocket(relay: std::sync::Arc<Relay>, mut req: Request) -> Response {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let Some(base) = relay.legacy.clone() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let target = match upstream(&base) {
        Ok(target) => target,
        Err(e) => return (StatusCode::BAD_GATEWAY, e).into_response(),
    };
    let path = req
        .uri()
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    if req.headers().get("sec-websocket-key").is_none() {
        return (StatusCode::BAD_REQUEST, "no Sec-WebSocket-Key").into_response();
    }

    // Register the client side of the upgrade before the 101 goes out.
    let downstream = hyper::upgrade::on(&mut req);

    let mut head = format!(
        "GET {}{} HTTP/1.1\r\nHost: {}\r\n",
        target.prefix, path, target.authority
    );
    for (name, value) in req.headers() {
        if matches!(
            name.as_str(),
            "host" | "connection" | "upgrade" | "content-length" | "transfer-encoding"
        ) {
            continue;
        }
        if let Ok(value) = value.to_str() {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str("Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n");

    let mut stream = match connect_upstream(&target).await {
        Ok(stream) => stream,
        Err(e) => return (StatusCode::BAD_GATEWAY, e).into_response(),
    };
    if let Err(e) = stream.write_all(head.as_bytes()).await {
        return (StatusCode::BAD_GATEWAY, e.to_string()).into_response();
    }

    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let end = loop {
        if let Some(end) = head_end(&buf) {
            break end;
        }
        if buf.len() > 64 << 10 {
            return (StatusCode::BAD_GATEWAY, "legacy relay sent a huge head").into_response();
        }
        match stream.read(&mut chunk).await {
            Ok(0) => {
                return (StatusCode::BAD_GATEWAY, "legacy relay closed the stream").into_response();
            }
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) => return (StatusCode::BAD_GATEWAY, e.to_string()).into_response(),
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).to_string();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default().to_string();
    let code: u16 = status_line
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(StatusCode::BAD_GATEWAY.as_u16());
    if code != StatusCode::SWITCHING_PROTOCOLS.as_u16() {
        return (
            StatusCode::BAD_GATEWAY,
            format!("legacy relay refused the stream upgrade: {status_line}"),
        )
            .into_response();
    }

    // Bytes after the head are already stream data; keep their order.
    let leftover = buf[end + 4..].to_vec();
    let mut response = Response::builder()
        .status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::CONNECTION, "Upgrade")
        .header(header::UPGRADE, "websocket");
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        let lower = name.to_ascii_lowercase();
        if !matches!(
            lower.as_str(),
            "sec-websocket-accept"
                | "sec-websocket-protocol"
                | "sec-websocket-extensions"
                | "set-cookie"
        ) {
            continue;
        }
        response = response.header(name, value.trim());
    }
    let Ok(response) = response.body(axum::body::Body::empty()) else {
        return (StatusCode::INTERNAL_SERVER_ERROR, "bad upgrade response").into_response();
    };

    tokio::spawn(async move {
        let Ok(upgraded) = downstream.await else {
            return;
        };
        let mut client = hyper_util::rt::TokioIo::new(upgraded);
        if !leftover.is_empty() && client.write_all(&leftover).await.is_err() {
            return;
        }
        let _ = tokio::io::copy_bidirectional(&mut client, &mut stream).await;
    });
    response
}

/// Forwards one legacy request to the SPT relay.
async fn legacy(State(relay): State<std::sync::Arc<Relay>>, req: Request) -> Response {
    let Some(base) = relay.legacy.clone() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    let upgrade = req
        .headers()
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("websocket"));
    if upgrade {
        return websocket(relay, req).await;
    }
    let method = req.method().as_str().to_string();
    let path = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let mut headers = Vec::new();
    for (name, value) in req.headers() {
        let name = name.as_str();
        if matches!(
            name,
            "host" | "content-length" | "connection" | "transfer-encoding" | "upgrade"
        ) {
            continue;
        }
        if let Ok(value) = value.to_str() {
            headers.push((name.to_string(), value.to_string()));
        }
    }
    // The legacy relay caps bodies at 16 MiB and answers 413 itself; the
    // proxy admits a little more so that answer is the legacy relay's own.
    let body = match axum::body::to_bytes(req.into_body(), LEGACY_BODY_CEILING).await {
        Ok(body) => body,
        Err(_) => return (StatusCode::BAD_REQUEST, "request body too large").into_response(),
    };
    let url = format!("{base}{path}");
    let sent = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new().timeout(LEGACY_TIMEOUT).build();
        let mut call = agent.request(&method, &url);
        for (name, value) in &headers {
            call = call.set(name, value);
        }
        match call.send_bytes(&body) {
            Ok(response) => Ok::<_, String>(collect(response)),
            Err(ureq::Error::Status(_, response)) => Ok(collect(response)),
            Err(e) => Err(e.to_string()),
        }
    })
    .await;
    let (status, headers, body) = match sent {
        Ok(Ok(response)) => response,
        Ok(Err(e)) => return (StatusCode::BAD_GATEWAY, e).into_response(),
        Err(_) => {
            return (StatusCode::BAD_GATEWAY, "legacy relay did not answer").into_response();
        }
    };
    let mut out = axum::body::Body::from(body).into_response();
    *out.status_mut() = StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY);
    // Append, never overwrite: repeated headers (Set-Cookie, Vary) must
    // reach the client as the legacy relay sent them.
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            header::HeaderValue::from_bytes(&value),
        ) {
            out.headers_mut().append(name, value);
        }
    }
    out
}

/// The legacy relay's body cap (16 MiB) plus headroom, so oversized
/// bodies get the legacy relay's own 413.
const LEGACY_BODY_CEILING: usize = (16 << 20) + (64 << 10);

/// The legacy relay's read and idle timeouts are two minutes; the proxy
/// waits a little longer so it never cuts off a call the relay accepts.
const LEGACY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(150);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upstream_schemes_and_ports() {
        let plain = upstream("http://127.0.0.1:18443").unwrap();
        assert!(!plain.tls);
        assert_eq!(plain.connect, "127.0.0.1:18443");
        assert_eq!(plain.host, "127.0.0.1");

        let tls = upstream("https://relay.example.org").unwrap();
        assert!(tls.tls);
        assert_eq!(tls.connect, "relay.example.org:443");
        assert_eq!(tls.host, "relay.example.org");
        assert_eq!(tls.prefix, "");

        let wss = upstream("wss://relay.example.org:9443/legacy").unwrap();
        assert!(wss.tls);
        assert_eq!(wss.connect, "relay.example.org:9443");
        assert_eq!(wss.prefix, "/legacy");

        let ws = upstream("ws://127.0.0.1").unwrap();
        assert!(!ws.tls);
        assert_eq!(ws.connect, "127.0.0.1:80");

        assert!(upstream("relay.example.org").is_err());
        assert!(upstream("https://").is_err());
    }

    #[test]
    fn ack_marks_and_deletes_per_device() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let relay = Relay::new();
        let token = [7u8; 32];
        let dev = [1u8; 32];
        let snd = [2u8; 32];
        let hdr = |cap: [u8; 32]| {
            let mut h = HeaderMap::new();
            h.insert(
                header::CONTENT_TYPE,
                header::HeaderValue::from_static("application/cbor"),
            );
            h.insert(
                header::AUTHORIZATION,
                header::HeaderValue::from_str(&format!("PAMP {}", URL_SAFE_NO_PAD.encode(cap)))
                    .unwrap(),
            );
            h
        };
        let issue = |scope: u64, hash: [u8; 32]| {
            encode(&Value::Map(vec![
                (Value::Uint(2), Value::Bytes(token.to_vec())),
                (Value::Uint(3), Value::Uint(scope)),
                (Value::Uint(4), Value::Uint(0)),
                (Value::Uint(5), Value::Bytes(hash.to_vec())),
            ]))
            .unwrap()
        };
        dispatch(
            &relay,
            "capability-issue",
            &hdr(dev),
            &issue(2, cap_hash(&dev)),
            "test",
        )
        .unwrap();
        dispatch(
            &relay,
            "capability-issue",
            &hdr(dev),
            &issue(1, cap_hash(&snd)),
            "test",
        )
        .unwrap();
        let dep = DepositRequest {
            mailbox_token: token,
            capability: None,
            envelope: Envelope {
                mailbox_token: token,
                size_class: 0,
                time_class: 0,
                body: vec![5u8; 10],
            },
        };
        let dep = encode(&dep.to_value()).unwrap();
        dispatch(&relay, "deposit", &hdr(snd), &dep, "test").unwrap();
        let fetch = encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(token.to_vec())),
            (Value::Uint(3), Value::Uint(0)),
        ]))
        .unwrap();
        let page = dispatch(&relay, "fetch", &hdr(dev), &fetch, "test").unwrap();
        let entries = match &page {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| *k == Value::Uint(1))
                .map(|(_, v)| v.clone())
                .unwrap(),
            _ => panic!(),
        };
        match entries {
            Value::Array(a) => assert_eq!(a.len(), 1),
            _ => panic!(),
        };
        let ackbody = encode(&Value::Map(vec![
            (Value::Uint(1), Value::Bytes(token.to_vec())),
            (Value::Uint(3), Value::Uint(1)),
        ]))
        .unwrap();
        dispatch(&relay, "ack", &hdr(dev), &ackbody, "test").unwrap();
        let page = dispatch(&relay, "fetch", &hdr(dev), &fetch, "test").unwrap();
        let entries = match &page {
            Value::Map(m) => m
                .iter()
                .find(|(k, _)| *k == Value::Uint(1))
                .map(|(_, v)| v.clone())
                .unwrap(),
            _ => panic!(),
        };
        match entries {
            Value::Array(a) => assert_eq!(a.len(), 0, "acked entry is deleted"),
            _ => panic!(),
        };
    }

    #[test]
    fn host_drops_brackets_and_port_only() {
        assert_eq!(host_of("example.org:8443"), "example.org");
        assert_eq!(host_of("example.org"), "example.org");
        assert_eq!(host_of("[::1]:8443"), "::1");
        assert_eq!(host_of("[::1]"), "::1");
    }
}

fn collect(response: ureq::Response) -> (u16, Vec<(String, Vec<u8>)>, Vec<u8>) {
    let status = response.status();
    let mut headers = Vec::new();
    let mut names = response.headers_names();
    names.sort();
    names.dedup();
    for name in names {
        if matches!(
            name.as_str(),
            "content-length" | "transfer-encoding" | "connection"
        ) {
            continue;
        }
        // Every value of a repeated header, in order.
        for value in response.all(&name) {
            headers.push((name.clone(), value.as_bytes().to_vec()));
        }
    }
    let mut body = Vec::new();
    let _ = response.into_reader().read_to_end(&mut body);
    (status, headers, body)
}
