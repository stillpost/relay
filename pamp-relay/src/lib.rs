//! Reference relay for the Private Asynchronous Messaging Protocol.
//!
//! This slice implements the HTTPS binding of the relay draft: deposit,
//! fetch, ack, prekey-count and mailbox-delete over deterministic CBOR.
//! Locator operations answer `not_found` until key transparency lands.
//!
//! Everything outside `/pamp` is forwarded to the legacy SPT/1 and SPT/1.1
//! relay at `--legacy-upstream`, including `/v1/control`, `/v1/stream`
//! (not yet) and the descriptor. That keeps older clients on the same
//! origin; the PAMP routes always win.
//!
//! The store is in memory. The relay holds mailbox tokens, envelope sizes
//! and times. It never holds an account, a root key or plaintext.

use std::collections::HashMap;
use std::sync::Mutex;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::{DepositRequest, Envelope, FetchRequest, RelayError};

const EDITION: &str = "0";
const FETCH_CAP: usize = 100;

/// One stored envelope.
#[derive(Clone)]
pub struct Entry {
    pub seq: u64,
    pub envelope: Envelope,
    pub capability: [u8; 32],
}

/// One mailbox.
#[derive(Default)]
pub struct Mailbox {
    pub next_seq: u64,
    pub entries: Vec<Entry>,
}

/// The relay state. Everything is memory-resident.
pub struct Relay {
    mailboxes: Mutex<HashMap<[u8; 32], Mailbox>>,
    pushes: Mutex<HashMap<Vec<u8>, Vec<u8>>>,
    /// Base URL of the legacy SPT relay. `None` disables the fallback.
    legacy: Option<String>,
}

impl Relay {
    pub fn new() -> Self {
        Self::default()
    }

    /// Serves the legacy SPT/1 and SPT/1.1 relay from this upstream.
    pub fn with_legacy(mut self, upstream: impl Into<String>) -> Self {
        self.legacy = Some(upstream.into().trim_end_matches('/').to_string());
        self
    }

    /// Builds the HTTP router. PAMP paths go to this crate; every other
    /// path goes to the legacy relay.
    pub fn router(self) -> Router {
        Router::new()
            .route("/pamp/v1/{op}", post(handle))
            .fallback(legacy)
            .with_state(std::sync::Arc::new(self))
    }
}

impl Default for Relay {
    fn default() -> Self {
        Self {
            mailboxes: Mutex::new(HashMap::new()),
            pushes: Mutex::new(HashMap::new()),
            legacy: None,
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
const ERR_SIZE_MISMATCH: u64 = 4;
const ERR_NOT_FOUND: u64 = 9;
const ERR_INTERNAL: u64 = 10;

fn problem(f: Failure) -> Response {
    let body = RelayError {
        code: f.code,
        title: f.title.to_string(),
        detail: f.detail,
    };
    cbor_response(f.status, body.to_value())
}

fn cbor_response(status: StatusCode, value: Value) -> Response {
    let body = encode(&value).unwrap_or_default();
    let mut response = (
        status,
        [
            (header::CONTENT_TYPE, "application/cbor"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response();
    response.headers_mut().insert(
        axum::http::HeaderName::from_static("x-pamp-server-edition"),
        header::HeaderValue::from_static(EDITION),
    );
    response
}

async fn handle(
    State(relay): State<std::sync::Arc<Relay>>,
    axum::extract::Path(op): axum::extract::Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    match dispatch(&relay, &op, &headers, &body) {
        Ok(value) => cbor_response(StatusCode::OK, value),
        Err(f) => problem(f),
    }
}

fn dispatch(relay: &Relay, op: &str, headers: &HeaderMap, body: &[u8]) -> Result<Value, Failure> {
    if !is_cbor(headers) {
        return Err(Failure::new(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ERR_CAPABILITY_INVALID,
            "unsupported_media_type",
            "Content-Type must be application/cbor",
        ));
    }
    let value = decode(body).map_err(|e| Failure::invalid(e.to_string()))?;
    match op {
        "deposit" => deposit(relay, headers, &value),
        "fetch" => fetch(relay, headers, &value),
        "ack" => ack(relay, headers, &value),
        "prekey-count" => {
            let _cap = capability(headers, ERR_CAPABILITY_MISSING)?;
            Ok(Value::Map(vec![(Value::Uint(1), Value::Uint(0))]))
        }
        "mailbox-delete" => mailbox_delete(relay, headers, &value),
        "locator-get" | "locator-resolve" => Err(Failure::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "not_found",
            "no locator record for this label",
        )),
        "locator-publish" => Err(Failure::new(
            StatusCode::NOT_IMPLEMENTED,
            ERR_INTERNAL,
            "internal",
            "key transparency is not implemented yet",
        )),
        "push/subscribe" => push_subscribe(relay, headers, &value),
        _ => Err(Failure::new(
            StatusCode::NOT_FOUND,
            ERR_NOT_FOUND,
            "not_found",
            format!("unknown operation {op}"),
        )),
    }
}

fn is_cbor(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.starts_with("application/cbor"))
}

/// Reads the bearer token. The draft wants 32 bytes or more.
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
    if header_cap != req.capability {
        return Err(Failure::invalid("header and body capability differ"));
    }
    if !fits_class(req.envelope.body.len(), req.envelope.size_class) {
        return Err(Failure::new(
            StatusCode::BAD_REQUEST,
            ERR_SIZE_MISMATCH,
            "size_mismatch",
            "envelope does not fit its size class",
        ));
    }

    let mut boxes = relay
        .mailboxes
        .lock()
        .map_err(|_| Failure::internal("store lock"))?;
    let mailbox = boxes.entry(req.mailbox_token).or_default();
    if let Some(entry) = mailbox
        .entries
        .iter()
        .find(|e| e.envelope.body == req.envelope.body)
    {
        return Ok(ack_value(entry.seq));
    }
    mailbox.next_seq += 1;
    let seq = mailbox.next_seq;
    mailbox.entries.push(Entry {
        seq,
        envelope: req.envelope,
        capability: req.capability,
    });
    Ok(ack_value(seq))
}

fn ack_value(seq: u64) -> Value {
    Value::Map(vec![
        (Value::Uint(1), Value::Uint(seq)),
        (Value::Uint(2), Value::Bytes(Vec::new())),
    ])
}

fn fetch(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let req = FetchRequest::from_value(value).map_err(|e| Failure::invalid(e.to_string()))?;
    let _cap = capability(headers, ERR_CAPABILITY_MISSING)?;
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

fn ack(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let map = as_map(value)?;
    let token = as_bytes(get(map, 1)?)?;
    let token: [u8; 32] = token
        .try_into()
        .map_err(|_| Failure::invalid("bad mailbox token"))?;
    let seq = as_uint(get(map, 3)?)?;
    let _cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    if let Ok(mut boxes) = relay.mailboxes.lock() {
        if let Some(mailbox) = boxes.get_mut(&token) {
            mailbox.entries.retain(|e| e.seq != seq);
        }
    }
    Ok(Value::Map(Vec::new()))
}

fn mailbox_delete(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let map = as_map(value)?;
    let token = as_bytes(get(map, 2)?)?;
    let token: [u8; 32] = token
        .try_into()
        .map_err(|_| Failure::invalid("bad mailbox token"))?;
    let _cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    if let Ok(mut boxes) = relay.mailboxes.lock() {
        boxes.remove(&token);
    }
    Ok(Value::Map(Vec::new()))
}

fn push_subscribe(relay: &Relay, headers: &HeaderMap, value: &Value) -> Result<Value, Failure> {
    let map = as_map(value)?;
    let endpoint = as_text(get(map, 1)?)?;
    let _cap = capability(headers, ERR_CAPABILITY_MISSING)?;
    let token = [0u8; 32];
    if let Ok(mut pushes) = relay.pushes.lock() {
        pushes.insert(token.to_vec(), endpoint.as_bytes().to_vec());
    }
    Ok(Value::Map(vec![(
        Value::Uint(1),
        Value::Bytes(token.to_vec()),
    )]))
}

fn fits_class(len: usize, class: u64) -> bool {
    let max = match class {
        0 => 255,
        1 => 1023,
        2 => 4095,
        3 => 16_383,
        4 => 1 << 30,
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

fn as_text(value: &Value) -> Result<&str, Failure> {
    match value {
        Value::Text(t) => Ok(t),
        _ => Err(Failure::invalid("expected text")),
    }
}

/// Forwards one legacy request to the SPT relay.
async fn legacy(State(relay): State<std::sync::Arc<Relay>>, req: Request) -> Response {
    let Some(base) = relay.legacy.clone() else {
        return (StatusCode::NOT_FOUND, "not found").into_response();
    };
    if req.headers().get(header::UPGRADE).is_some() {
        return (
            StatusCode::NOT_IMPLEMENTED,
            "WebSocket upgrade is not proxied yet; connect the legacy relay directly",
        )
            .into_response();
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
    let body = match axum::body::to_bytes(req.into_body(), 16 << 20).await {
        Ok(body) => body,
        Err(_) => return (StatusCode::BAD_REQUEST, "request body too large").into_response(),
    };
    let url = format!("{base}{path}");
    let sent = tokio::task::spawn_blocking(move || {
        let agent = ureq::AgentBuilder::new()
            .timeout(std::time::Duration::from_secs(30))
            .build();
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
    for (name, value) in headers {
        if let (Ok(name), Ok(value)) = (
            axum::http::HeaderName::from_bytes(name.as_bytes()),
            header::HeaderValue::from_bytes(&value),
        ) {
            out.headers_mut().insert(name, value);
        }
    }
    out
}

fn collect(response: ureq::Response) -> (u16, Vec<(String, Vec<u8>)>, Vec<u8>) {
    let status = response.status();
    let mut headers = Vec::new();
    for name in response.headers_names() {
        if let Some(value) = response.header(&name) {
            if matches!(
                name.as_str(),
                "content-length" | "transfer-encoding" | "connection"
            ) {
                continue;
            }
            headers.push((name, value.as_bytes().to_vec()));
        }
    }
    let mut body = Vec::new();
    let _ = response.into_reader().read_to_end(&mut body);
    (status, headers, body)
}
