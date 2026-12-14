//! End-to-end over the real HTTP binding: create a mailbox, issue a
//! deposit capability, deposit, fetch, ack, and check the binding's
//! rules — the reserved operation answers `not_found`, the frame
//! ceiling holds, hop hashes register without a device capability, and
//! no response carries an X-Pamp header.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::{DepositRequest, Envelope};
use sha2::{Digest, Sha512};

fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    let d = Sha512::digest(cap);
    let mut h = [0u8; 32];
    h.copy_from_slice(&d[..32]);
    h
}

fn issue_body(scope: u64, hash: [u8; 32], token: Option<[u8; 32]>) -> Vec<u8> {
    let mut m = Vec::new();
    if let Some(token) = token {
        m.push((Value::Uint(2), Value::Bytes(token.to_vec())));
    }
    m.push((Value::Uint(3), Value::Uint(scope)));
    m.push((Value::Uint(4), Value::Uint(0)));
    m.push((Value::Uint(5), Value::Bytes(hash.to_vec())));
    encode(&Value::Map(m)).unwrap()
}

fn deposit_body(token: [u8; 32], body: Vec<u8>) -> Vec<u8> {
    let req = DepositRequest {
        mailbox_token: token,
        capability: None,
        envelope: Envelope {
            mailbox_token: token,
            size_class: 0,
            time_class: 0,
            body,
        },
    };
    encode(&req.to_value()).unwrap()
}

async fn post(
    url: &str,
    op: &str,
    auth: Option<[u8; 32]>,
    body: Vec<u8>,
) -> (u16, Vec<(String, String)>, Vec<u8>) {
    let url = url.to_string();
    let op = op.to_string();
    tokio::task::spawn_blocking(move || {
        let mut call =
            ureq::post(&format!("{url}/pamp/v1/{op}")).set("Content-Type", "application/cbor");
        if let Some(cap) = &auth {
            call = call.set(
                "Authorization",
                &format!("PAMP {}", URL_SAFE_NO_PAD.encode(cap)),
            );
        }
        let response = match call.send_bytes(&body) {
            Ok(response) => response,
            Err(ureq::Error::Status(_, response)) => response,
            Err(e) => panic!("request failed: {e}"),
        };
        let status = response.status();
        let headers = response
            .headers_names()
            .into_iter()
            .filter_map(|name| {
                response
                    .header(&name)
                    .map(|value| (name, value.to_string()))
            })
            .collect();
        let mut raw = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut raw)
            .expect("body reads");
        (status, headers, raw)
    })
    .await
    .unwrap()
}

fn map_field(value: &Value, label: u64) -> Value {
    match value {
        Value::Map(pairs) => pairs
            .iter()
            .find(|(k, _)| *k == Value::Uint(label))
            .map(|(_, v)| v.clone())
            .expect("field present"),
        _ => panic!("not a map"),
    }
}

async fn empty_map() -> Vec<u8> {
    encode(&Value::Map(Vec::new())).unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_relay_contract_over_http() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, stillpost_relay::Relay::new().router())
            .await
            .unwrap();
    });
    let url = format!("http://{addr}");

    let token = [7u8; 32];
    let device = [1u8; 32];
    let sender = [2u8; 32];

    // Create the mailbox: scope 2 under the device capability.
    let (code, headers, _) = post(
        &url,
        "capability-issue",
        Some(device),
        issue_body(2, cap_hash(&device), Some(token)),
    )
    .await;
    assert_eq!(code, 200, "mailbox creation succeeds");
    assert!(
        headers
            .iter()
            .all(|(name, _)| !name.to_ascii_lowercase().starts_with("x-pamp-")),
        "the binding carries no X-Pamp headers"
    );

    // Issue the sender's deposit capability: scope 1.
    let (code, _, _) = post(
        &url,
        "capability-issue",
        Some(device),
        issue_body(1, cap_hash(&sender), Some(token)),
    )
    .await;
    assert_eq!(code, 200);

    // A deposit with an unregistered capability is refused, and the
    // error is the plain relay error map.
    let (code, _, raw) = post(
        &url,
        "deposit",
        Some([9u8; 32]),
        deposit_body(token, vec![1u8; 40]),
    )
    .await;
    assert_eq!(code, 400);
    let error = decode(&raw).expect("error is CBOR");
    match map_field(&error, 2) {
        Value::Text(title) => assert_eq!(title, "capability_invalid"),
        _ => panic!("title is text"),
    }

    // Deposit: sequence 1, a signature, and the time bucket.
    let body = vec![5u8; 100];
    let (code, _, raw) = post(
        &url,
        "deposit",
        Some(sender),
        deposit_body(token, body.clone()),
    )
    .await;
    assert_eq!(code, 200);
    let ack = decode(&raw).expect("ack is CBOR");
    assert_eq!(map_field(&ack, 1), Value::Uint(1));
    match map_field(&ack, 2) {
        Value::Bytes(sig) => assert!(!sig.is_empty(), "the signature is present"),
        _ => panic!("sig is bytes"),
    }
    match map_field(&ack, 3) {
        Value::Uint(bucket) => assert!(bucket > 0, "the time bucket returns"),
        _ => panic!("time bucket is a uint"),
    }

    // A byte-identical re-deposit keeps the sequence.
    let (code, _, raw) = post(
        &url,
        "deposit",
        Some(sender),
        deposit_body(token, body.clone()),
    )
    .await;
    assert_eq!(code, 200);
    let again = decode(&raw).unwrap();
    assert_eq!(map_field(&again, 1), Value::Uint(1), "dedupe keeps seq 1");

    // Fetch with the device capability: one entry, cursor 1.
    let fetch = encode(&Value::Map(vec![
        (Value::Uint(1), Value::Bytes(token.to_vec())),
        (Value::Uint(3), Value::Uint(0)),
    ]))
    .unwrap();
    let (code, _, raw) = post(&url, "fetch", Some(device), fetch.clone()).await;
    assert_eq!(code, 200);
    let page = decode(&raw).unwrap();
    match map_field(&page, 1) {
        Value::Array(entries) => assert_eq!(entries.len(), 1),
        _ => panic!("entries is an array"),
    }
    assert_eq!(map_field(&page, 2), Value::Uint(1), "cursor follows");

    // Fetching with the deposit capability is refused: fetching needs
    // a device capability.
    let (code, _, _) = post(&url, "fetch", Some(sender), fetch.clone()).await;
    assert_eq!(code, 400);

    // Ack with the device capability: the entry is deleted once every
    // bound device has acknowledged it.
    let ackreq = encode(&Value::Map(vec![
        (Value::Uint(1), Value::Bytes(token.to_vec())),
        (Value::Uint(3), Value::Uint(1)),
    ]))
    .unwrap();
    let (code, _, _) = post(&url, "ack", Some(device), ackreq).await;
    assert_eq!(code, 200);
    let (code, _, raw) = post(&url, "fetch", Some(device), fetch.clone()).await;
    assert_eq!(code, 200);
    let page = decode(&raw).unwrap();
    match map_field(&page, 1) {
        Value::Array(entries) => assert_eq!(entries.len(), 0, "acked entry is deleted"),
        _ => panic!("entries is an array"),
    }

    // The reserved operation answers not_found.
    let (code, _, _) = post(&url, "prekey-count", Some(device), empty_map().await).await;
    assert_eq!(code, 404, "prekey-count is reserved");

    // The frame ceiling: a body past 1052672 bytes is refused.
    let big = vec![0u8; 1_052_673];
    let (code, _, _) = post(&url, "deposit", Some(sender), deposit_body(token, big)).await;
    assert_eq!(code, 413, "the frame ceiling holds");

    // The hop form registers without a device capability or a token.
    let (code, _, _) = post(
        &url,
        "capability-issue",
        None,
        issue_body(3, cap_hash(&[8u8; 32]), None),
    )
    .await;
    assert_eq!(code, 200, "hop hashes register");
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_stream_is_tunnelled() {
    use futures_util::{SinkExt, StreamExt};
    use std::sync::{Arc, Mutex};

    // The legacy stream: a real WebSocket endpoint that echoes each frame.
    let fake = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(String::new()));
    let seen_by_server = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((socket, _)) = fake.accept().await {
            let seen = Arc::clone(&seen_by_server);
            tokio::spawn(async move {
                let mut ws = match tokio_tungstenite::accept_hdr_async(
                    socket,
                    |req: &http::Request<()>, resp: http::Response<()>| {
                        let auth = req
                            .headers()
                            .get("authorization")
                            .map(|v| v.to_str().unwrap_or(""))
                            .unwrap_or("");
                        *seen.lock().unwrap() = format!("{} {} {auth}", req.method(), req.uri());
                        Ok(resp)
                    },
                )
                .await
                {
                    Ok(ws) => ws,
                    Err(_) => return,
                };
                while let Some(Ok(msg)) = ws.next().await {
                    if ws.send(msg).await.is_err() {
                        return;
                    }
                }
            });
        }
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new().with_legacy(format!("http://{fake_addr}"));
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });

    let request = http::Request::builder()
        .uri(format!("ws://{addr}/v1/stream"))
        .header("Host", addr.to_string())
        .header("Authorization", "Bearer older-client")
        // A fixed 16-byte nonce, as a normal client would send.
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .body(())
        .unwrap();
    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);

    ws.send(tokio_tungstenite::tungstenite::Message::Binary(
        b"spt envelope".to_vec().into(),
    ))
    .await
    .unwrap();
    let echo = ws.next().await.unwrap().unwrap();
    assert_eq!(
        echo,
        tokio_tungstenite::tungstenite::Message::Binary(b"spt envelope".to_vec().into())
    );

    let head = seen.lock().unwrap().clone();
    assert_eq!(head, "GET /v1/stream Bearer older-client");
    ws.close(None).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn legacy_paths_are_forwarded() {
    use axum::{Router, routing::get};

    let fake = Router::new().route(
        "/v1/descriptor",
        get(|| async { ([("x-legacy", "spt")], "legacy descriptor") }),
    );
    let fake_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(fake_listener, fake).await.unwrap() });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new().with_legacy(format!("http://{fake_addr}"));
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });

    let response = ureq::get(&format!("http://{addr}/v1/descriptor"))
        .call()
        .unwrap();
    assert_eq!(response.header("x-legacy"), Some("spt"));
    let mut body = String::new();
    use std::io::Read;
    response.into_reader().read_to_string(&mut body).unwrap();
    assert_eq!(body, "legacy descriptor");
}

/// The client library against the relay, end to end: Bob registers the
/// mailbox he fetches, hands Alice a deposit capability out of band,
/// Alice deposits, Bob receives and acknowledges. Returns when the
/// client crate catches up to this contract.
#[tokio::test(flavor = "multi_thread")]
async fn message_over_http_with_the_client_library() {
    use stillpost_client::{Client, Config, HttpTransport};

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, stillpost_relay::Relay::new().router())
            .await
            .unwrap();
    });
    let url = format!("http://{addr}");
    let base = std::env::temp_dir().join(format!("stillpost-relay-client-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);

    let (mut alice, _phrase_a) =
        Client::setup(Config::new(base.join("alice"), "alice").with_home(&url)).unwrap();
    let (mut bob, _phrase_b) =
        Client::setup(Config::new(base.join("bob"), "bob").with_home(&url)).unwrap();
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();
    let intro = [7u8; 64];
    let psk = [0u8; 32];
    alice
        .open_session(&bob.as_peer().unwrap(), &intro, &psk)
        .unwrap();
    bob.open_session(&alice.as_peer().unwrap(), &intro, &psk)
        .unwrap();

    let transport = HttpTransport::new(&url);
    bob.register_session_mailbox(&alice.as_peer().unwrap(), &transport)
        .unwrap();
    let cap = bob
        .issue_deposit_capability(&alice.as_peer().unwrap(), &transport)
        .unwrap();

    let ack = alice
        .send_text(&bob_id, "hello over http", &transport, &cap)
        .unwrap();
    assert_eq!(ack.seq, 1);

    let dev = bob.device_capability().unwrap();
    let got = bob.receive_from(&alice_id, &transport, &dev).unwrap();
    assert_eq!(got, vec!["hello over http".to_string()]);
    assert!(
        bob.receive_from(&alice_id, &transport, &dev)
            .unwrap()
            .is_empty(),
        "the acknowledged entry is deleted"
    );

    let _ = std::fs::remove_dir_all(base);
}

/// The locator operations answer with the relay error registry (relay
/// cddl `relay-error-code`): an unknown label or token is 9, a record
/// that does not verify is 7, and a body that is not CBOR-typed is 12.
#[tokio::test(flavor = "multi_thread")]
async fn locator_operations_map_onto_the_error_registry() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, stillpost_relay::Relay::new().router())
            .await
            .unwrap();
    });
    let url = format!("http://{addr}");
    let code_of = |raw: &[u8]| map_field(&decode(raw).unwrap(), 1);

    let get = pamp::LocatorGetRequest {
        label: [3u8; 32],
        include_proof: true,
        known_size: None,
    };
    let (status, _, raw) = post(&url, "locator-get", None, encode(&get.to_value()).unwrap()).await;
    assert_eq!(status, 404);
    assert_eq!(code_of(&raw), Value::Uint(9));

    let resolve = encode(&Value::Map(vec![(
        Value::Uint(1),
        Value::Bytes(vec![4u8; 32]),
    )]))
    .unwrap();
    let (status, _, raw) = post(&url, "locator-resolve", None, resolve).await;
    assert_eq!(status, 404);
    assert_eq!(code_of(&raw), Value::Uint(9));

    // A structurally valid record with no valid signature: proof-invalid.
    // Every field is shaped as the strict decoder demands, so the
    // refusal lands on signature verification, not on decoding.
    let (_, root_pk) = pamp::crypto::root_keygen().unwrap();
    let account_id = pamp::crypto::account_id(&root_pk).unwrap();
    let device_id = [0x22u8; 16];
    let sig_pk = {
        let (dev_sk, dev_pk) = pamp::crypto::device_sig_keygen().unwrap();
        let _ = dev_sk;
        dev_pk.to_bytes()
    };
    let kem_pk = pamp::HybridKemPk {
        pk_x: [0x44; 56],
        pk_ml: vec![0x44; 1568],
    };
    let record = pamp::LocatorRecord {
        account_id,
        version: 1,
        devices: vec![device_id],
        homes: vec![pamp::HomeEntry {
            url: url.clone(),
            home_id: [0x33; 32],
            bearer_profile: 1,
            turn_url: String::new(),
            intro_mailbox_token: [0x3a; 32],
        }],
        intro_key: pamp::IntroKey {
            intro_kem_pk: kem_pk.clone(),
            one_time: Vec::new(),
        },
        contact_token: [0x55; 32],
        issued_at: 1_700_000_000,
        root_sig: vec![0x66; 4741],
        kt_proof: pamp::KtProof::placeholder(),
        roster: pamp::Roster {
            account_id,
            version: 1,
            devices: vec![pamp::DeviceEntry {
                device_id,
                sig_pk,
                kem_pk,
                lease_start: 0,
                lease_end: 0,
                role: 1,
                status: 1,
            }],
            root_sig: vec![0x77; 4741],
            signer: 0,
            signer_device: None,
            custody: None,
        },
        signer: 0,
        signer_device: None,
        effective_time: None,
        root_pk: root_pk.to_bytes(),
        token_salt: [0x88; 16],
        roster_chain: Vec::new(),
    };
    let publish = encode(&Value::Map(vec![(Value::Uint(1), record.to_value())])).unwrap();
    let (status, _, raw) = post(&url, "locator-publish", None, publish).await;
    assert_eq!(status, 400);
    assert_eq!(code_of(&raw), Value::Uint(7));

    // Not CBOR-typed: unsupported-media-type, code 12.
    let target = format!("{url}/pamp/v1/locator-get");
    let raw = tokio::task::spawn_blocking(move || {
        let response = match ureq::post(&target)
            .set("Content-Type", "application/json")
            .send_bytes(b"{}")
        {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("request failed: {e}"),
        };
        assert_eq!(response.status(), 415);
        let mut raw = Vec::new();
        response.into_reader().read_to_end(&mut raw).unwrap();
        raw
    })
    .await
    .unwrap();
    assert_eq!(code_of(&raw), Value::Uint(12));
}

/// The proxy is faithful for legacy control traffic: a large POST body
/// arrives intact, the client address the Fly edge stamps reaches the
/// legacy relay (it rate-limits on it), repeated response headers all
/// come back, and the legacy relay's own 413 passes through unchanged.
#[tokio::test(flavor = "multi_thread")]
async fn legacy_control_traffic_is_forwarded_faithfully() {
    use axum::extract::DefaultBodyLimit;
    use axum::http::HeaderMap;
    use axum::{Router, routing::post};

    let fake = Router::new()
        .route(
            "/v1/control",
            post(|headers: HeaderMap, body: axum::body::Bytes| async move {
                let ip = headers
                    .get("fly-client-ip")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("none")
                    .to_string();
                (
                    axum::response::AppendHeaders([("set-cookie", "a=1"), ("set-cookie", "b=2")]),
                    format!("{} {ip}", body.len()),
                )
            }),
        )
        .route(
            "/v1/too-big",
            post(|| async {
                (
                    axum::http::StatusCode::PAYLOAD_TOO_LARGE,
                    "legacy says too large",
                )
            }),
        )
        .layer(DefaultBodyLimit::disable());
    let fake_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let fake_addr = fake_listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(fake_listener, fake).await.unwrap() });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new().with_legacy(format!("http://{fake_addr}"));
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });

    let (status, cookies, body) = tokio::task::spawn_blocking(move || {
        // 12 MiB: well under the legacy cap, far over the old buffering.
        let payload = vec![0x5au8; 12 << 20];
        let response = ureq::post(&format!("http://{addr}/v1/control"))
            .set("Content-Type", "application/cbor")
            .set("Fly-Client-IP", "203.0.113.7")
            .send_bytes(&payload)
            .unwrap();
        let status = response.status();
        let cookies: Vec<String> = response
            .all("set-cookie")
            .into_iter()
            .map(str::to_string)
            .collect();
        let mut body = String::new();
        response.into_reader().read_to_string(&mut body).unwrap();
        (status, cookies, body)
    })
    .await
    .unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, format!("{} 203.0.113.7", 12 << 20));
    assert_eq!(cookies, vec!["a=1".to_string(), "b=2".to_string()]);

    let (status, body) = tokio::task::spawn_blocking(move || {
        let response = match ureq::post(&format!("http://{addr}/v1/too-big")).send_bytes(b"x") {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("request failed: {e}"),
        };
        let status = response.status();
        let mut body = String::new();
        response.into_reader().read_to_string(&mut body).unwrap();
        (status, body)
    })
    .await
    .unwrap();
    assert_eq!(status, 413);
    assert_eq!(body, "legacy says too large");
}
