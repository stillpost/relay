//! Onion forwarding end to end (onion draft; relay operation 12): a
//! sender reads two hops' signed records, obtains single-use onion
//! capabilities in hop form, builds a two-hop onion around an ordinary
//! deposit, and the recipient home stores the envelope. Replays and
//! garbage are dropped with the same answer as success, the forwarded
//! layer keeps the size it arrived with, and the hop rate-limits.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::State;
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::crypto::{KemPublicKey, RootPublicKey, root_verify};
use pamp::onion::{Hop, build};
use pamp::{DepositRequest, Envelope, FetchRequest};
use sha2::{Digest, Sha512};

fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    let d = Sha512::digest(cap);
    let mut h = [0u8; 32];
    h.copy_from_slice(&d[..32]);
    h
}

/// Starts a relay whose public URL is its own address: the listener is
/// bound first so the URL is known before the relay is built.
async fn start(relay: stillpost_relay::Relay) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let url = format!("http://{addr}");
    let relay = relay.with_public_url(url.clone()).with_insecure_outbound();
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    url
}

/// POSTs a body, returning status, body and any Retry-After.
async fn post_raw(
    url: &str,
    path: &str,
    auth: Option<[u8; 32]>,
    body: Vec<u8>,
) -> (u16, Vec<u8>, Option<String>) {
    let target = format!("{url}{path}");
    tokio::task::spawn_blocking(move || {
        let mut call = ureq::post(&target).set("Content-Type", "application/cbor");
        if let Some(cap) = auth {
            call = call.set(
                "Authorization",
                &format!("PAMP {}", URL_SAFE_NO_PAD.encode(cap)),
            );
        }
        let r = match call.send_bytes(&body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("transport: {e}"),
        };
        let status = r.status();
        let retry = r.header("Retry-After").map(str::to_string);
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut r.into_reader(), &mut out).unwrap();
        (status, out, retry)
    })
    .await
    .unwrap()
}

async fn get_raw(url: &str, path: &str) -> (u16, Vec<u8>) {
    let target = format!("{url}{path}");
    tokio::task::spawn_blocking(move || {
        let r = match ureq::get(&target).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("transport: {e}"),
        };
        let status = r.status();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut r.into_reader(), &mut out).unwrap();
        (status, out)
    })
    .await
    .unwrap()
}

/// Reads and verifies a hop record: the hop's address and channel key,
/// signed by its home key.
async fn hop_key(url: &str) -> KemPublicKey {
    let (status, pk) = get_raw(url, "/pamp/v1/home-key").await;
    assert_eq!(status, 200);
    let home = RootPublicKey::from_bytes(&pk).unwrap();
    let (status, body) = get_raw(url, "/pamp/v1/hop-record").await;
    assert_eq!(status, 200);
    let Value::Map(outer) = decode(&body).unwrap() else {
        panic!()
    };
    let record = outer[0].1.clone();
    let Value::Bytes(sig) = outer[1].1.clone() else {
        panic!()
    };
    root_verify(&home, &encode(&record).unwrap(), &sig).expect("the hop record verifies");
    let Value::Map(fields) = record else { panic!() };
    assert_eq!(fields[0].1, Value::Text("pamp/hop/1".into()));
    assert_eq!(fields[1].1, Value::Text(url.to_string()));
    let Value::Bytes(key) = fields[2].1.clone() else {
        panic!()
    };
    KemPublicKey::from_bytes(&key).unwrap()
}

/// A single-use onion capability, issued in hop form (scope 3).
async fn onion_cap(url: &str, cap: [u8; 32]) {
    let body = encode(&Value::Map(vec![
        (Value::Uint(3), Value::Uint(3)),
        (Value::Uint(4), Value::Uint(0)),
        (Value::Uint(5), Value::Bytes(cap_hash(&cap).to_vec())),
    ]))
    .unwrap();
    assert_eq!(
        post_raw(url, "/pamp/v1/capability-issue", None, body)
            .await
            .0,
        200
    );
}

fn deposit(token: [u8; 32], snd: [u8; 32], body: Vec<u8>) -> DepositRequest {
    DepositRequest {
        mailbox_token: token,
        capability: Some(snd),
        envelope: Envelope {
            mailbox_token: token,
            size_class: 0,
            time_class: 0,
            body,
        },
    }
}

async fn fetched(home: &str, dev: [u8; 32], token: [u8; 32]) -> usize {
    let body = encode(
        &FetchRequest {
            mailbox_token: token,
            capability: None,
            from_counter: 0,
        }
        .to_value(),
    )
    .unwrap();
    let (status, out, _) = post_raw(home, "/pamp/v1/fetch", Some(dev), body).await;
    assert_eq!(status, 200);
    let Value::Map(m) = decode(&out).unwrap() else {
        panic!()
    };
    match &m.iter().find(|(k, _)| *k == Value::Uint(1)).unwrap().1 {
        Value::Array(a) => a.len(),
        _ => panic!(),
    }
}

async fn arrived(home: &str, dev: [u8; 32], token: [u8; 32], n: usize) -> bool {
    for _ in 0..60 {
        if fetched(home, dev, token).await >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn a_two_hop_onion_reaches_the_home_and_replays_do_not() {
    let hop1 = start(stillpost_relay::Relay::new()).await;
    let hop2 = start(stillpost_relay::Relay::new()).await;
    let home = start(stillpost_relay::Relay::new()).await;

    // The recipient's mailbox, with a delivery capability for the sender.
    let (dev, snd, token) = ([0x81; 32], [0x82; 32], [0x83; 32]);
    let issue = |scope: u64, hash: [u8; 32]| {
        encode(&Value::Map(vec![
            (Value::Uint(2), Value::Bytes(token.to_vec())),
            (Value::Uint(3), Value::Uint(scope)),
            (Value::Uint(4), Value::Uint(0)),
            (Value::Uint(5), Value::Bytes(hash.to_vec())),
        ]))
        .unwrap()
    };
    post_raw(
        &home,
        "/pamp/v1/capability-issue",
        Some(dev),
        issue(2, cap_hash(&[0x84; 32])),
    )
    .await;
    post_raw(
        &home,
        "/pamp/v1/capability-issue",
        Some(dev),
        issue(1, cap_hash(&snd)),
    )
    .await;

    let (k1, k2) = (hop_key(&hop1).await, hop_key(&hop2).await);
    let (c1, c2) = ([0x91; 32], [0x92; 32]);
    onion_cap(&hop1, c1).await;
    onion_cap(&hop2, c2).await;
    let hops = |c1, c2| {
        vec![
            Hop {
                channel_key: k1.clone(),
                capability: c1,
                next: hop2.as_bytes().to_vec(),
            },
            Hop {
                channel_key: k2.clone(),
                capability: c2,
                next: home.as_bytes().to_vec(),
            },
        ]
    };
    let onion = build(
        &hops(c1, c2),
        &deposit(token, snd, vec![0x44; 120]),
        vec![0; 3000],
    )
    .unwrap();
    let bytes = encode(&onion.to_value()).unwrap();

    let (status, body, _) = post_raw(&hop1, "/pamp/v1/onion-forward", None, bytes.clone()).await;
    assert_eq!(status, 200);
    assert_eq!(decode(&body).unwrap(), Value::Map(vec![]));
    assert!(
        arrived(&home, dev, token, 1).await,
        "the envelope reached the home"
    );

    // The same capabilities again, on a new onion: refused at hop 1 (the
    // capability is used), with the same 200.
    let again = build(
        &hops(c1, c2),
        &deposit(token, snd, vec![0x45; 120]),
        vec![0; 3000],
    )
    .unwrap();
    let (status, _, _) = post_raw(
        &hop1,
        "/pamp/v1/onion-forward",
        None,
        encode(&again.to_value()).unwrap(),
    )
    .await;
    assert_eq!(status, 200, "a replay gets the answer success gets");
    // Garbage too.
    let (status, _, _) = post_raw(&hop1, "/pamp/v1/onion-forward", None, vec![0xa0]).await;
    assert_eq!(status, 200, "garbage gets the answer success gets");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        fetched(&home, dev, token).await,
        1,
        "neither reached the home"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_forwarded_layer_keeps_its_size() {
    // A recorder stands in for hop 2: it notes the size of what hop 1
    // forwards to it.
    let seen: Arc<Mutex<Vec<usize>>> = Arc::new(Mutex::new(Vec::new()));
    async fn record(
        State(seen): State<Arc<Mutex<Vec<usize>>>>,
        body: axum::body::Bytes,
    ) -> Vec<u8> {
        seen.lock().unwrap().push(body.len());
        vec![0xa0]
    }
    let app = Router::new()
        .route("/pamp/v1/onion-forward", post(record))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let recorder = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let hop1 = start(stillpost_relay::Relay::new()).await;
    let k1 = hop_key(&hop1).await;
    let (_, k2) = pamp::crypto::kem_keygen().unwrap();
    onion_cap(&hop1, [0xa1; 32]).await;
    let onion = build(
        &[
            Hop {
                channel_key: k1,
                capability: [0xa1; 32],
                next: recorder.as_bytes().to_vec(),
            },
            Hop {
                channel_key: k2,
                capability: [0xa2; 32],
                next: b"http://home.invalid".to_vec(),
            },
        ],
        &deposit([1; 32], [2; 32], vec![3; 200]),
        vec![0; 5000],
    )
    .unwrap();
    let bytes = encode(&onion.to_value()).unwrap();
    post_raw(&hop1, "/pamp/v1/onion-forward", None, bytes.clone()).await;
    for _ in 0..60 {
        if !seen.lock().unwrap().is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let got = seen.lock().unwrap().clone();
    assert_eq!(got.len(), 1, "hop 1 forwarded once");
    assert!(
        got[0] == bytes.len() || got[0] + 1 == bytes.len(),
        "forwarded {} bytes, received {}",
        got[0],
        bytes.len()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hop_rate_limits_by_source_and_says_when_to_retry() {
    let hop = start(stillpost_relay::Relay::new().with_rate_limit(3)).await;
    for _ in 0..3 {
        assert_eq!(
            post_raw(&hop, "/pamp/v1/onion-forward", None, vec![0xa0])
                .await
                .0,
            200
        );
    }
    let (status, body, retry) = post_raw(&hop, "/pamp/v1/onion-forward", None, vec![0xa0]).await;
    assert_eq!(status, 429);
    assert!(retry.is_some(), "a 429 carries Retry-After");
    let Value::Map(m) = decode(&body).unwrap() else {
        panic!()
    };
    assert_eq!(
        m[0],
        (Value::Uint(1), Value::Uint(6)),
        "relay error 6, rate_limited"
    );
    // The hop-form issue shares the limit.
    let issue = encode(&Value::Map(vec![
        (Value::Uint(3), Value::Uint(3)),
        (Value::Uint(4), Value::Uint(0)),
        (Value::Uint(5), Value::Bytes(vec![7; 32])),
    ]))
    .unwrap();
    assert_eq!(
        post_raw(&hop, "/pamp/v1/capability-issue", None, issue)
            .await
            .0,
        429
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_public_url_no_hop_record() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let relay = stillpost_relay::Relay::new();
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    assert_eq!(get_raw(&url, "/pamp/v1/hop-record").await.0, 404);
}
