//! Push wake-up over HTTP (https draft, "Push wake-up"): distinct
//! random wake tokens bound to the subscribing device, a content-free
//! wake-up per deposit, gone subscriptions dropped, revocation taking
//! subscriptions with it, and all of it surviving a restart.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::routing::post;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::{DepositRequest, Envelope, PushSubscribeRequest, PushSubscribeResponse};
use sha2::{Digest, Sha512};

fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    let d = Sha512::digest(cap);
    let mut h = [0u8; 32];
    h.copy_from_slice(&d[..32]);
    h
}

fn issue_body(token: [u8; 32], scope: u64, hash: [u8; 32]) -> Vec<u8> {
    encode(&Value::Map(vec![
        (Value::Uint(2), Value::Bytes(token.to_vec())),
        (Value::Uint(3), Value::Uint(scope)),
        (Value::Uint(4), Value::Uint(0)),
        (Value::Uint(5), Value::Bytes(hash.to_vec())),
    ]))
    .unwrap()
}

fn deposit_body(token: [u8; 32], body: Vec<u8>) -> Vec<u8> {
    encode(
        &DepositRequest {
            mailbox_token: token,
            capability: None,
            envelope: Envelope {
                mailbox_token: token,
                size_class: 0,
                time_class: 0,
                body,
            },
        }
        .to_value(),
    )
    .unwrap()
}

fn subscribe_body(endpoint: &str) -> Vec<u8> {
    encode(
        &PushSubscribeRequest {
            capability: None,
            endpoint: endpoint.into(),
            keys: vec![7; 81],
        }
        .to_value(),
    )
    .unwrap()
}

async fn post_op(url: &str, op: &str, auth: [u8; 32], body: Vec<u8>) -> (u16, Vec<u8>) {
    let target = format!("{url}/pamp/v1/{op}");
    tokio::task::spawn_blocking(move || {
        let call = ureq::post(&target)
            .set("Content-Type", "application/cbor")
            .set(
                "Authorization",
                &format!("PAMP {}", URL_SAFE_NO_PAD.encode(auth)),
            );
        let response = match call.send_bytes(&body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("transport: {e}"),
        };
        let status = response.status();
        let mut out = Vec::new();
        std::io::Read::read_to_end(&mut response.into_reader(), &mut out).unwrap();
        (status, out)
    })
    .await
    .unwrap()
}

async fn subscribe(url: &str, dev: [u8; 32], endpoint: &str) -> (u16, Option<Vec<u8>>) {
    let (status, body) = post_op(url, "push-subscribe", dev, subscribe_body(endpoint)).await;
    if status != 200 {
        return (status, None);
    }
    let resp = PushSubscribeResponse::from_value(&decode(&body).unwrap()).unwrap();
    (status, Some(resp.wake_token))
}

/// What the fake push service saw: (path id, body length, TTL header).
type Seen = Arc<Mutex<Vec<(String, usize, Option<String>)>>>;

async fn push_service() -> (String, Seen) {
    let seen: Seen = Arc::new(Mutex::new(Vec::new()));
    async fn ok(
        State(seen): State<Seen>,
        Path(id): Path<String>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> StatusCode {
        let ttl = headers
            .get("ttl")
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);
        seen.lock().unwrap().push((id, body.len(), ttl));
        StatusCode::CREATED
    }
    async fn gone(
        State(seen): State<Seen>,
        Path(id): Path<String>,
        headers: HeaderMap,
        body: axum::body::Bytes,
    ) -> StatusCode {
        let _ = headers;
        seen.lock()
            .unwrap()
            .push((format!("gone-{id}"), body.len(), None));
        StatusCode::GONE
    }
    let app = Router::new()
        .route("/push/{id}", post(ok))
        .route("/gone/{id}", post(gone))
        .with_state(seen.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), seen)
}

async fn start(relay: stillpost_relay::Relay) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    format!("http://{addr}")
}

fn count(seen: &Seen, id: &str) -> usize {
    seen.lock()
        .unwrap()
        .iter()
        .filter(|(i, _, _)| i == id)
        .count()
}

/// Waits (briefly) until `id` has been woken `n` times.
async fn woken(seen: &Seen, id: &str, n: usize) -> bool {
    for _ in 0..100 {
        if count(seen, id) >= n {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    false
}

#[tokio::test(flavor = "multi_thread")]
async fn wake_ups_are_per_device_content_free_and_durable() {
    let dir = std::env::temp_dir().join(format!("stillpost-relay-push-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("pamp.db");
    let (push_url, seen) = push_service().await;

    let url = start(
        stillpost_relay::Relay::new()
            .with_insecure_push()
            .with_store(&db)
            .unwrap(),
    )
    .await;
    let dev = [0x11; 32];
    let snd = [0x22; 32];
    let token = [0x33; 32];
    // The mailbox exists, with a device and a deposit capability.
    assert_eq!(
        post_op(
            &url,
            "capability-issue",
            dev,
            issue_body(token, 2, cap_hash(&[0x12; 32]))
        )
        .await
        .0,
        200
    );
    assert_eq!(
        post_op(
            &url,
            "capability-issue",
            dev,
            issue_body(token, 1, cap_hash(&snd))
        )
        .await
        .0,
        200
    );

    // A capability bound to no mailbox cannot subscribe.
    let (status, _) = subscribe(&url, [0x99; 32], &format!("{push_url}/push/x")).await;
    assert_eq!(status, 400, "an unbound capability is refused");

    // Two subscriptions: distinct, random, non-zero tokens.
    let (_, a) = subscribe(&url, dev, &format!("{push_url}/push/a")).await;
    let (_, b) = subscribe(&url, dev, &format!("{push_url}/push/b")).await;
    let (a, b) = (a.unwrap(), b.unwrap());
    assert_eq!(a.len(), 32);
    assert_ne!(a, b, "each subscription has its own wake token");
    assert_ne!(a, vec![0u8; 32]);

    // A deposit wakes both, with an empty body and a TTL.
    assert_eq!(
        post_op(&url, "deposit", snd, deposit_body(token, vec![1; 40]))
            .await
            .0,
        200
    );
    assert!(woken(&seen, "a", 1).await && woken(&seen, "b", 1).await);
    for (_, len, ttl) in seen.lock().unwrap().iter() {
        assert_eq!(*len, 0, "a wake-up carries no envelope data");
        assert!(ttl.is_some(), "a wake-up carries a TTL");
    }
    // The same envelope again is a duplicate: nothing new, no wake-up.
    post_op(&url, "deposit", snd, deposit_body(token, vec![1; 40])).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count(&seen, "a"), 1, "a duplicate deposit wakes nobody");

    // Resubscribing the same endpoint replaces, not duplicates.
    let (_, a2) = subscribe(&url, dev, &format!("{push_url}/push/a")).await;
    assert_ne!(a2.unwrap(), a);
    // A gone endpoint is dropped after the push service says 410.
    subscribe(&url, dev, &format!("{push_url}/gone/g")).await;
    post_op(&url, "deposit", snd, deposit_body(token, vec![2; 40])).await;
    assert!(woken(&seen, "a", 2).await && woken(&seen, "gone-g", 1).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(count(&seen, "a"), 2, "one wake per subscription");

    // A restart from the store keeps the subscriptions (and not the
    // gone one).
    let url = start(
        stillpost_relay::Relay::new()
            .with_insecure_push()
            .with_store(&db)
            .unwrap(),
    )
    .await;
    post_op(&url, "deposit", snd, deposit_body(token, vec![3; 40])).await;
    assert!(woken(&seen, "a", 3).await && woken(&seen, "b", 3).await);
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        count(&seen, "gone-g"),
        1,
        "the gone subscription stayed gone"
    );

    // Revoking the device capability takes its subscriptions with it.
    let revoke = encode(&Value::Map(vec![(
        Value::Uint(2),
        Value::Bytes(cap_hash(&dev).to_vec()),
    )]))
    .unwrap();
    assert_eq!(post_op(&url, "capability-revoke", dev, revoke).await.0, 200);
    post_op(&url, "deposit", snd, deposit_body(token, vec![4; 40])).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(count(&seen, "a"), 3, "a revoked device is not woken");
    assert_eq!(count(&seen, "b"), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deployed_home_refuses_private_endpoints() {
    let url = start(stillpost_relay::Relay::new()).await;
    let dev = [0x41; 32];
    let token = [0x42; 32];
    post_op(
        &url,
        "capability-issue",
        dev,
        issue_body(token, 2, cap_hash(&[0x43; 32])),
    )
    .await;
    for endpoint in [
        "http://push.example/x",
        "https://127.0.0.1/x",
        "https://10.0.0.8/x",
        "https://[::1]/x",
    ] {
        let (status, _) = subscribe(&url, dev, endpoint).await;
        assert_eq!(status, 400, "{endpoint} is refused");
    }
    let (status, tok) = subscribe(&url, dev, "https://push.example/ok").await;
    assert_eq!(status, 200);
    assert_eq!(tok.unwrap().len(), 32);
}
