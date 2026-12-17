//! The exposed and deviating home (relay draft): the canary and seizure
//! disclosures a home signs, published at `GET /pamp/v1/canary` and
//! `GET /pamp/v1/disclosures`, the operator command path through the
//! store, and the retention limit on envelopes nobody fetches.

use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::crypto::RootPublicKey;
use pamp::{
    CANARY_DEADLINE_BUCKETS, DepositRequest, Envelope, FetchRequest, SignedStatement, Statement,
};
use sha2::{Digest, Sha512};

const SEED: [u8; 153] = [0x6b; 153];

fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    let d = Sha512::digest(cap);
    let mut h = [0u8; 32];
    h.copy_from_slice(&d[..32]);
    h
}

fn now_bucket() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60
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

fn fetch_body(token: [u8; 32]) -> Vec<u8> {
    encode(
        &FetchRequest {
            mailbox_token: token,
            capability: None,
            from_counter: 0,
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
        read(match call.send_bytes(&body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("transport: {e}"),
        })
    })
    .await
    .unwrap()
}

async fn get(url: &str, path: &str) -> (u16, Vec<u8>) {
    let target = format!("{url}{path}");
    tokio::task::spawn_blocking(move || {
        read(match ureq::get(&target).call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("transport: {e}"),
        })
    })
    .await
    .unwrap()
}

fn read(response: ureq::Response) -> (u16, Vec<u8>) {
    let status = response.status();
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut response.into_reader(), &mut out).unwrap();
    (status, out)
}

async fn start(relay: stillpost_relay::Relay) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });
    format!("http://{addr}")
}

async fn home_key(url: &str) -> RootPublicKey {
    let (status, pk) = get(url, "/pamp/v1/home-key").await;
    assert_eq!(status, 200);
    RootPublicKey::from_bytes(&pk).unwrap()
}

/// The number of envelopes a fetch returns (fetch-response field 1).
async fn fetched(url: &str, dev: [u8; 32], token: [u8; 32]) -> usize {
    let (status, body) = post_op(url, "fetch", dev, fetch_body(token)).await;
    assert_eq!(status, 200);
    match decode(&body).unwrap() {
        Value::Map(m) => match m.iter().find(|(k, _)| *k == Value::Uint(1)) {
            Some((_, Value::Array(a))) => a.len(),
            other => panic!("fetch response field 1: {other:?}"),
        },
        other => panic!("fetch response: {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_canary_is_signed_served_and_checkable() {
    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    let url = start(relay).await;
    // No canary yet: not_found, which a client must treat as late.
    assert_eq!(get(&url, "/pamp/v1/canary").await.0, 404);

    let relay = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    relay
        .publish_statement(Statement::Canary {
            bucket: now_bucket(),
            sequence: 1,
            previous: [0u8; 32],
        })
        .unwrap();
    let url = start(relay).await;
    let pk = home_key(&url).await;
    let (status, body) = get(&url, "/pamp/v1/canary").await;
    assert_eq!(status, 200);
    let canary = SignedStatement::decode(&body).unwrap();
    canary.verify(&pk).unwrap();
    assert!(canary.canary_is_current(now_bucket(), CANARY_DEADLINE_BUCKETS));
    assert!(
        !canary.canary_is_current(
            now_bucket() + CANARY_DEADLINE_BUCKETS + 1,
            CANARY_DEADLINE_BUCKETS
        ),
        "a canary past the 48-hour deadline is late"
    );
    // No disclosures: an empty array.
    let (status, body) = get(&url, "/pamp/v1/disclosures").await;
    assert_eq!(status, 200);
    assert_eq!(decode(&body).unwrap(), Value::Array(vec![]));
}

#[tokio::test(flavor = "multi_thread")]
async fn operator_statements_reach_the_running_home_and_burn_mailboxes() {
    let dir = std::env::temp_dir().join(format!("stillpost-relay-stmt-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("pamp.db");
    let url = start(
        stillpost_relay::Relay::new()
            .with_home_key(&SEED)
            .unwrap()
            .with_store(&db)
            .unwrap()
            .with_maintenance_interval(Duration::from_millis(100)),
    )
    .await;
    let pk = home_key(&url).await;
    let (dev, snd) = ([0x51; 32], [0x52; 32]);
    let (burned, kept) = ([0x53; 32], [0x54; 32]);
    for token in [burned, kept] {
        assert_eq!(
            post_op(
                &url,
                "capability-issue",
                dev,
                issue_body(token, 2, cap_hash(&[0x55; 32]))
            )
            .await
            .0,
            200
        );
        post_op(
            &url,
            "capability-issue",
            dev,
            issue_body(token, 1, cap_hash(&snd)),
        )
        .await;
        assert_eq!(
            post_op(&url, "deposit", snd, deposit_body(token, vec![9; 30]))
                .await
                .0,
            200
        );
    }

    // The operator command: a second Relay on the same store and key,
    // as `stillpost-relay canary` and `disclose` build it.
    let operator = stillpost_relay::Relay::new()
        .with_home_key(&SEED)
        .unwrap()
        .with_store(&db)
        .unwrap();
    operator
        .publish_statement(Statement::Canary {
            bucket: now_bucket(),
            sequence: 1,
            previous: [0u8; 32],
        })
        .unwrap();
    operator
        .publish_statement(Statement::Seizure {
            tokens: vec![burned],
            bucket: now_bucket(),
        })
        .unwrap();
    drop(operator);

    // The server picks both up on its next maintenance pass.
    let mut served = false;
    for _ in 0..50 {
        if get(&url, "/pamp/v1/canary").await.0 == 200 {
            served = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(served, "the running home serves the operator's canary");
    tokio::time::sleep(Duration::from_millis(250)).await;
    let (_, body) = get(&url, "/pamp/v1/disclosures").await;
    let Value::Array(items) = decode(&body).unwrap() else {
        panic!("disclosures is an array")
    };
    assert_eq!(items.len(), 1);
    let disclosure = SignedStatement::from_value(&items[0]).unwrap();
    disclosure.verify(&pk).unwrap();
    assert_eq!(
        disclosure.statement,
        Statement::Seizure {
            tokens: vec![burned],
            bucket: disclosure.statement.bucket()
        }
    );
    // The burned mailbox and its capabilities are gone; the other stays.
    assert_eq!(
        post_op(&url, "deposit", snd, deposit_body(burned, vec![8; 30]))
            .await
            .0,
        400,
        "a burned mailbox refuses deposits"
    );
    assert_eq!(fetched(&url, dev, kept).await, 1);

    // A restart serves the same statements from the store.
    let url = start(
        stillpost_relay::Relay::new()
            .with_home_key(&SEED)
            .unwrap()
            .with_store(&db)
            .unwrap(),
    )
    .await;
    assert_eq!(get(&url, "/pamp/v1/canary").await.0, 200);
    let (_, body) = get(&url, "/pamp/v1/disclosures").await;
    assert!(matches!(decode(&body).unwrap(), Value::Array(a) if a.len() == 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn envelopes_nobody_fetches_expire_within_two_periods() {
    let dir = std::env::temp_dir().join(format!("stillpost-relay-ret-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("pamp.db");
    let url = start(
        stillpost_relay::Relay::new()
            .with_store(&db)
            .unwrap()
            .with_retention(1)
            .with_maintenance_interval(Duration::from_millis(100)),
    )
    .await;
    let (dev, snd, token) = ([0x61; 32], [0x62; 32], [0x63; 32]);
    post_op(
        &url,
        "capability-issue",
        dev,
        issue_body(token, 2, cap_hash(&[0x64; 32])),
    )
    .await;
    post_op(
        &url,
        "capability-issue",
        dev,
        issue_body(token, 1, cap_hash(&snd)),
    )
    .await;
    post_op(&url, "deposit", snd, deposit_body(token, vec![7; 30])).await;
    assert_eq!(fetched(&url, dev, token).await, 1, "stored at first");

    // Within two periods (plus the tick) the envelope is gone, from the
    // store as well: a restart does not bring it back.
    let mut gone = false;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if fetched(&url, dev, token).await == 0 {
            gone = true;
            break;
        }
    }
    assert!(gone, "the retention limit deleted the envelope");
    let url = start(stillpost_relay::Relay::new().with_store(&db).unwrap()).await;
    assert_eq!(fetched(&url, dev, token).await, 0);
    // The sequence counter survives retention: a new deposit gets seq 2.
    let (_, ack) = post_op(&url, "deposit", snd, deposit_body(token, vec![6; 30])).await;
    let Value::Map(m) = decode(&ack).unwrap() else {
        panic!()
    };
    assert_eq!(m[0], (Value::Uint(1), Value::Uint(2)), "no sequence reuse");
}
