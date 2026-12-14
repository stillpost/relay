//! PAMP state survives a restart: a relay with a store is stopped and a
//! new one opens the same database. Mailboxes, capability hashes,
//! envelopes, acknowledgements, sequence counters and the transparency
//! log (merged leaves, the pending queue, the contact index) all come
//! back, and a client's remembered log head stays consistent across the
//! restart.

use pamp::cbor::{Value, decode, encode};
use pamp::{DepositRequest, Envelope};
use sha2::{Digest, Sha512};
use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport};

const SEED: [u8; 153] = [0x5a; 153];

fn cap_hash(cap: &[u8; 32]) -> [u8; 32] {
    let d = Sha512::digest(cap);
    let mut h = [0u8; 32];
    h.copy_from_slice(&d[..32]);
    h
}

fn temp_dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "stillpost-relay-persist-{}-{name}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Starts a relay over `db`; returns its URL and the server task.
async fn start(db: &std::path::Path, merge_delay: u64) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new()
        .with_home_key(&SEED)
        .unwrap()
        .with_merge_delay(merge_delay)
        .with_store(db)
        .unwrap();
    let task = tokio::spawn(async move {
        axum::serve(listener, relay.router()).await.unwrap();
    });
    (format!("http://{addr}"), task)
}

async fn stop(task: tokio::task::JoinHandle<()>) {
    task.abort();
    let _ = task.await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
}

async fn post(url: &str, op: &str, cap: Option<[u8; 32]>, body: Vec<u8>) -> (u16, Value) {
    let target = format!("{url}/pamp/v1/{op}");
    tokio::task::spawn_blocking(move || {
        use base64::Engine as _;
        let mut call = ureq::post(&target).set("Content-Type", "application/cbor");
        if let Some(cap) = cap {
            let enc = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cap);
            call = call.set("Authorization", &format!("PAMP {enc}"));
        }
        let response = match call.send_bytes(&body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => panic!("request failed: {e}"),
        };
        let status = response.status();
        let mut raw = Vec::new();
        use std::io::Read;
        response.into_reader().read_to_end(&mut raw).unwrap();
        (status, decode(&raw).unwrap_or(Value::Map(Vec::new())))
    })
    .await
    .unwrap()
}

fn field(v: &Value, k: u64) -> Value {
    v.map_get(&Value::Uint(k)).cloned().expect("field present")
}

fn issue(scope: u64, hash: [u8; 32], token: [u8; 32]) -> Vec<u8> {
    encode(&Value::Map(vec![
        (Value::Uint(2), Value::Bytes(token.to_vec())),
        (Value::Uint(3), Value::Uint(scope)),
        (Value::Uint(4), Value::Uint(0)),
        (Value::Uint(5), Value::Bytes(hash.to_vec())),
    ]))
    .unwrap()
}

fn deposit(token: [u8; 32], body: Vec<u8>) -> Vec<u8> {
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

fn fetch(token: [u8; 32]) -> Vec<u8> {
    encode(&Value::Map(vec![
        (Value::Uint(1), Value::Bytes(token.to_vec())),
        (Value::Uint(3), Value::Uint(0)),
    ]))
    .unwrap()
}

fn ack(token: [u8; 32], seq: u64) -> Vec<u8> {
    encode(&Value::Map(vec![
        (Value::Uint(1), Value::Bytes(token.to_vec())),
        (Value::Uint(3), Value::Uint(seq)),
    ]))
    .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn mailboxes_survive_a_restart() {
    let dir = temp_dir("mailboxes");
    let db = dir.join("pamp.db");
    let token = [7u8; 32];
    let device = [1u8; 32];
    let sender = [2u8; 32];

    let (url, task) = start(&db, 0).await;
    assert_eq!(
        post(
            &url,
            "capability-issue",
            Some(device),
            issue(2, cap_hash(&device), token)
        )
        .await
        .0,
        200
    );
    assert_eq!(
        post(
            &url,
            "capability-issue",
            Some(device),
            issue(1, cap_hash(&sender), token)
        )
        .await
        .0,
        200
    );
    let (code, a1) = post(
        &url,
        "deposit",
        Some(sender),
        deposit(token, vec![1u8; 100]),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(field(&a1, 1), Value::Uint(1));
    let (code, a2) = post(
        &url,
        "deposit",
        Some(sender),
        deposit(token, vec![2u8; 100]),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(field(&a2, 1), Value::Uint(2));
    assert_eq!(post(&url, "ack", Some(device), ack(token, 1)).await.0, 200);
    stop(task).await;

    // A new relay over the same database.
    let (url, task) = start(&db, 0).await;
    // The acknowledged envelope stays gone; the other one is back.
    let (code, page) = post(&url, "fetch", Some(device), fetch(token)).await;
    assert_eq!(code, 200);
    match field(&page, 1) {
        Value::Array(entries) => {
            assert_eq!(entries.len(), 1);
            assert_eq!(field(&entries[0], 1), Value::Uint(2));
        }
        _ => panic!("entries is an array"),
    }
    // The deposit capability hash survived, and so did the counter.
    let (code, a3) = post(
        &url,
        "deposit",
        Some(sender),
        deposit(token, vec![3u8; 100]),
    )
    .await;
    assert_eq!(code, 200);
    assert_eq!(field(&a3, 1), Value::Uint(3), "the sequence continues");
    // An unregistered capability is still refused.
    assert_eq!(
        post(
            &url,
            "deposit",
            Some([9u8; 32]),
            deposit(token, vec![4u8; 100])
        )
        .await
        .0,
        400
    );
    // Deleting the mailbox is durable too.
    let del = encode(&Value::Map(vec![(
        Value::Uint(2),
        Value::Bytes(token.to_vec()),
    )]))
    .unwrap();
    assert_eq!(post(&url, "mailbox-delete", Some(device), del).await.0, 200);
    stop(task).await;

    let (url, task) = start(&db, 0).await;
    let (_, page) = post(&url, "fetch", Some(device), fetch(token)).await;
    match field(&page, 1) {
        Value::Array(entries) => assert!(entries.is_empty(), "the deleted mailbox stays deleted"),
        _ => panic!("entries is an array"),
    }
    stop(task).await;
    let _ = std::fs::remove_dir_all(dir);
}

fn home(url: &str) -> stillpost_client::protocol::HomeEntry {
    let pk = HttpTransport::new(url).home_key().unwrap();
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(&pk)[..32]);
    stillpost_client::protocol::HomeEntry {
        url: url.to_string(),
        home_id,
        bearer_profile: 1,
        turn_url: String::new(),
        intro_mailbox_token: [0x3c; 32],
    }
}

fn client(
    dir: &std::path::Path,
    name: &str,
    url: &str,
) -> (Client, stillpost_client::RootAuthority) {
    let (authority, _phrase) = stillpost_client::RootAuthority::generate().unwrap();
    let client =
        Client::join(Config::new(dir.join(name), name).with_home(url), &authority).unwrap();
    (client, authority)
}

#[tokio::test(flavor = "multi_thread")]
async fn the_transparency_log_survives_a_restart() {
    let dir = temp_dir("log");
    let db = dir.join("pamp.db");

    let (url, task) = start(&db, 0).await;
    let transport = HttpTransport::new(&url);
    let (mut bob, bob_authority) = client(&dir, "bob", &url);
    let (mut alice, _) = client(&dir, "alice", &url);
    bob.locator(&bob_authority, 1, home(&url)).unwrap();
    bob.register_intro_mailbox(&transport).unwrap();
    bob.publish_locator(&transport).unwrap();
    let code = bob.contact_code().unwrap();
    let before = alice.lookup(&code, &transport).unwrap();
    assert_eq!(before.record.version, 1);
    let remembered = alice.kt_heads.values().next().unwrap().clone();
    stop(task).await;

    // After the restart the same code resolves, the record is still in
    // the log, and the head is consistent with the one Alice remembered
    // (same size, same root: leaves are rebuilt from the records).
    let (url, task) = start(&db, 0).await;
    let transport = HttpTransport::new(&url);
    let after = alice.lookup(&code, &transport).unwrap();
    assert_eq!(after.record.version, 1);
    assert_eq!(alice.kt_heads.values().next().unwrap(), &remembered);
    // The version rule still sees version 1.
    assert!(
        bob.publish_locator(&transport).is_err(),
        "version 1 is still logged"
    );
    // First contact still works end to end after the restart.
    alice
        .send_first_message(&after.record, &code, "after the restart", &transport)
        .unwrap();
    let got = bob.receive_intro(&transport).unwrap();
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, "after the restart");
    stop(task).await;
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_pending_record_survives_a_restart() {
    let dir = temp_dir("pending");
    let db = dir.join("pamp.db");

    let (url, task) = start(&db, 24 * 60 * 60).await;
    let transport = HttpTransport::new(&url);
    let (mut bob, bob_authority) = client(&dir, "bob", &url);
    bob.locator(&bob_authority, 1, home(&url)).unwrap();
    let published = bob.publish_locator(&transport).unwrap();
    assert_eq!(published[0].expected_size, 1);
    stop(task).await;

    // Still pending after the restart: the same version is stale, and
    // nothing is served yet.
    let (url, task) = start(&db, 24 * 60 * 60).await;
    let transport = HttpTransport::new(&url);
    assert!(
        bob.publish_locator(&transport).is_err(),
        "the pending version survived"
    );
    let (mut alice, _) = client(&dir, "alice", &url);
    assert!(
        alice
            .lookup(&bob.contact_code().unwrap(), &transport)
            .is_err()
    );
    stop(task).await;
    let _ = std::fs::remove_dir_all(dir);
}
