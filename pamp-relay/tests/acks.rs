//! The relay signs deposit acknowledgements. This file verifies a
//! signature the way a client would: fetch the home key, rebuild the
//! signed input, check the composite signature, and reject tampering.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode};
use pamp::crypto::{RootPublicKey, root_verify};
use pamp::{DepositRequest, Envelope};
use sha2::{Digest, Sha512};

const SEED: [u8; 153] = [0x5a; 153];

fn deposit_request(token: [u8; 32], body: Vec<u8>) -> DepositRequest {
    DepositRequest {
        mailbox_token: token,
        capability: token,
        envelope: Envelope {
            mailbox_token: token,
            size_class: 0,
            time_class: 0,
            body,
        },
    }
}

async fn post_deposit(url: &str, token: [u8; 32], body: Vec<u8>) -> Value {
    let req = deposit_request(token, body);
    let auth = format!("PAMP {}", URL_SAFE_NO_PAD.encode(token));
    let bytes = pamp::cbor::encode(&req.to_value()).unwrap();
    let url = url.to_string();
    tokio::task::spawn_blocking(move || {
        let response = ureq::post(&format!("{url}/pamp/v1/deposit"))
            .set("Content-Type", "application/cbor")
            .set("Authorization", &auth)
            .send(bytes.as_slice())
            .expect("deposit succeeds");
        let mut raw = Vec::new();
        response
            .into_reader()
            .read_to_end(&mut raw)
            .expect("ack body reads");
        decode(&raw).expect("ack is CBOR")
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

fn fetch_home_key(url: &str) -> Vec<u8> {
    let url = url.to_string();
    let raw = std::thread::spawn(move || {
        let mut raw = Vec::new();
        ureq::get(&format!("{url}/pamp/v1/home-key"))
            .call()
            .expect("home-key responds")
            .into_reader()
            .read_to_end(&mut raw)
            .expect("home-key body reads");
        raw
    })
    .join()
    .unwrap();
    assert!(!raw.is_empty(), "home key is non-empty");
    raw
}

/// Verifies a deposit ack the way a pinned client would: rebuild the
/// signed input from (home-id, seq, envelope, nearby minute buckets) and
/// check the composite signature.
fn verify_ack(pk: &RootPublicKey, home_id: &[u8; 32], seq: u64, envelope: &[u8], sig: &[u8]) {
    let minute = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60;
    for bucket in [minute, minute - 1, minute + 1] {
        let input = pamp_relay::ack_input(home_id, seq, envelope, bucket);
        if root_verify(pk, &input, sig).is_ok() {
            return;
        }
    }
    panic!("ack signature does not verify against any nearby minute bucket");
}

#[tokio::test(flavor = "multi_thread")]
async fn deposit_ack_is_signed_and_verifies() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(
            listener,
            pamp_relay::Relay::new()
                .with_home_key(&SEED)
                .unwrap()
                .router(),
        )
        .await
        .unwrap();
    });
    let url = format!("http://{addr}");

    let pk_bytes = tokio::task::spawn_blocking({
        let url = url.clone();
        move || fetch_home_key(&url)
    })
    .await
    .unwrap();
    let pk = RootPublicKey::from_bytes(&pk_bytes).expect("home key parses");
    let mut home_id = [0u8; 32];
    home_id.copy_from_slice(&Sha512::digest(&pk_bytes)[..32]);

    let token = [7u8; 32];
    let body = vec![9u8; 100];

    // First deposit: a fresh sequence and a verifiable signature.
    let ack = post_deposit(&url, token, body.clone()).await;
    assert_eq!(map_field(&ack, 1), Value::Uint(1), "first seq is 1");
    let sig = match map_field(&ack, 2) {
        Value::Bytes(sig) => sig,
        _ => panic!("sig is bytes"),
    };
    assert!(!sig.is_empty(), "the ack signature is present");
    verify_ack(&pk, &home_id, 1, &body, &sig);

    // Re-deposit of the same body: same sequence, still signed.
    let again = post_deposit(&url, token, body.clone()).await;
    assert_eq!(map_field(&again, 1), Value::Uint(1), "dedup keeps seq 1");
    let sig2 = match map_field(&again, 2) {
        Value::Bytes(sig) => sig,
        _ => panic!("sig is bytes"),
    };
    verify_ack(&pk, &home_id, 1, &body, &sig2);

    // Tampering with any input byte breaks the signature.
    let input = pamp_relay::ack_input(&home_id, 1, &body, 0);
    assert!(
        root_verify(&pk, &input, &sig).is_err(),
        "a wrong bucket must not verify"
    );
}

#[test]
fn client_and_relay_agree_on_the_ack_input() {
    let home_id = [3u8; 32];
    let env = vec![5u8; 40];
    assert_eq!(
        pamp_relay::ack_input(&home_id, 9, &env, 12345),
        stillpost_client::ack_input(&home_id, 9, &env, 12345),
        "the two ack_input implementations drifted"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_seed_derives_the_same_home_key() {
    async fn serve_and_fetch(relay: pamp_relay::Relay) -> Vec<u8> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let url = format!("http://{addr}");
        let handle = tokio::spawn(async move {
            axum::serve(listener, relay.router()).await.unwrap();
        });
        let raw = tokio::task::spawn_blocking(move || fetch_home_key(&url))
            .await
            .unwrap();
        handle.abort();
        raw
    }

    let a = pamp_relay::Relay::new().with_home_key(&SEED).unwrap();
    let b = pamp_relay::Relay::new().with_home_key(&SEED).unwrap();
    let (ka, kb) = tokio::join!(serve_and_fetch(a), serve_and_fetch(b));
    assert_eq!(ka, kb, "the same seed derives the same home key");
}
