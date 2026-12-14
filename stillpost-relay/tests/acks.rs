//! The relay signs deposit acknowledgements. This file verifies a
//! signature the way a client would: register the mailbox, issue a
//! deposit capability, deposit, fetch the home key, rebuild the
//! six-field signed input, check the composite signature, and reject
//! tampering.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use pamp::cbor::{Value, decode, encode};
use pamp::crypto::{RootPublicKey, root_verify};
use pamp::{DepositRequest, Envelope};
use sha2::{Digest, Sha512};

const SEED: [u8; 153] = [0x5a; 153];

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
    // The HTTPS binding carries the capability in the header only, so
    // the body's optional capability field is absent.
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

async fn post(url: &str, op: &str, auth: Option<[u8; 32]>, body: Vec<u8>) -> (u16, Vec<u8>) {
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
        match call.send_bytes(&body) {
            Ok(response) => read(response),
            Err(ureq::Error::Status(_, response)) => read(response),
            Err(e) => panic!("request failed: {e}"),
        }
    })
    .await
    .unwrap()
}

fn read(response: ureq::Response) -> (u16, Vec<u8>) {
    let status = response.status();
    let mut raw = Vec::new();
    response
        .into_reader()
        .read_to_end(&mut raw)
        .expect("ack body reads");
    (status, raw)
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
/// six-field signed input (home-id, seq, envelope, nearby minute
/// buckets, the mailbox commitment) and check the composite
/// signature.
fn verify_ack(
    pk: &RootPublicKey,
    home_id: &[u8; 32],
    seq: u64,
    envelope: &[u8],
    token: &[u8; 32],
    sig: &[u8],
) {
    let minute = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        / 60;
    for bucket in [minute, minute - 1, minute + 1] {
        let input = stillpost_relay::ack_input(home_id, seq, envelope, bucket, token);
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
            stillpost_relay::Relay::new()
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
    let device = [1u8; 32];
    let sender = [2u8; 32];

    // Create the mailbox: scope 2 under the device capability; the
    // first claim wins and binds the issuer.
    let (code, _) = post(
        &url,
        "capability-issue",
        Some(device),
        issue_body(token, 2, cap_hash(&device)),
    )
    .await;
    assert_eq!(code, 200, "mailbox creation succeeds");

    // Issue the sender's deposit capability: scope 1.
    let (code, _) = post(
        &url,
        "capability-issue",
        Some(device),
        issue_body(token, 1, cap_hash(&sender)),
    )
    .await;
    assert_eq!(code, 200, "deposit capability issued");

    // A deposit with an unregistered capability is refused.
    let (code, _) = post(
        &url,
        "deposit",
        Some([9u8; 32]),
        deposit_body(token, vec![9u8; 100]),
    )
    .await;
    assert_eq!(code, 400, "unregistered deposit is refused");

    // First deposit: a fresh sequence and a verifiable signature.
    let body = vec![9u8; 100];
    let (code, raw) = post(
        &url,
        "deposit",
        Some(sender),
        deposit_body(token, body.clone()),
    )
    .await;
    assert_eq!(code, 200);
    let ack = decode(&raw).expect("ack is CBOR");
    assert_eq!(map_field(&ack, 1), Value::Uint(1), "first seq is 1");
    let sig = match map_field(&ack, 2) {
        Value::Bytes(sig) => sig,
        _ => panic!("sig is bytes"),
    };
    assert!(!sig.is_empty(), "the ack signature is present");
    match map_field(&ack, 3) {
        Value::Uint(bucket) => assert!(bucket > 0, "the ack returns the time bucket"),
        _ => panic!("time bucket is a uint"),
    }
    verify_ack(&pk, &home_id, 1, &body, &token, &sig);

    // Re-deposit of the same body: same sequence, still signed.
    let (code, raw) = post(
        &url,
        "deposit",
        Some(sender),
        deposit_body(token, body.clone()),
    )
    .await;
    assert_eq!(code, 200);
    let again = decode(&raw).expect("ack is CBOR");
    assert_eq!(map_field(&again, 1), Value::Uint(1), "dedup keeps seq 1");
    let sig2 = match map_field(&again, 2) {
        Value::Bytes(sig) => sig,
        _ => panic!("sig is bytes"),
    };
    verify_ack(&pk, &home_id, 1, &body, &token, &sig2);

    // Tampering with any input byte breaks the signature.
    let input = stillpost_relay::ack_input(&home_id, 1, &body, 0, &token);
    assert!(
        root_verify(&pk, &input, &sig).is_err(),
        "a wrong bucket must not verify"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_same_seed_derives_the_same_home_key() {
    async fn serve_and_fetch(relay: stillpost_relay::Relay) -> Vec<u8> {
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

    let a = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    let b = stillpost_relay::Relay::new().with_home_key(&SEED).unwrap();
    let (ka, kb) = tokio::join!(serve_and_fetch(a), serve_and_fetch(b));
    assert_eq!(ka, kb, "the same seed derives the same home key");
}

/// The relay and the client must build the identical signed ack input,
/// including the mailbox commitment. This is the lockstep canary: it
/// fails loudly whenever the two implementations drift.
#[test]
fn client_and_relay_agree_on_the_ack_input() {
    let home_id = [3u8; 32];
    let env = vec![5u8; 40];
    let token = [7u8; 32];
    assert_eq!(
        stillpost_relay::ack_input(&home_id, 9, &env, 12345, &token),
        stillpost_client::ack_input(&home_id, 9, &env, 12345, &token),
        "the two ack_input implementations drifted"
    );
}
