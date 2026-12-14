//! The onion hop (onion draft, "Peeling"; relay operation 12,
//! `onion-forward`).
//!
//! A hop decapsulates a layer with its channel key, checks the onion
//! capability against the single-use hash it issued (scope 3,
//! `capability-issue` in hop form), and forwards: the next layer to the
//! next hop with its fill replaced so the forwarded bytes are the size
//! the hop received, or, at the final layer, the deposit to the
//! recipient home. It keeps no session and no circuit table.
//!
//! Choices the -00 drafts leave open, pinned here for -01:
//!
//! - `onion-forward` over HTTPS is `POST /pamp/v1/onion-forward` with
//!   the `onion-layer` as the body and no Authorization header (the
//!   capability is inside the layer). The hop answers 200 with an empty
//!   map before it peels, and peels in the background: a layer that
//!   does not open or whose capability fails is dropped with no report,
//!   and the answer's timing cannot say which happened.
//! - A next-hop address is the next relay's base URL, UTF-8 (the HTTPS
//!   profile: "each peel rides the HTTPS binding between hops").
//! - The final layer's deposit request carries the delivery capability
//!   in its field 2; the last hop moves it to the Authorization header,
//!   as the binding requires, and drops the recipient home's ack.
//! - "Exactly the size class it received" is exactly the received
//!   length: the hop sizes the new fill so the forwarded encoding has
//!   the received length (one byte short where a CBOR length header
//!   boundary makes exact impossible).
//! - The hop record is `{1: {1: "pamp/hop/1", 2: url, 3: channel key,
//!   4: day}, 2: hybrid-sig}`, the home signing over field 1, served at
//!   `GET /pamp/v1/hop-record`; `day` is unix days.
//! - Channel keys are random per day, stored, and kept one more day
//!   (the draft's daily rotation). They are not derived from the home
//!   key, so a home key compromised later does not open old layers.

use std::sync::Arc;

use pamp::cbor::{Value, decode, encode};
use pamp::crypto::KemSecretKey;
use pamp::onion::{OnionLayer, OnionRest};

use crate::{Relay, cap_hash, live, now_secs, persist};

const DAY: u64 = 86_400;

/// Today's channel key, created on first use and stored; keys older
/// than yesterday are dropped.
pub fn current_key(relay: &Relay) -> Result<Arc<KemSecretKey>, String> {
    let day = now_secs() / DAY;
    let mut keys = relay.hop_keys.lock().map_err(|_| "hop key lock")?;
    keys.retain(|d, _| *d + 1 >= day);
    if let Some(k) = keys.get(&day) {
        return Ok(k.clone());
    }
    let mut seed = [0u8; 120];
    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
    if let Some(store) = &relay.store {
        store
            .put_hop_key(day, &seed, day.saturating_sub(1))
            .map_err(|e| e.0)?;
    }
    let key = Arc::new(KemSecretKey::from_seed(&seed).map_err(|e| e.to_string())?);
    keys.insert(day, key.clone());
    Ok(key)
}

/// The keys a layer may be sealed to: today's and yesterday's.
fn live_keys(relay: &Relay) -> Vec<Arc<KemSecretKey>> {
    let _ = current_key(relay);
    let day = now_secs() / DAY;
    relay
        .hop_keys
        .lock()
        .map(|keys| {
            keys.iter()
                .filter(|(d, _)| **d + 1 >= day)
                .rev()
                .map(|(_, k)| k.clone())
                .collect()
        })
        .unwrap_or_default()
}

/// The signed hop record, or `None` when the home has no public URL.
pub fn hop_record(relay: &Relay) -> Result<Option<Vec<u8>>, String> {
    let Some(url) = &relay.public_url else {
        return Ok(None);
    };
    let key = current_key(relay)?;
    let record = Value::Map(vec![
        (Value::Uint(1), Value::Text("pamp/hop/1".into())),
        (Value::Uint(2), Value::Text(url.clone())),
        (Value::Uint(3), Value::Bytes(key.public().to_bytes())),
        (Value::Uint(4), Value::Uint(now_secs() / DAY)),
    ]);
    let msg = encode(&record).map_err(|e| e.to_string())?;
    let sig = pamp::crypto::root_sign(&relay.home.sk, &msg);
    encode(&Value::Map(vec![
        (Value::Uint(1), record),
        (Value::Uint(2), Value::Bytes(sig)),
    ]))
    .map(Some)
    .map_err(|e| e.to_string())
}

/// Peels and forwards one layer. Every failure is a silent drop.
pub fn process(relay: &Relay, body: &[u8]) {
    let Ok(value) = decode(body) else { return };
    let Ok(layer) = OnionLayer::from_value(&value) else {
        return;
    };
    let Some(peeled) = live_keys(relay)
        .iter()
        .find_map(|k| pamp::onion::peel(&layer, k).ok())
    else {
        return;
    };
    // The single-use capability: live, unused, then marked used before
    // anything leaves, so a replayed layer is refused.
    let hash = cap_hash(&peeled.capability);
    {
        let Ok(mut hops) = relay.hops.lock() else {
            return;
        };
        match hops.get(&hash) {
            Some(&(expiry, false)) if live(expiry, now_secs()) => {
                if persist(relay, |st| st.put_hop(&hash, expiry, true)).is_err() {
                    return;
                }
                hops.insert(hash, (expiry, true));
            }
            _ => return,
        }
    }
    let Ok(next) = String::from_utf8(peeled.next.clone()) else {
        return;
    };
    if crate::push::check_endpoint(&next, relay.insecure_outbound).is_err() {
        return;
    }
    let next = next.trim_end_matches('/').to_string();
    let agent = crate::push::outbound_agent(relay.insecure_outbound);
    match peeled.rest {
        OnionRest::Layer(mut inner) => {
            if refill(&mut inner, body.len()).is_err() {
                return;
            }
            let Ok(bytes) = encode(&inner.to_value()) else {
                return;
            };
            let _ = agent
                .post(&format!("{next}/pamp/v1/onion-forward"))
                .set("Content-Type", "application/cbor")
                .send_bytes(&bytes);
        }
        OnionRest::Deposit(mut deposit) => {
            let Some(cap) = deposit.capability.take() else {
                return;
            };
            let Ok(bytes) = encode(&deposit.to_value()) else {
                return;
            };
            use base64::Engine as _;
            let _ = agent
                .post(&format!("{next}/pamp/v1/deposit"))
                .set("Content-Type", "application/cbor")
                .set(
                    "Authorization",
                    &format!(
                        "PAMP {}",
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(cap)
                    ),
                )
                .send_bytes(&bytes);
        }
    }
}

/// The byte length of a CBOR byte-string header for `n` bytes.
fn bstr_header(n: usize) -> usize {
    match n {
        0..=23 => 1,
        24..=255 => 2,
        256..=65_535 => 3,
        _ => 5,
    }
}

/// Replaces the layer's fill with fresh random bytes so its encoding is
/// `target` bytes long (or one short, where a header boundary makes the
/// exact length impossible). A layer already longer than `target` is an
/// error: the onion was built wrong and is dropped.
pub fn refill(layer: &mut OnionLayer, target: usize) -> Result<(), String> {
    layer.fill = Vec::new();
    let base = encode(&layer.to_value()).map_err(|e| e.to_string())?.len();
    if base > target {
        return Err("the inner layer is larger than the layer it came in".into());
    }
    // base counts a one-byte header for the empty fill.
    let room = target - base + 1;
    let n = [1usize, 2, 3, 5]
        .iter()
        .filter_map(|h| room.checked_sub(*h).filter(|n| bstr_header(*n) == *h))
        .max()
        .or_else(|| {
            [1usize, 2, 3, 5]
                .iter()
                .filter_map(|h| (room - 1).checked_sub(*h).filter(|n| bstr_header(*n) == *h))
                .max()
        })
        .unwrap_or(0);
    let mut fill = vec![0u8; n];
    getrandom::fill(&mut fill).map_err(|e| e.to_string())?;
    layer.fill = fill;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refill_hits_the_target_length() {
        let sk = KemSecretKey::from_seed(&[3u8; 120]).unwrap();
        let hop = pamp::onion::Hop {
            channel_key: sk.public(),
            capability: [1; 32],
            next: b"https://next.example".to_vec(),
        };
        let deposit = pamp::DepositRequest {
            mailbox_token: [2; 32],
            capability: Some([4; 32]),
            envelope: pamp::Envelope {
                mailbox_token: [2; 32],
                size_class: 0,
                time_class: 0,
                body: vec![5; 100],
            },
        };
        let mut layer = pamp::onion::build(&[hop], &deposit, vec![]).unwrap();
        let base = encode(&layer.to_value()).unwrap().len();
        for extra in [
            0usize, 1, 10, 22, 23, 24, 25, 200, 255, 256, 257, 3000, 70_000,
        ] {
            let target = base + extra;
            refill(&mut layer, target).unwrap();
            let got = encode(&layer.to_value()).unwrap().len();
            assert!(
                got == target || got + 1 == target,
                "{extra}: {got} vs {target}"
            );
        }
        assert!(refill(&mut layer, base - 1).is_err());
    }
}
