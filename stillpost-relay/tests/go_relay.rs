//! Optional end-to-end check of the `/v1/stream` tunnel against a running
//! Go SPT relay over TLS. Run `scripts/stream-tls-check.sh`, or start the
//! Go relay yourself and set:
//!
//! ```sh
//! PAMP_TEST_LEGACY_UPSTREAM=https://localhost:18443 \
//! STILLPOST_LEGACY_CA=/tmp/sptdata/tls-cert.pem \
//!   cargo test --test go_relay -- --ignored --nocapture
//! ```

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message;

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a running Go relay over TLS; see scripts/stream-tls-check.sh"]
async fn stream_through_tls_go_relay() {
    let upstream = std::env::var("PAMP_TEST_LEGACY_UPSTREAM")
        .expect("set PAMP_TEST_LEGACY_UPSTREAM to the Go relay's https:// URL");

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let relay = stillpost_relay::Relay::new().with_legacy(upstream);
    tokio::spawn(async move { axum::serve(listener, relay.router()).await.unwrap() });

    let request = http::Request::builder()
        .uri(format!("ws://{addr}/v1/stream"))
        .header("Host", addr.to_string())
        .header("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==")
        .header("Sec-WebSocket-Version", "13")
        .header("Connection", "Upgrade")
        .header("Upgrade", "websocket")
        .body(())
        .unwrap();

    // The 101 only arrives if the TLS handshake with the Go relay worked.
    let (mut ws, response) = tokio_tungstenite::connect_async(request).await.unwrap();
    assert_eq!(response.status(), 101);

    // A frame that is not an SPT/1 envelope makes the Go relay close the
    // socket with a policy violation, which proves bytes flow both ways.
    ws.send(Message::Binary(b"not an envelope".to_vec().into()))
        .await
        .unwrap();
    loop {
        match ws.next().await {
            Some(Ok(Message::Close(frame))) => {
                let code = frame.map(|f| u16::from(f.code)).unwrap_or(0);
                assert_eq!(code, 1008, "unexpected close code");
                break;
            }
            Some(Err(_)) | None => break,
            Some(Ok(_)) => continue,
        }
    }
}
