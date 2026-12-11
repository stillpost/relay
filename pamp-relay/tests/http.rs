//! End-to-end: two clients exchange a message through the relay over
//! the real `HttpTransport`.

use stillpost_client::transport::Transport;
use stillpost_client::{Client, Config, HttpTransport};

#[tokio::test(flavor = "multi_thread")]
async fn message_over_http() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, pamp_relay::Relay::new().router())
            .await
            .unwrap();
    });
    let url = format!("http://{addr}");
    let base = std::env::temp_dir().join(format!("pamp-relay-http-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);

    let (mut alice, _phrase_a) =
        Client::setup(Config::new(&url, base.join("alice"), "alice")).unwrap();
    let (mut bob, _phrase_b) = Client::setup(Config::new(&url, base.join("bob"), "bob")).unwrap();
    let alice_id = alice.account_id().unwrap();
    let bob_id = bob.account_id().unwrap();
    let intro = [7u8; 64];
    let psk = [0u8; 32];
    alice.open_session(&bob_id, &intro, &psk).unwrap();
    bob.open_session(&alice_id, &intro, &psk).unwrap();

    let transport = HttpTransport::new(&url);
    let cap = [3u8; 32];
    let ack = alice
        .send_text(&bob_id, "hello over http", &transport, &cap)
        .unwrap();
    assert_eq!(ack.seq, 1);
    let got = bob.receive_from(&alice_id, &transport, &cap).unwrap();
    assert_eq!(got, vec!["hello over http".to_string()]);
    assert!(
        bob.receive_from(&alice_id, &transport, &cap)
            .unwrap()
            .is_empty()
    );

    let _ = std::fs::remove_dir_all(base);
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
    let relay = pamp_relay::Relay::new().with_legacy(format!("http://{fake_addr}"));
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
    let relay = pamp_relay::Relay::new().with_legacy(format!("http://{fake_addr}"));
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
