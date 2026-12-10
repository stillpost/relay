//! Runs the PAMP reference relay.

use std::net::SocketAddr;

use pamp_relay::Relay;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let addr: SocketAddr = addr.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let mut relay = Relay::new();
    if let Ok(upstream) = std::env::var("PAMP_LEGACY_UPSTREAM") {
        println!("  legacy SPT relay: {upstream}");
        relay = relay.with_legacy(upstream);
    } else {
        println!("  legacy SPT relay: off (set PAMP_LEGACY_UPSTREAM)");
    }
    println!("PAMP relay (edition 0) on http://{addr}");
    println!("  POST /pamp/v1/{{deposit,fetch,ack,prekey-count,mailbox-delete}}");
    axum::serve(listener, relay.router())
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}
