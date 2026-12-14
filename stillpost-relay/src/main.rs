//! Runs the Stillpost relay: PAMP at `/pamp/v1/*`, every other path
//! forwarded to the legacy SPT/1 and SPT/1.1 relay.

use std::net::SocketAddr;

use stillpost_relay::Relay;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:8080".to_string());
    let addr: SocketAddr = addr.parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    let mut relay = Relay::new();
    match std::env::var("PAMP_HOME_KEY") {
        Ok(hex_seed) => {
            let seed = hex::decode(hex_seed.trim())
                .map_err(|e| format!("PAMP_HOME_KEY is not hex: {e}"))?;
            relay = relay
                .with_home_key(&seed)
                .map_err(|e| format!("PAMP_HOME_KEY: {e}"))?;
            println!("  home signing key: from PAMP_HOME_KEY");
        }
        Err(_) => {
            println!("  home signing key: ephemeral (set PAMP_HOME_KEY to persist)");
        }
    }
    match std::env::var("PAMP_STORE") {
        Ok(path) => {
            relay = relay
                .with_store(&path)
                .map_err(|e| format!("PAMP_STORE {path}: {e}"))?;
            println!("  PAMP state: {path} (SQLite, durable)");
        }
        Err(_) => {
            println!("  PAMP state: memory only (set PAMP_STORE to persist)");
        }
    }
    if let Ok(upstream) = std::env::var("STILLPOST_LEGACY_UPSTREAM") {
        println!("  legacy SPT relay: {upstream}");
        relay = relay.with_legacy(upstream);
    } else {
        println!("  legacy SPT relay: off (set STILLPOST_LEGACY_UPSTREAM)");
    }
    println!("Stillpost relay on http://{addr}");
    println!("  POST /pamp/v1/{{deposit,fetch,ack,prekey-count,mailbox-delete}}");
    axum::serve(listener, relay.router())
        .with_graceful_shutdown(shutdown())
        .await?;
    Ok(())
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}
