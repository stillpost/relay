//! Runs the Stillpost relay: PAMP at `/pamp/v1/*`, every other path
//! forwarded to the legacy SPT/1 and SPT/1.1 relay.

use std::net::SocketAddr;

use stillpost_relay::Relay;

/// Operator commands, run beside the server against the same store:
///
///   stillpost-relay canary              sign a canary for now (chained onto
///                                       the last one)
///   stillpost-relay disclose TOKEN...   sign a seizure disclosure (hex)
///   stillpost-relay canary-age          is the canary due? (exit 1 when it
///                                       is older than PAMP_CANARY_MAX_HOURS,
///                                       36 by default; signs nothing, so a
///                                       cron may run it to page the operator)
///
/// Both need PAMP_HOME_KEY and PAMP_STORE. The running server picks the
/// statement up within a minute. A canary is the operator's statement
/// that nothing has been compelled: do not automate it, or it keeps
/// being signed when that is no longer true.
fn operator(command: &str, rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let seed = std::env::var("PAMP_HOME_KEY").map_err(|_| "PAMP_HOME_KEY is required")?;
    let seed = hex::decode(seed.trim()).map_err(|e| format!("PAMP_HOME_KEY is not hex: {e}"))?;
    let path = std::env::var("PAMP_STORE").map_err(|_| "PAMP_STORE is required")?;
    let relay = Relay::new()
        .with_home_key(&seed)
        .map_err(|e| format!("PAMP_HOME_KEY: {e}"))?
        .with_store(&path)
        .map_err(|e| format!("PAMP_STORE {path}: {e}"))?;
    let bucket = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        / 60;
    if command == "canary-age" {
        // A reminder only: it reports and exits, and never signs. A
        // canary signed by a timer keeps looking fresh after compulsion,
        // which is exactly what it exists to make visible.
        let max: u64 = std::env::var("PAMP_CANARY_MAX_HOURS")
            .ok()
            .and_then(|h| h.parse().ok())
            .unwrap_or(36);
        let Some(signed_bucket) = relay.canary_bucket() else {
            eprintln!("no canary yet: sign one with `stillpost-relay canary`");
            std::process::exit(1);
        };
        let age_min = bucket.saturating_sub(signed_bucket);
        println!(
            "canary: bucket {signed_bucket}, {age_min} min old ({:.1} h of {max})",
            age_min as f64 / 60.0
        );
        if max == 0 || age_min > max * 60 {
            eprintln!("the canary is due: sign a fresh one with `stillpost-relay canary`");
            std::process::exit(1);
        }
        return Ok(());
    }
    let statement = match command {
        "canary" => {
            // Each canary chains onto the one before it (pinned for -01):
            // its sequence, and a hash of the previous signed statement.
            // A client that has seen a chained canary refuses an
            // unchained one, so a seizure cannot step back down.
            let (sequence, previous) = match relay.latest_canary().and_then(|c| c.canary_mark()) {
                Some((n, h)) => (n + 1, h),
                None => (1, [0u8; 32]),
            };
            pamp::Statement::Canary {
                bucket,
                sequence,
                previous,
            }
        }
        _ => {
            if rest.is_empty() {
                return Err("disclose needs at least one mailbox token (hex)".into());
            }
            let mut tokens = Vec::new();
            for t in rest {
                let b = hex::decode(t.trim()).map_err(|e| format!("{t}: {e}"))?;
                tokens.push(
                    <[u8; 32]>::try_from(b.as_slice())
                        .map_err(|_| format!("{t}: a mailbox token is 32 bytes"))?,
                );
            }
            pamp::Statement::Seizure { tokens, bucket }
        }
    };
    let signed = relay.publish_statement(statement)?;
    println!(
        "signed {command} for bucket {bucket}: {}",
        hex::encode(signed)
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(cmd @ ("canary" | "disclose" | "canary-age")) = args.get(1).map(String::as_str) {
        return operator(cmd, &args[2..]);
    }
    let addr = args
        .get(1)
        .cloned()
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
    if let Ok(days) = std::env::var("PAMP_RETENTION_DAYS") {
        let days: u64 = days
            .trim()
            .parse()
            .map_err(|e| format!("PAMP_RETENTION_DAYS: {e}"))?;
        relay = relay.with_retention(days * 24 * 3600);
        println!("  retention: {days} to {} days", days * 2);
    }
    if let Ok(url) = std::env::var("PAMP_PUBLIC_URL") {
        println!("  hop record: {url}");
        relay = relay.with_public_url(url);
    }
    if let Ok(name) = std::env::var("PAMP_CLIENT_IP_HEADER") {
        println!("  client address from header: {name}");
        relay = relay.with_client_ip_header(name);
    }
    if let Ok(upstream) = std::env::var("STILLPOST_LEGACY_UPSTREAM") {
        println!("  legacy SPT relay: {upstream}");
        relay = relay.with_legacy(upstream);
    } else {
        println!("  legacy SPT relay: off (set STILLPOST_LEGACY_UPSTREAM)");
    }
    println!("Stillpost relay on http://{addr}");
    println!("  POST /pamp/v1/{{deposit,fetch,ack,prekey-count,mailbox-delete}}");
    axum::serve(
        listener,
        relay
            .router()
            .into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown())
    .await?;
    Ok(())
}

async fn shutdown() {
    let _ = tokio::signal::ctrl_c().await;
}
