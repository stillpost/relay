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
///   stillpost-relay canary-keygen FILE  make the operator's canary key (keep
///                                       it off the server; print its public)
///   stillpost-relay canary-sign --key FILE [--chain-from HEX] [--bucket N]
///                                       sign a canary offline and print it
///   stillpost-relay canary-submit HEX   store one signed canary on the server
///                                       (PAMP_CANARY_KEY is its public key)
///
/// Both need PAMP_HOME_KEY and PAMP_STORE. The running server picks the
/// statement up within a minute. A canary is the operator's statement
/// that nothing has been compelled: do not automate it, or it keeps
/// being signed when that is no longer true.
fn operator(command: &str, rest: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let seed = std::env::var("PAMP_HOME_KEY").map_err(|_| "PAMP_HOME_KEY is required")?;
    let seed = hex::decode(seed.trim()).map_err(|e| format!("PAMP_HOME_KEY is not hex: {e}"))?;
    let path = std::env::var("PAMP_STORE").map_err(|_| "PAMP_STORE is required")?;
    let mut relay = Relay::new()
        .with_home_key(&seed)
        .map_err(|e| format!("PAMP_HOME_KEY: {e}"))?;
    // The operator's canary public key, when this home uses one: a
    // stored canary is verified under it.
    if let Ok(hex) = std::env::var("PAMP_CANARY_KEY") {
        let pk = pamp::crypto::RootPublicKey::from_bytes(
            &hex::decode(hex.trim()).map_err(|e| format!("PAMP_CANARY_KEY: {e}"))?,
        )
        .map_err(|e| format!("PAMP_CANARY_KEY: {e}"))?;
        relay = relay.with_canary_key(pk);
    }
    let relay = relay
        .with_store(&path)
        .map_err(|e| format!("PAMP_STORE {path}: {e}"))?;
    let bucket = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        / 60;
    if command == "canary-submit" {
        let hex = rest
            .first()
            .ok_or("canary-submit takes the signed canary as hex")?;
        let raw = hex::decode(hex.trim())?;
        let (seq, h) = relay
            .accept_signed_canary(&raw)
            .map_err(|e| e.to_string())?;
        println!("stored canary {seq} ({})", hex::encode(h));
        return Ok(());
    }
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
    match args.get(1).map(String::as_str) {
        Some("canary-keygen") => return canary_keygen(args.get(2).map(String::as_str)),
        Some("canary-sign") => return canary_sign(&args[2..]),
        Some(cmd @ ("canary" | "disclose" | "canary-age" | "canary-submit")) => {
            return operator(cmd, &args[2..]);
        }
        _ => {}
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
    if let Ok(hex) = std::env::var("PAMP_CANARY_KEY") {
        let pk = pamp::crypto::RootPublicKey::from_bytes(
            &hex::decode(hex.trim()).map_err(|e| format!("PAMP_CANARY_KEY: {e}"))?,
        )
        .map_err(|e| format!("PAMP_CANARY_KEY: {e}"))?;
        relay = relay.with_canary_key(pk);
        println!("  canary key: the operator's (sign offline: canary-sign, canary-submit)");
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

/// Makes the operator's canary key: a fresh hybrid root key, its seed written
/// to FILE (mode 0600) and its public half printed. The file stays off the
/// server: with it, a signed canary can be made; without it, a seized server
/// cannot.
fn canary_keygen(file: Option<&str>) -> Result<(), Box<dyn std::error::Error>> {
    let path = file.unwrap_or("canary.key");
    let mut seed = [0u8; 153];
    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
    let sk = pamp::crypto::RootSecretKey::from_seed(&seed)?;
    std::fs::write(path, format!("{}\n", hex::encode(seed)))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    println!("canary key written to {path} (keep it off the server)");
    println!("PAMP_CANARY_KEY={}", hex::encode(sk.public().to_bytes()));
    Ok(())
}

/// Signs a canary offline: `--key FILE` (from canary-keygen),
/// `--chain-from HEX` (the last signed canary, for its sequence and hash;
/// omit for the first) and `--bucket N` (default now). Prints the signed
/// canary hex, to give to canary-submit.
fn canary_sign(args: &[String]) -> Result<(), Box<dyn std::error::Error>> {
    let mut key = None;
    let mut chain = None;
    let mut bucket = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        / 60;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--key" => key = it.next().cloned(),
            "--chain-from" => chain = it.next().cloned(),
            "--bucket" => {
                bucket = it
                    .next()
                    .ok_or("--bucket takes a time bucket (Unix minutes)")?
                    .parse()?
            }
            other => return Err(format!("unknown argument {other}").into()),
        }
    }
    let path = key.ok_or("canary-sign needs --key FILE")?;
    let seed = hex::decode(std::fs::read_to_string(&path)?.trim())?;
    let sk = pamp::crypto::RootSecretKey::from_seed(&seed)?;
    let (sequence, previous) = match chain {
        Some(h) => {
            let raw = hex::decode(h.trim())?;
            let last = pamp::SignedStatement::decode(&raw)?;
            let (seq, hash) = last
                .canary_mark()
                .ok_or("the canary named by --chain-from is unchained")?;
            (seq + 1, hash)
        }
        None => (1, [0u8; 32]),
    };
    let signed = pamp::SignedStatement::sign(
        pamp::Statement::Canary {
            bucket,
            sequence,
            previous,
        },
        &sk,
    )?;
    println!("{}", hex::encode(signed.encode()?));
    Ok(())
}
