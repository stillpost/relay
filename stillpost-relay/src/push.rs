//! Push wake-up (https draft, "Push wake-up").
//!
//! A subscription is a fresh random wake token bound to the device
//! capability it was made under. When an envelope lands in a mailbox,
//! every subscription whose device capability is live on that mailbox
//! gets a wake-up: an empty POST to its push endpoint (RFC 8030 allows a
//! push message with no payload). "A home MUST NOT include any envelope
//! data in a wake-up", so there is no body at all: no sender, size,
//! count or mailbox, only the fact that something arrived.
//!
//! The draft's sealed-push mode has no field in `push-subscribe-request`
//! to select it, so this home offers wake-ups only; the subscription
//! keys are stored for when that field exists.
//!
//! The home makes outbound requests to URLs a client names, so the
//! endpoint is checked twice: `https` only, and every address its host
//! resolves to must be globally routable. The second check is in the
//! resolver the request itself uses, so a name cannot pass the check and
//! then resolve somewhere private for the request.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::store::{PushRow, Store};

/// How long a push service should keep an undelivered wake-up (RFC
/// 8030 TTL). An hour: a later fetch reconciles anyway.
const WAKE_TTL_SECS: u64 = 3600;
const WAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Subscriptions kept per device capability; older ones are replaced.
pub const MAX_PER_DEVICE: usize = 4;

pub type Subscriptions = Arc<Mutex<HashMap<[u8; 32], PushRow>>>;

/// Checks an endpoint before it is stored. `insecure` admits `http` and
/// non-global addresses (local development and tests only).
pub fn check_endpoint(endpoint: &str, insecure: bool) -> Result<(), String> {
    let url = url::Url::parse(endpoint).map_err(|_| "the push endpoint is not a URL")?;
    match url.scheme() {
        "https" => {}
        "http" if insecure => {}
        _ => return Err("the push endpoint must be https".into()),
    }
    if url.host_str().is_none() {
        return Err("the push endpoint has no host".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("the push endpoint carries credentials".into());
    }
    if !insecure {
        if let Some(url::Host::Ipv4(ip)) = url.host() {
            if !is_global(IpAddr::V4(ip)) {
                return Err("the push endpoint is not a public address".into());
            }
        }
        if let Some(url::Host::Ipv6(ip)) = url.host() {
            if !is_global(IpAddr::V6(ip)) {
                return Err("the push endpoint is not a public address".into());
            }
        }
    }
    Ok(())
}

/// Whether an address is one the home may send to: not loopback,
/// private, link-local, shared, documentation, multicast or unspecified.
pub fn is_global(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            !(v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24
                || (o[0] == 198 && (o[1] & 0xfe) == 18) // 198.18.0.0/15
                || o[0] >= 240)
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global(IpAddr::V4(v4));
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // unique local
                || (s[0] & 0xffc0) == 0xfe80 // link local
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
        }
    }
}

/// The resolver every wake-up uses: it drops non-global addresses and
/// fails when none remain.
struct GlobalOnly;

impl ureq::Resolver for GlobalOnly {
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = netloc
            .to_socket_addrs()?
            .filter(|a| is_global(a.ip()))
            .collect();
        if addrs.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "push endpoint resolves to no public address",
            ));
        }
        Ok(addrs)
    }
}

/// The agent every outbound request of the home uses (push wake-ups,
/// onion forwards): a short timeout, no redirects, and the public-only
/// resolver unless `insecure`.
pub fn outbound_agent(insecure: bool) -> ureq::Agent {
    let mut builder = ureq::AgentBuilder::new().timeout(WAKE_TIMEOUT).redirects(0);
    if !insecure {
        builder = builder.resolver(GlobalOnly);
    }
    builder.build()
}

/// Sends one wake-up to each endpoint, off the request path, and drops
/// subscriptions the push service reports gone (404 or 410, RFC 8030).
pub fn wake(
    targets: Vec<([u8; 32], String)>,
    subs: Subscriptions,
    store: Option<Arc<Store>>,
    insecure: bool,
) {
    if targets.is_empty() {
        return;
    }
    std::thread::spawn(move || {
        let agent = outbound_agent(insecure);
        let mut gone = Vec::new();
        for (token, endpoint) in targets {
            let result = agent
                .post(&endpoint)
                .set("TTL", &WAKE_TTL_SECS.to_string())
                .set("Urgency", "normal")
                .send_bytes(&[]);
            if let Err(ureq::Error::Status(404 | 410, _)) = result {
                gone.push(token);
            }
        }
        if gone.is_empty() {
            return;
        }
        if let Some(store) = &store {
            if store.del_push(&gone).is_err() {
                return;
            }
        }
        if let Ok(mut subs) = subs.lock() {
            for token in &gone {
                subs.remove(token);
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_https_and_public() {
        assert!(check_endpoint("https://push.example/abc", false).is_ok());
        assert!(check_endpoint("http://push.example/abc", false).is_err());
        assert!(check_endpoint("https://127.0.0.1/x", false).is_err());
        assert!(check_endpoint("https://10.1.2.3/x", false).is_err());
        assert!(check_endpoint("https://[::1]/x", false).is_err());
        assert!(check_endpoint("https://[fd00::1]/x", false).is_err());
        assert!(check_endpoint("https://169.254.169.254/x", false).is_err());
        assert!(check_endpoint("https://u:p@push.example/x", false).is_err());
        assert!(check_endpoint("ftp://push.example/x", false).is_err());
        assert!(check_endpoint("http://127.0.0.1:9/x", true).is_ok());
    }

    #[test]
    fn global_addresses() {
        assert!(is_global("8.8.8.8".parse().unwrap()));
        assert!(is_global("2606:4700::1111".parse().unwrap()));
        assert!(!is_global("100.64.0.1".parse().unwrap()));
        assert!(!is_global("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_global("0.0.0.0".parse().unwrap()));
    }
}
