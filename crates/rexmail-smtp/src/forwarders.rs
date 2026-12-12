//! Whether a connection comes from one of the admin's forwarding hosts.
//! Hostnames are looked up when mail arrives and the answers kept for a
//! few minutes, so a forwarder that moves keeps working.

use rexmail_filter::Origin;
use rexmail_store::{HostPattern, Store, ip_in};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{LazyLock, Mutex},
    time::{Duration, Instant},
};
use tracing::warn;

/// How long a hostname's addresses are trusted before asking again.
const KEEP: Duration = Duration::from_secs(300);
/// How long a failed lookup waits before the next try.
const KEEP_FAILED: Duration = Duration::from_secs(60);
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(3);

/// Each hostname's addresses and when they were looked up.
type Lookups = HashMap<String, (Instant, Vec<IpAddr>)>;

static LOOKUPS: LazyLock<Mutex<Lookups>> = LazyLock::new(|| Mutex::new(HashMap::new()));

async fn addresses(name: &str) -> Vec<IpAddr> {
    if let Some((at, ips)) = LOOKUPS.lock().unwrap_or_else(|e| e.into_inner()).get(name) {
        let keep = if ips.is_empty() { KEEP_FAILED } else { KEEP };
        if at.elapsed() < keep {
            return ips.clone();
        }
    }
    let ips = match tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((name, 25))).await
    {
        Ok(Ok(found)) => {
            let mut ips: Vec<IpAddr> = found.map(|a| a.ip()).collect();
            ips.sort();
            ips.dedup();
            ips
        }
        Ok(Err(e)) => {
            warn!("forwarding host {name} didn't resolve: {e}");
            Vec::new()
        }
        Err(_) => {
            warn!("forwarding host {name} took too long to resolve");
            Vec::new()
        }
    };
    let mut cache = LOOKUPS.lock().unwrap_or_else(|e| e.into_inner());
    // A list of a few hundred names at most; this only guards against
    // names that were removed piling up.
    if cache.len() > 1000 {
        cache.clear();
    }
    cache.insert(name.to_owned(), (Instant::now(), ips.clone()));
    ips
}

/// Where mail from `ip` comes from, and the forwarding host it matched.
pub async fn origin_of(store: &Store, ip: IpAddr) -> (Origin, Option<String>) {
    let hosts = match store.run(|st| st.forwarding_hosts()).await {
        Ok(h) => h,
        Err(e) => {
            warn!("couldn't read forwarding hosts: {e}");
            return (Origin::Direct, None);
        }
    };
    for h in &hosts {
        let hit = match &h.host {
            HostPattern::Network(_) => h.host.contains(ip),
            HostPattern::Name(name) => addresses(name)
                .await
                .iter()
                .any(|a| ip_in(ip, &a.to_string())),
        };
        if hit {
            return (
                Origin::Forwarder {
                    score_spam: h.filter_spam,
                },
                Some(h.host.as_str().to_owned()),
            );
        }
    }
    (Origin::Direct, None)
}
