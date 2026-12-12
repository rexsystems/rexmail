//! `rexmail healthcheck`: asks the server running on this machine whether
//! its listeners answer. The Docker image has no shell or other tools, so
//! the binary checks itself.

use anyhow::{Context, Result, bail};
use rexmail_config::Config;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// How long one listener may take to answer.
const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Probe {
    /// The server speaks first.
    Greeting,
    /// The server answers a request.
    Http,
    /// TLS from the first byte: only that the port is open.
    Connect,
}

/// Checks every listener in the config, all at once.
pub async fn check(config: &Config) -> Result<()> {
    let l = &config.listen;
    let mut tasks = tokio::task::JoinSet::new();
    for (name, addr, probe) in [
        ("smtp", l.smtp, Probe::Greeting),
        ("submission", l.submission, Probe::Greeting),
        ("submissions", l.submissions, Probe::Connect),
        ("imap", l.imap, Probe::Greeting),
        ("imaps", l.imaps, Probe::Connect),
        ("managesieve", l.managesieve, Probe::Greeting),
        ("https", l.https, Probe::Connect),
        ("http", l.http, Probe::Http),
    ] {
        let Some(addr) = addr else { continue };
        tasks.spawn(async move {
            tokio::time::timeout(TIMEOUT, probe_one(reachable(addr), probe))
                .await
                .unwrap_or_else(|_| bail!("no answer"))
                .with_context(|| format!("{name} on {addr}"))
        });
    }
    if tasks.is_empty() {
        bail!("no listeners enabled in [listen]");
    }
    let mut failed = Vec::new();
    while let Some(res) = tasks.join_next().await {
        if let Err(e) = res? {
            failed.push(format!("{e:#}"));
        }
    }
    if failed.is_empty() {
        return Ok(());
    }
    failed.sort();
    bail!("{}", failed.join("; "))
}

/// "Every address" can't be connected to; loopback stands in for it.
fn reachable(addr: SocketAddr) -> SocketAddr {
    let ip = match addr.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
        ip => ip,
    };
    SocketAddr::new(ip, addr.port())
}

async fn probe_one(addr: SocketAddr, probe: Probe) -> Result<()> {
    let mut conn = TcpStream::connect(addr).await?;
    if probe == Probe::Connect {
        return Ok(());
    }
    if probe == Probe::Http {
        conn.write_all(b"HEAD / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
    }
    if conn.read(&mut [0; 64]).await? == 0 {
        bail!("closed without an answer");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    fn config(listen: &str) -> Config {
        Config::from_toml(&format!(
            "[server]\nhostname = \"mail.example.com\"\n[listen]\n{listen}"
        ))
        .unwrap()
    }

    #[test]
    fn every_address_becomes_loopback() {
        for (from, to) in [
            ("0.0.0.0:25", "127.0.0.1:25"),
            ("[::]:25", "[::1]:25"),
            ("192.0.2.1:25", "192.0.2.1:25"),
        ] {
            assert_eq!(reachable(from.parse().unwrap()), to.parse().unwrap());
        }
    }

    #[tokio::test]
    async fn needs_an_answer_not_just_an_open_port() {
        let good = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mute = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (a, b) = (good.local_addr().unwrap(), mute.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut c, _)) = good.accept().await {
                let _ = c.write_all(b"220 mail.example.com ESMTP\r\n").await;
            }
        });
        tokio::spawn(async move { while mute.accept().await.is_ok() {} });

        check(&config(&format!("smtp = \"{a}\"\nimaps = \"{b}\"\n")))
            .await
            .unwrap();
        let err = check(&config(&format!("smtp = \"{a}\"\nimap = \"{b}\"\n")))
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("imap on") && !err.contains("smtp"), "{err}");
        assert!(check(&config("")).await.is_err(), "nothing to check");
    }
}
