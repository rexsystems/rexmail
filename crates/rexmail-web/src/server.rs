//! The HTTPS listener, which also answers Let's Encrypt's TLS-ALPN-01
//! check on the same port, and the plain HTTP listener that only sends
//! browsers on to HTTPS.

use crate::session::ClientIp;
use axum::{Router, body::Body, extract::Request, http::HeaderMap};
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use rexmail_config::WebConfig;
use std::{net::IpAddr, sync::Arc, time::Duration};
use tokio::{net::TcpListener, sync::Semaphore};
use tokio_rustls::TlsAcceptor;
use tower::ServiceExt as _;

/// Open connections allowed at once.
const MAX_CONNECTIONS: usize = 4096;
/// Most connections one client may hold open: browsers open about six,
/// calendar and mail apps a few more, and an office may share an address.
const MAX_PER_CLIENT: usize = 128;
/// Most open connections on port 80, which only sends people on.
const MAX_REDIRECTS: usize = 1024;

/// The TLS settings for the panel: the live certificate for browsers, the
/// challenge answer for the certificate authority.
pub fn https_config(certs: rexmail_acme::HttpsCerts) -> anyhow::Result<TlsAcceptor> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(certs));
    cfg.alpn_protocols = vec![
        b"h2".to_vec(),
        b"http/1.1".to_vec(),
        rexmail_acme::ACME_TLS_ALPN.to_vec(),
    ];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

fn builder() -> auto::Builder<TokioExecutor> {
    let mut b = auto::Builder::new(TokioExecutor::new());
    b.http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(30));
    b.http2()
        .timer(TokioTimer::new())
        .max_concurrent_streams(200);
    b
}

/// The address a request really comes from. A trusted proxy's connection
/// carries other people's requests, with their address in a header; anyone
/// else's header is ignored, since they could write anything in it.
fn client_ip(peer: IpAddr, headers: &HeaderMap, web: &WebConfig, header: &str) -> IpAddr {
    let peer = peer.to_canonical();
    if !trusted(peer, web) {
        return peer;
    }
    // Proxies add to the end, so whatever the visitor sent comes first: the
    // last address that isn't a trusted proxy's is the visitor's.
    let mut found = peer;
    for value in headers.get_all(header).iter().rev() {
        let Ok(value) = value.to_str() else {
            return found;
        };
        for part in value.rsplit(',') {
            let Ok(ip) = part.trim().parse::<IpAddr>() else {
                return found;
            };
            found = ip.to_canonical();
            if !trusted(found, web) {
                return found;
            }
        }
    }
    found
}

fn trusted(ip: IpAddr, web: &WebConfig) -> bool {
    web.trusted_proxies.iter().any(|net| net.contains(&ip))
}

/// Serves the panel until the listener fails.
pub async fn serve_https(
    listener: TcpListener,
    tls: TlsAcceptor,
    app: Router,
) -> std::io::Result<()> {
    serve_https_behind(listener, tls, app, WebConfig::default()).await
}

/// Like [`serve_https`], taking visitors' addresses from the trusted
/// proxies in `web`.
pub async fn serve_https_behind(
    listener: TcpListener,
    tls: TlsAcceptor,
    app: Router,
    web: WebConfig,
) -> std::io::Result<()> {
    let header: Arc<str> = web.client_ip_header().into();
    let web = Arc::new(web);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let per_client = rexmail_auth::ConnLimiter::new(MAX_PER_CLIENT);
    rexmail_metrics::announce_listener("https");
    loop {
        let (sock, peer) = match listener.accept().await {
            Ok(c) => c,
            Err(e) => {
                tracing::debug!("https accept: {e}");
                tokio::time::sleep(Duration::from_millis(50)).await;
                continue;
            }
        };
        // A proxy's connections are many visitors': only the total counts.
        let slot = if trusted(peer.ip().to_canonical(), &web) {
            Some(None)
        } else {
            per_client.acquire(peer.ip()).map(Some)
        };
        let (Ok(permit), Some(slot)) = (slots.clone().try_acquire_owned(), slot) else {
            rexmail_metrics::connection_refused("https");
            continue;
        };
        let web = web.clone();
        let header = header.clone();
        let tls = tls.clone();
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = (permit, slot);
            let _open = rexmail_metrics::connection("https");
            let Ok(Ok(stream)) =
                tokio::time::timeout(Duration::from_secs(10), tls.accept(sock)).await
            else {
                return;
            };
            // The certificate authority's check ends with the handshake.
            if stream.get_ref().1.alpn_protocol() == Some(rexmail_acme::ACME_TLS_ALPN) {
                return;
            }
            let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                let ip = client_ip(peer.ip(), req.headers(), &web, &header);
                req.extensions_mut().insert(ClientIp(ip));
                app.clone().oneshot(req.map(Body::new))
            });
            let _ = builder()
                .serve_connection_with_upgrades(TokioIo::new(stream), service)
                .await;
        });
    }
}

/// Sends every plain HTTP request to the same path on `public_url`. Mail
/// apps asking `autoconfig.<domain>` for settings come this way too, since
/// the certificate is only for the server's own name.
pub async fn http_redirect(listener: TcpListener, public_url: String) -> std::io::Result<()> {
    let public_url: Arc<str> = public_url.trim_end_matches('/').into();
    let slots = Arc::new(Semaphore::new(MAX_REDIRECTS));
    let per_client = rexmail_auth::ConnLimiter::new(16);
    loop {
        let Ok((sock, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let (Ok(permit), Some(slot)) = (
            slots.clone().try_acquire_owned(),
            per_client.acquire(peer.ip()),
        ) else {
            continue;
        };
        let public_url = public_url.clone();
        tokio::spawn(async move {
            let _permit = (permit, slot);
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                let path = req
                    .uri()
                    .path_and_query()
                    .map(|p| p.as_str())
                    .unwrap_or("/");
                let location = format!("{public_url}{path}");
                // Outlook only follows this kind.
                let discovery = rexmail_autoconfig::autodiscover::is_path(req.uri().path());
                let status = if discovery { 302 } else { 308 };
                async move {
                    hyper::Response::builder()
                        .status(status)
                        .header("location", location)
                        .body(Body::empty())
                }
            });
            let mut b = hyper::server::conn::http1::Builder::new();
            b.timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(10));
            let _ = b.serve_connection(TokioIo::new(sock), service).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seen(peer: &str, values: &[&str]) -> String {
        let web = WebConfig {
            trusted_proxies: vec!["10.0.0.0/24".parse().unwrap()],
            ..WebConfig::default()
        };
        let mut headers = HeaderMap::new();
        for v in values {
            headers.append("x-forwarded-for", v.parse().unwrap());
        }
        client_ip(peer.parse().unwrap(), &headers, &web, "x-forwarded-for").to_string()
    }

    #[test]
    fn only_trusted_proxies_name_the_visitor() {
        assert_eq!(seen("10.0.0.1", &["192.0.2.7"]), "192.0.2.7");
        assert_eq!(seen("::ffff:10.0.0.1", &["2001:db8::7"]), "2001:db8::7");
        // Not from the proxy: the header is made up.
        assert_eq!(seen("198.51.100.1", &["192.0.2.7"]), "198.51.100.1");
        // What the visitor wrote comes before what the proxy added.
        assert_eq!(seen("10.0.0.1", &["1.1.1.1, 192.0.2.7"]), "192.0.2.7");
        assert_eq!(seen("10.0.0.1", &["1.1.1.1", "192.0.2.7"]), "192.0.2.7");
        // Through two of our proxies.
        assert_eq!(seen("10.0.0.1", &["192.0.2.7, 10.0.0.2"]), "192.0.2.7");
        // Nothing usable: the proxy itself.
        assert_eq!(seen("10.0.0.1", &[]), "10.0.0.1");
        assert_eq!(seen("10.0.0.1", &["192.0.2.7, junk"]), "10.0.0.1");
    }
}
