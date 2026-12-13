//! The HTTPS listener, which also answers Let's Encrypt's TLS-ALPN-01
//! check on the same port, and the plain HTTP listener that only sends
//! browsers on to HTTPS.

use crate::session::ClientIp;
use axum::{Router, body::Body, extract::Request};
use hyper::body::Incoming;
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use std::{sync::Arc, time::Duration};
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

/// Serves the panel until the listener fails.
pub async fn serve_https(
    listener: TcpListener,
    tls: TlsAcceptor,
    app: Router,
) -> std::io::Result<()> {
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
        let (Ok(permit), Some(slot)) = (
            slots.clone().try_acquire_owned(),
            per_client.acquire(peer.ip()),
        ) else {
            rexmail_metrics::connection_refused("https");
            continue;
        };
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
            let ip = ClientIp(peer.ip());
            let service = hyper::service::service_fn(move |mut req: Request<Incoming>| {
                req.extensions_mut().insert(ip);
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
