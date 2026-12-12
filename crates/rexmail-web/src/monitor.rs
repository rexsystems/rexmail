//! Health and metrics for monitoring tools, in two places:
//! - on the panel's address, `/healthz` for anyone, which says only whether
//!   the server works, and `/api/metrics` for admins and API keys with the
//!   read scope;
//! - on `[listen] metrics`, if set, `/healthz` and `/metrics` over plain
//!   HTTP without a login, for a monitoring server on the same machine or
//!   a private network.

use crate::{WebContext, error::ApiError, session::Admin};
use axum::{
    Json, Router,
    body::Body,
    extract::{Request, State},
    http::{StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use hyper::body::Incoming;
use hyper_util::rt::{TokioIo, TokioTimer};
use rexmail_metrics::Page;
use rexmail_store::Store;
use serde_json::json;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    net::TcpListener,
    sync::{Mutex, Semaphore},
};
use tower::ServiceExt as _;

/// How long the database and the disk may take to answer.
const CHECK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long an answer stands. Checks run one at a time and at most this
/// often, so a crowd asking for `/healthz` costs next to nothing.
const CHECK_EVERY: Duration = Duration::from_secs(2);
/// Open connections allowed at once on the monitoring listener.
const MAX_CONNECTIONS: usize = 64;

/// What the health check and the metrics read.
pub struct Monitor {
    store: Store,
    live_cert: Option<Arc<rexmail_tls::LiveCert>>,
    started: i64,
    last: Mutex<Option<(Instant, bool)>>,
}

impl Monitor {
    pub fn new(store: Store, live_cert: Option<Arc<rexmail_tls::LiveCert>>) -> Self {
        Self {
            store,
            live_cert,
            started: rexmail_store::now(),
            last: Mutex::new(None),
        }
    }

    /// Whether the database answers and messages can be written to disk.
    pub async fn healthy(&self) -> bool {
        let mut last = self.last.lock().await;
        if let Some((at, ok)) = *last
            && at.elapsed() < CHECK_EVERY
        {
            return ok;
        }
        let ok = match tokio::time::timeout(CHECK_TIMEOUT, self.store.run(Store::check)).await {
            Ok(Ok(())) => true,
            Ok(Err(e)) => {
                tracing::error!("health check failed: {e}");
                false
            }
            Err(_) => {
                tracing::error!("health check failed: the database or the disk doesn't answer");
                false
            }
        };
        *last = Some((Instant::now(), ok));
        ok
    }

    /// The metrics page.
    pub async fn metrics(&self) -> rexmail_store::Result<String> {
        let queue = self.store.run(Store::queue_stats).await?;
        let age = queue
            .oldest
            .map_or(0, |at| (rexmail_store::now() - at).max(0));
        let mut p = Page::new();
        p.gauge(
            "rexmail_build_info",
            "The version running; always 1.",
            &[(&[("version", env!("CARGO_PKG_VERSION"))], 1)],
        );
        p.gauge(
            "rexmail_start_time_seconds",
            "When the server started, in Unix time.",
            &[(&[], self.started)],
        );
        p.gauge(
            "rexmail_healthy",
            "1 when the database answers and messages can be written to disk.",
            &[(&[], i64::from(self.healthy().await))],
        );
        p.gauge(
            "rexmail_queue_messages",
            "Recipients in the outbound queue, not tried yet or waiting for another try.",
            &[
                (&[("state", "waiting")], queue.waiting),
                (&[("state", "retrying")], queue.retrying),
            ],
        );
        p.gauge(
            "rexmail_queue_oldest_age_seconds",
            "Age of the oldest entry in the outbound queue; 0 when it is empty.",
            &[(&[], age)],
        );
        if let Some(not_after) = self.live_cert.as_deref().and_then(not_after) {
            p.gauge(
                "rexmail_certificate_expiry_seconds",
                "When the TLS certificate expires, in Unix time.",
                &[(&[], not_after)],
            );
        }
        Ok(p.finish())
    }
}

/// When the certificate in use expires.
fn not_after(live: &rexmail_tls::LiveCert) -> Option<i64> {
    let key = live.current();
    let (_, cert) = x509_parser::parse_x509_certificate(key.cert.first()?.as_ref()).ok()?;
    Some(cert.validity().not_after.timestamp())
}

async fn health(m: &Monitor) -> Response {
    let (code, status) = if m.healthy().await {
        (StatusCode::OK, "ok")
    } else {
        (StatusCode::SERVICE_UNAVAILABLE, "failing")
    };
    (
        code,
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({ "status": status })),
    )
        .into_response()
}

async fn metrics(m: &Monitor) -> Response {
    match m.metrics().await {
        Ok(page) => (
            [(header::CONTENT_TYPE, rexmail_metrics::CONTENT_TYPE)],
            page,
        )
            .into_response(),
        Err(e) => ApiError::from(e).into_response(),
    }
}

pub async fn panel_health(State(ctx): State<Arc<WebContext>>) -> Response {
    health(&ctx.monitor).await
}

pub async fn panel_metrics(State(ctx): State<Arc<WebContext>>, Admin(_): Admin) -> Response {
    metrics(&ctx.monitor).await
}

/// Serves `/healthz` and `/metrics` over plain HTTP, until the listener
/// fails.
pub async fn serve_monitoring(listener: TcpListener, monitor: Arc<Monitor>) -> std::io::Result<()> {
    let app = Router::new()
        .route(
            "/healthz",
            get(|State(m): State<Arc<Monitor>>| async move { health(&m).await }),
        )
        .route(
            "/metrics",
            get(|State(m): State<Arc<Monitor>>| async move { metrics(&m).await }),
        )
        .with_state(monitor);
    let slots = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok((sock, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let Ok(permit) = slots.clone().try_acquire_owned() else {
            continue;
        };
        let app = app.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let service = hyper::service::service_fn(move |req: Request<Incoming>| {
                app.clone().oneshot(req.map(Body::new))
            });
            let mut b = hyper::server::conn::http1::Builder::new();
            b.timer(TokioTimer::new())
                .header_read_timeout(Duration::from_secs(60));
            let _ = b.serve_connection(TokioIo::new(sock), service).await;
        });
    }
}
