//! Forwarding hosts in the admin panel: servers that pass mail on to this
//! one, whose mail skips the checks that judge the sending server.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::Admin,
};
use axum::{
    Json,
    extract::{Path, State},
};
use futures_util::future::join_all;
use rexmail_store::{ForwardingHost, HostPattern};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{net::IpAddr, sync::Arc, time::Duration};

/// The addresses a hostname has now, for the admin to see; empty when it
/// has none or the lookup is slow.
async fn resolve(host: &HostPattern) -> Option<Vec<String>> {
    let HostPattern::Name(name) = host else {
        return None;
    };
    let found = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::net::lookup_host((name.as_str(), 25)),
    )
    .await;
    let mut ips: Vec<IpAddr> = match found {
        Ok(Ok(a)) => a.map(|a| a.ip()).collect(),
        _ => Vec::new(),
    };
    ips.sort();
    ips.dedup();
    Some(ips.into_iter().map(|ip| ip.to_string()).collect())
}

async fn host_json(h: &ForwardingHost) -> Value {
    json!({
        "id": h.id,
        "host": h.host.as_str(),
        "kind": match h.host { HostPattern::Network(_) => "address", HostPattern::Name(_) => "name" },
        "filter_spam": h.filter_spam,
        "note": h.note,
        "created_at": h.created_at,
        "addresses": resolve(&h.host).await,
    })
}

pub async fn list(State(ctx): State<Arc<WebContext>>, Admin(_u): Admin) -> ApiResult<Json<Value>> {
    let hosts = ctx.store.forwarding_hosts()?;
    let out = join_all(hosts.iter().map(host_json)).await;
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewHost {
    host: String,
    #[serde(default = "yes")]
    filter_spam: bool,
    #[serde(default)]
    note: String,
}

fn yes() -> bool {
    true
}

pub async fn add(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(b): Json<NewHost>,
) -> ApiResult<Json<Value>> {
    let host = HostPattern::parse(&b.host)?;
    if let HostPattern::Name(name) = &host
        && resolve(&host).await.is_some_and(|a| a.is_empty())
    {
        return Err(ApiError::bad_request(format!(
            "{name} has no addresses right now; check the name and try again"
        )));
    }
    let h = ctx
        .store
        .add_forwarding_host(&host, b.filter_spam, &b.note)?;
    user.audit(
        &ctx,
        "forwarding host added",
        &format!(
            "{}{}",
            h.host.as_str(),
            if h.filter_spam {
                ""
            } else {
                " (no spam filter)"
            }
        ),
    );
    Ok(Json(host_json(&h).await))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HostChange {
    filter_spam: bool,
    #[serde(default)]
    note: String,
}

pub async fn update(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
    Json(b): Json<HostChange>,
) -> ApiResult<Json<Value>> {
    ctx.store.set_forwarding_host(id, b.filter_spam, &b.note)?;
    let h = ctx
        .store
        .forwarding_hosts()?
        .into_iter()
        .find(|h| h.id == id)
        .ok_or_else(|| ApiError::not_found("forwarding host"))?;
    user.audit(
        &ctx,
        "forwarding host changed",
        &format!(
            "{}: spam filter {}",
            h.host.as_str(),
            if h.filter_spam { "on" } else { "off" }
        ),
    );
    Ok(Json(host_json(&h).await))
}

pub async fn remove(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let host = ctx.store.delete_forwarding_host(id)?;
    user.audit(&ctx, "forwarding host removed", &host);
    Ok(Json(json!({ "status": "ok" })))
}
