//! The delivery and sign-in logs in the panel: search, filters and older
//! pages. Only server admins see them, because they name people on every
//! domain.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::Admin,
};
use axum::{
    Json,
    extract::{Query, State},
};
use rexmail_store::{DeliverySearch, DeliveryStatus, Direction, LogPage, LoginSearch, LoginVia};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Entries on one page.
const PAGE: u32 = 50;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeliveryQuery {
    q: Option<String>,
    status: Option<String>,
    direction: Option<String>,
    since: Option<i64>,
    before: Option<i64>,
    limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoginQuery {
    q: Option<String>,
    result: Option<String>,
    protocol: Option<String>,
    since: Option<i64>,
    before: Option<i64>,
    limit: Option<u32>,
}

/// Reads a filter's word; an empty one means no filter.
fn choice<T>(
    value: Option<&str>,
    what: &str,
    parse: impl Fn(&str) -> Option<T>,
) -> ApiResult<Option<T>> {
    match value {
        None | Some("") => Ok(None),
        Some(v) => parse(v)
            .map(Some)
            .ok_or_else(|| ApiError::bad_request(format!("{v:?} isn't a {what}"))),
    }
}

fn page(
    q: Option<String>,
    since: Option<i64>,
    before: Option<i64>,
    limit: Option<u32>,
) -> ApiResult<LogPage> {
    let text = q.unwrap_or_default();
    if text.len() > 200 {
        return Err(ApiError::bad_request("the search text is too long"));
    }
    Ok(LogPage {
        text,
        since,
        before,
        limit: limit.unwrap_or(PAGE).clamp(1, rexmail_store::MAX_LOG_PAGE),
    })
}

/// The answer to a search. `next` is what to ask for as `before` to go on,
/// or null at the end.
fn answer(entries: Vec<Value>, limit: u32, keep_days: u32) -> Json<Value> {
    let next = (entries.len() == limit as usize)
        .then(|| entries.last().map(|e| e["id"].clone()))
        .flatten();
    Json(json!({ "entries": entries, "next": next, "keep_days": keep_days }))
}

pub async fn deliveries(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
    Query(q): Query<DeliveryQuery>,
) -> ApiResult<Json<Value>> {
    let search = DeliverySearch {
        status: choice(q.status.as_deref(), "status", DeliveryStatus::parse)?,
        direction: choice(q.direction.as_deref(), "direction", Direction::parse)?,
        page: page(q.q, q.since, q.before, q.limit)?,
    };
    let limit = search.page.limit;
    let entries = ctx.store.run(move |s| s.deliveries(&search)).await?;
    let entries = entries
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "at": e.at,
                "direction": e.direction,
                "status": e.status,
                "sender": e.sender,
                "recipient": e.recipient,
                "server": e.server,
                "detail": e.detail,
            })
        })
        .collect();
    Ok(answer(entries, limit, ctx.logs.delivery_days))
}

pub async fn logins(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
    Query(q): Query<LoginQuery>,
) -> ApiResult<Json<Value>> {
    let search = LoginSearch {
        ok: choice(q.result.as_deref(), "result", |v| match v {
            "ok" => Some(true),
            "failed" => Some(false),
            _ => None,
        })?,
        via: choice(q.protocol.as_deref(), "protocol", LoginVia::parse)?,
        page: page(q.q, q.since, q.before, q.limit)?,
    };
    let limit = search.page.limit;
    let entries = ctx.store.run(move |s| s.logins(&search)).await?;
    let entries = entries
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "at": e.at,
                "ok": e.ok,
                "address": e.address,
                "protocol": e.protocol,
                "detail": e.detail,
                "ip": e.ip,
            })
        })
        .collect();
    Ok(answer(entries, limit, ctx.logs.login_days))
}
