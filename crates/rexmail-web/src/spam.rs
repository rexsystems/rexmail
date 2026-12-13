//! Spam settings, allow and block lists, and the quarantine: each person
//! manages their own, admins also the server-wide lists and everyone's
//! held mail.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::{Admin, User},
};
use axum::{
    Json,
    extract::{Path, State},
};
use rexmail_store::{ListEntry, ListKind, NotifyEvery, QuarantineItem, SpamSettings};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Held messages one list shows.
const QUARANTINE_PAGE: u32 = 500;

fn list_json(e: &ListEntry) -> Value {
    json!({
        "id": e.id,
        "kind": e.kind.as_str(),
        "pattern": e.pattern,
        "created_at": e.created_at,
    })
}

fn held_json(q: &QuarantineItem) -> Value {
    json!({
        "id": q.id,
        "address": q.address,
        "from": q.header_from,
        "mail_from": q.mail_from,
        "subject": q.subject,
        "score": (q.score * 10.0).round() / 10.0,
        "reason": q.reason,
        "size": q.size,
        "created_at": q.created_at,
    })
}

fn settings_json(s: &SpamSettings) -> Value {
    json!({
        "enabled": s.enabled,
        "junk_score": s.junk_score,
        "quarantine_score": s.quarantine_score,
    })
}

pub async fn get_spam(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let id = user.info.id;
    let lists: Vec<Value> = ctx
        .store
        .spam_lists(Some(id))?
        .iter()
        .map(list_json)
        .collect();
    Ok(Json(json!({
        "settings": settings_json(&ctx.store.spam_settings(id)?),
        "defaults": settings_json(&SpamSettings::default()),
        "notify": ctx.store.quarantine_notify(id)?.as_str(),
        "lists": lists,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotifyBody {
    every: String,
}

/// How often the person hears about mail held for them: off, daily or
/// weekly.
pub async fn set_notify(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<NotifyBody>,
) -> ApiResult<Json<Value>> {
    let every = NotifyEvery::parse(&b.every)
        .ok_or_else(|| ApiError::bad_request("every is off, daily or weekly"))?;
    ctx.store.set_quarantine_notify(user.info.id, every)?;
    user.audit(&ctx, "quarantine summaries changed", every.as_str());
    Ok(Json(json!({ "notify": every.as_str() })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsBody {
    enabled: bool,
    junk_score: f64,
    quarantine_score: f64,
}

pub async fn set_spam(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<SettingsBody>,
) -> ApiResult<Json<Value>> {
    let s = SpamSettings {
        enabled: b.enabled,
        junk_score: b.junk_score,
        quarantine_score: b.quarantine_score,
    };
    ctx.store.set_spam_settings(user.info.id, &s)?;
    user.audit(
        &ctx,
        "spam settings changed",
        &if s.enabled {
            format!(
                "Junk at {}, quarantine at {}",
                s.junk_score, s.quarantine_score
            )
        } else {
            "filter off".into()
        },
    );
    Ok(Json(json!({ "settings": settings_json(&s) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListBody {
    kind: String,
    pattern: String,
}

fn parse_kind(kind: &str) -> ApiResult<ListKind> {
    ListKind::parse(kind).ok_or_else(|| ApiError::bad_request("kind is allow or block"))
}

pub async fn add_list(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<ListBody>,
) -> ApiResult<Json<Value>> {
    let e = ctx
        .store
        .add_spam_list(Some(user.info.id), parse_kind(&b.kind)?, &b.pattern)?;
    user.audit(
        &ctx,
        &format!("added to {} list", e.kind.as_str()),
        &e.pattern,
    );
    Ok(Json(list_json(&e)))
}

pub async fn delete_list(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if !ctx.store.delete_spam_list(Some(user.info.id), id)? {
        return Err(ApiError::not_found("list entry"));
    }
    user.audit(&ctx, "removed from a spam list", &id.to_string());
    Ok(Json(json!({ "status": "ok" })))
}

pub async fn my_quarantine(
    State(ctx): State<Arc<WebContext>>,
    user: User,
) -> ApiResult<Json<Value>> {
    let held: Vec<Value> = ctx
        .store
        .quarantine(Some(user.info.id), QUARANTINE_PAGE)?
        .iter()
        .map(held_json)
        .collect();
    Ok(Json(json!({ "messages": held })))
}

/// A held message the user may act on: their own, or anyone's for an
/// admin.
fn held(ctx: &WebContext, user: &User, id: i64) -> ApiResult<QuarantineItem> {
    match ctx.store.quarantine_item(id)? {
        Some(q) if q.account_id == user.info.id || user.is_admin() => Ok(q),
        _ => Err(ApiError::not_found("message")),
    }
}

/// The text of a held message, never its HTML, so nothing in it runs or
/// loads.
pub async fn quarantine_preview(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let q = held(&ctx, &user, id)?;
    let raw = ctx.store.read_blob(&q.blob)?;
    let parsed = mail_parser::MessageParser::default().parse(&raw);
    let text = parsed
        .as_ref()
        .and_then(|m| m.root().body_text(0).map(|t| t.into_owned()))
        .unwrap_or_default();
    let text: String = text.chars().take(5000).collect();
    let status = header_lines(&raw, "x-spam-status");
    let mut out = held_json(&q);
    out["text"] = json!(text);
    out["spam_status"] = json!(status);
    out["attachments"] = json!(
        parsed
            .as_ref()
            .map(|m| m
                .root()
                .attachments()
                .filter_map(|p| p.attachment_name().map(str::to_owned))
                .collect::<Vec<_>>())
            .unwrap_or_default()
    );
    Ok(Json(out))
}

/// A header's value with its folded lines joined, or "".
fn header_lines(raw: &[u8], name: &str) -> String {
    let head_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or(raw.len());
    let head = String::from_utf8_lossy(&raw[..head_end]);
    let mut out = String::new();
    let mut inside = false;
    for line in head.split("\r\n") {
        if line.starts_with([' ', '\t']) {
            if inside {
                out.push(' ');
                out.push_str(line.trim());
            }
            continue;
        }
        if inside {
            break;
        }
        if let Some((k, v)) = line.split_once(':')
            && k.eq_ignore_ascii_case(name)
        {
            inside = true;
            out.push_str(v.trim());
        }
    }
    out
}

pub async fn release(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let q = held(&ctx, &user, id)?;
    ctx.store.quarantine_release(id)?;
    user.audit(
        &ctx,
        "released from quarantine",
        &format!("{} to {}", q.header_from, q.address),
    );
    Ok(Json(json!({ "status": "ok" })))
}

pub async fn delete_held(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let q = held(&ctx, &user, id)?;
    ctx.store.quarantine_delete(id)?;
    user.audit(
        &ctx,
        "deleted from quarantine",
        &format!("{} to {}", q.header_from, q.address),
    );
    Ok(Json(json!({ "status": "ok" })))
}

pub async fn all_quarantine(
    State(ctx): State<Arc<WebContext>>,
    Admin(_user): Admin,
) -> ApiResult<Json<Value>> {
    let held: Vec<Value> = ctx
        .store
        .quarantine(None, QUARANTINE_PAGE)?
        .iter()
        .map(held_json)
        .collect();
    Ok(Json(json!({ "messages": held })))
}

pub async fn server_lists(
    State(ctx): State<Arc<WebContext>>,
    Admin(_user): Admin,
) -> ApiResult<Json<Value>> {
    let lists: Vec<Value> = ctx.store.spam_lists(None)?.iter().map(list_json).collect();
    let (spam, ham) = ctx.store.bayes_totals()?;
    Ok(Json(json!({
        "lists": lists,
        "bayes": {
            "spam": spam,
            "ham": ham,
            "needed": rexmail_filter::bayes::MIN_MESSAGES,
        },
    })))
}

pub async fn add_server_list(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(b): Json<ListBody>,
) -> ApiResult<Json<Value>> {
    let e = ctx
        .store
        .add_spam_list(None, parse_kind(&b.kind)?, &b.pattern)?;
    user.audit(
        &ctx,
        &format!("added to server {} list", e.kind.as_str()),
        &e.pattern,
    );
    Ok(Json(list_json(&e)))
}

pub async fn delete_server_list(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if !ctx.store.delete_spam_list(None, id)? {
        return Err(ApiError::not_found("list entry"));
    }
    user.audit(&ctx, "removed from a server spam list", &id.to_string());
    Ok(Json(json!({ "status": "ok" })))
}

#[cfg(test)]
mod tests {
    #[test]
    fn reads_folded_headers() {
        let raw = b"X-Spam-Status: Yes, score=7.0\r\n\ttests=A(1.0),\r\n\tB(6.0)\r\nSubject: x\r\n\r\nbody";
        assert_eq!(
            super::header_lines(raw, "x-spam-status"),
            "Yes, score=7.0 tests=A(1.0), B(6.0)"
        );
        assert_eq!(super::header_lines(raw, "x-none"), "");
    }
}
