//! Webhooks: each person's own addresses that mail events are posted to.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    random_token,
    session::User,
};
use axum::{
    Json,
    extract::{Path, State},
};
use rexmail_delivery::webhooks::{self as hooks, EVENT_TEST};
use rexmail_store::{EVENT_RECEIVED, MAX_WEBHOOKS, WEBHOOK_EVENTS, Webhook, WebhookSettings, now};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn webhook_json(w: &Webhook) -> Value {
    json!({
        "id": w.id,
        "url": w.url,
        "description": w.description,
        "active": w.active,
        "include_junk": w.include_junk,
        "include_body": w.include_body,
        "events": w.events,
        "created_at": w.created_at,
        "last_at": w.last_at,
        "last_ok": w.last_ok,
        "last_status": w.last_status,
        "pending": w.pending,
        "secret_hint": w.secret_hint,
    })
}

fn new_secret() -> String {
    format!("whsec_{}", random_token())
}

/// Checks the settings, and that the address points where its owner's
/// webhooks may go.
async fn checked(user: &User, s: &mut WebhookSettings) -> ApiResult<()> {
    s.validate(user.is_admin())?;
    hooks::check_url(&s.url, user.is_admin())
        .await
        .map_err(ApiError::bad_request)
}

fn found(ctx: &WebContext, user: &User, id: i64) -> ApiResult<Webhook> {
    ctx.store
        .webhook(user.info.id, id)?
        .ok_or_else(|| ApiError::not_found("no such webhook"))
}

pub async fn list(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let hooks: Vec<Value> = ctx
        .store
        .webhooks(user.info.id)?
        .iter()
        .map(webhook_json)
        .collect();
    Ok(Json(json!({
        "webhooks": hooks,
        "max": MAX_WEBHOOKS,
        "may_use_http": user.is_admin(),
        "events": WEBHOOK_EVENTS,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewBody {
    url: String,
    #[serde(default)]
    description: String,
    #[serde(default)]
    include_junk: bool,
    #[serde(default = "yes")]
    include_body: bool,
    #[serde(default = "received")]
    events: Vec<String>,
}

fn yes() -> bool {
    true
}

fn received() -> Vec<String> {
    vec![EVENT_RECEIVED.to_owned()]
}

/// Adds a webhook. Its secret is in the answer, this one time.
pub async fn add(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<NewBody>,
) -> ApiResult<Json<Value>> {
    let mut s = WebhookSettings {
        url: b.url,
        description: b.description,
        active: true,
        include_junk: b.include_junk,
        include_body: b.include_body,
        events: b.events,
    };
    checked(&user, &mut s).await?;
    let secret = new_secret();
    let w = ctx.store.add_webhook(user.info.id, &s, &secret)?;
    user.audit(&ctx, "webhook added", &w.url);
    Ok(Json(
        json!({ "webhook": webhook_json(&w), "secret": secret }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeBody {
    url: Option<String>,
    description: Option<String>,
    active: Option<bool>,
    include_junk: Option<bool>,
    include_body: Option<bool>,
    events: Option<Vec<String>>,
}

/// Changes what is given and keeps the rest.
pub async fn update(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(b): Json<ChangeBody>,
) -> ApiResult<Json<Value>> {
    let w = found(&ctx, &user, id)?;
    let url_changed = b.url.as_deref().is_some_and(|u| u.trim() != w.url);
    let mut s = WebhookSettings {
        url: b.url.unwrap_or(w.url),
        description: b.description.unwrap_or(w.description),
        active: b.active.unwrap_or(w.active),
        include_junk: b.include_junk.unwrap_or(w.include_junk),
        include_body: b.include_body.unwrap_or(w.include_body),
        events: b.events.unwrap_or(w.events),
    };
    if url_changed {
        checked(&user, &mut s).await?;
    } else {
        // The address stays: an admin's http:// one made earlier is kept
        // even when its owner is no longer an admin, but goes nowhere.
        s.validate(true)?;
    }
    let w = ctx
        .store
        .update_webhook(user.info.id, id, &s)?
        .ok_or_else(|| ApiError::not_found("no such webhook"))?;
    user.audit(
        &ctx,
        "webhook changed",
        &format!("{} {}", w.url, if w.active { "on" } else { "off" }),
    );
    Ok(Json(json!({ "webhook": webhook_json(&w) })))
}

pub async fn remove(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let w = found(&ctx, &user, id)?;
    ctx.store.delete_webhook(user.info.id, id)?;
    user.audit(&ctx, "webhook removed", &w.url);
    Ok(Json(json!({ "ok": true })))
}

/// Gives a webhook a new secret, shown this one time.
pub async fn new_secret_for(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let w = found(&ctx, &user, id)?;
    let secret = new_secret();
    ctx.store.set_webhook_secret(user.info.id, id, &secret)?;
    user.audit(&ctx, "webhook secret changed", &w.url);
    Ok(Json(json!({ "secret": secret })))
}

/// Posts a `webhook.test` event at once and says how it went.
pub async fn test(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let w = found(&ctx, &user, id)?;
    let secret = ctx
        .store
        .webhook_secret(user.info.id, id)?
        .ok_or_else(|| ApiError::not_found("no such webhook"))?;
    let body = json!({
        "event": EVENT_TEST,
        "id": format!("evt_test_{}", random_token()),
        "created_at": now(),
        "account": user.info.address,
        "webhook_id": w.id,
    })
    .to_string();
    let r = hooks::post(
        &w.url,
        &secret,
        EVENT_TEST,
        "whd_test",
        &body,
        user.is_admin(),
    )
    .await;
    let (ok, status) = match r {
        Ok(s) => (true, s),
        Err(e) => (false, e),
    };
    ctx.store.record_webhook_test(w.id, ok, &status)?;
    Ok(Json(json!({ "ok": ok, "status": status })))
}
