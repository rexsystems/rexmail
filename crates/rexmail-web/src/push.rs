//! Web Push: the browsers and phones each person gets new-mail
//! notifications on, the server's key they subscribe with, and a test.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::User,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, header},
};
use rexmail_delivery::push;
use rexmail_store::{MAX_PUSH_ENDPOINT, MAX_PUSH_SUBSCRIPTIONS, PushSubscription};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn device_json(s: &PushSubscription) -> Value {
    json!({
        "id": s.id,
        "device": s.device,
        "created_at": s.created_at,
        "last_at": s.last_at,
        "last_ok": s.last_ok,
        "last_status": s.last_status,
        // The browser asking can tell which one is itself.
        "endpoint": s.endpoint,
    })
}

/// A short name for a browser from its User-Agent, like "Firefox on
/// Android", so people can tell their devices apart.
pub(crate) fn device_name(ua: &str) -> String {
    let browser = [
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("SamsungBrowser/", "Samsung Internet"),
        ("Firefox/", "Firefox"),
        ("FxiOS/", "Firefox"),
        ("CriOS/", "Chrome"),
        ("Chrome/", "Chrome"),
        ("Safari/", "Safari"),
    ]
    .iter()
    .find(|(k, _)| ua.contains(k))
    .map(|(_, n)| *n);
    let os = [
        ("Android", "Android"),
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("CrOS", "ChromeOS"),
        ("Mac OS X", "macOS"),
        ("Windows", "Windows"),
        ("Linux", "Linux"),
    ]
    .iter()
    .find(|(k, _)| ua.contains(k))
    .map(|(_, n)| *n);
    match (browser, os) {
        (Some(b), Some(o)) => format!("{b} on {o}"),
        (Some(b), None) => b.to_owned(),
        (None, Some(o)) => format!("A browser on {o}"),
        (None, None) => "A browser".to_owned(),
    }
}

/// The server's public key, for `pushManager.subscribe`.
pub async fn key(State(ctx): State<Arc<WebContext>>, _user: User) -> ApiResult<Json<Value>> {
    let key = ctx.delivery.vapid_public_key().await?;
    Ok(Json(json!({ "public_key": key })))
}

/// The person's devices and settings, with the key to subscribe with.
pub async fn get(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let key = ctx.delivery.vapid_public_key().await?;
    let account = user.info.id;
    let (subs, hide) = ctx
        .store
        .run(move |st| -> ApiResult<_> {
            Ok((
                st.push_subscriptions(account)?,
                st.push_hide_content(account)?,
            ))
        })
        .await?;
    Ok(Json(json!({
        "public_key": key,
        "devices": subs.iter().map(device_json).collect::<Vec<_>>(),
        "hide_content": hide,
        "max": MAX_PUSH_SUBSCRIPTIONS,
    })))
}

#[derive(Deserialize)]
pub struct Keys {
    p256dh: String,
    auth: String,
}

/// What `PushSubscription.toJSON()` gives.
#[derive(Deserialize)]
pub struct Subscription {
    endpoint: String,
    keys: Keys,
}

/// Turns notifications on for the browser asking.
pub async fn subscribe(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    headers: HeaderMap,
    Json(b): Json<Subscription>,
) -> ApiResult<Json<Value>> {
    let endpoint = b.endpoint.trim().to_owned();
    if endpoint.len() > MAX_PUSH_ENDPOINT {
        return Err(ApiError::bad_request("the push address is too long"));
    }
    push::check_keys(&b.keys.p256dh, &b.keys.auth).map_err(ApiError::bad_request)?;
    push::check_endpoint(&endpoint, ctx.delivery.push_private_ok)
        .await
        .map_err(|e| {
            ApiError::bad_request(format!("this browser's push service can't be used: {e}"))
        })?;
    let device = device_name(
        headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default(),
    );
    let account = user.info.id;
    let d = device.clone();
    let s = ctx
        .store
        .run(move |st| {
            st.add_push_subscription(account, &endpoint, &b.keys.p256dh, &b.keys.auth, &d)
        })
        .await?;
    user.audit(&ctx, "notifications on", &device);
    Ok(Json(json!({ "device": device_json(&s) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    endpoint: String,
}

/// Turns notifications off for the browser asking, by its push address.
pub async fn unsubscribe(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<Endpoint>,
) -> ApiResult<Json<Value>> {
    let account = user.info.id;
    let gone = ctx
        .store
        .run(move |st| st.delete_push_endpoint(account, b.endpoint.trim()))
        .await?;
    if gone {
        user.audit(&ctx, "notifications off", "this browser");
    }
    Ok(Json(json!({ "removed": gone })))
}

/// Stops notifications to one of the person's devices.
pub async fn remove(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if !ctx.store.delete_push_subscription(user.info.id, id)? {
        return Err(ApiError::not_found("device"));
    }
    user.audit(&ctx, "notifications off", &format!("device {id}"));
    Ok(Json(json!({ "removed": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    hide_content: bool,
}

pub async fn set_settings(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<Settings>,
) -> ApiResult<Json<Value>> {
    ctx.store
        .set_push_hide_content(user.info.id, b.hide_content)?;
    Ok(Json(json!({ "hide_content": b.hide_content })))
}

/// Sends a test notification to each of the person's devices now.
pub async fn test(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let results = ctx.delivery.push_test(user.info.id).await?;
    if results.is_empty() {
        return Err(ApiError::bad_request(
            "notifications aren't on in any browser yet",
        ));
    }
    let out: Vec<Value> = results
        .iter()
        .map(|r| {
            json!({
                "id": r.subscription_id,
                "device": r.device,
                "ok": r.ok,
                "status": r.status,
            })
        })
        .collect();
    Ok(Json(json!({ "results": out })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_get_short_names() {
        assert_eq!(
            device_name("Mozilla/5.0 (Android 14; Mobile; rv:133.0) Gecko/133.0 Firefox/133.0"),
            "Firefox on Android"
        );
        assert_eq!(
            device_name(
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
            ),
            "Safari on iPhone"
        );
        assert_eq!(
            device_name(
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0"
            ),
            "Edge on Windows"
        );
        assert_eq!(device_name(""), "A browser");
    }
}
