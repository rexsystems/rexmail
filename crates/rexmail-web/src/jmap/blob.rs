//! Uploads, downloads and the push channel (EventSource).

use super::{JmapUser, email::read_blob_of, problem};
use crate::WebContext;
use axum::{
    body::Bytes,
    extract::{Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{
        IntoResponse, Response,
        sse::{Event, KeepAlive, Sse},
    },
};
use rexmail_store::ChangeKind;
use serde::Deserialize;
use serde_json::json;
use std::{convert::Infallible, sync::Arc, time::Duration};

/// Largest single upload.
pub(crate) const MAX_UPLOAD: usize = 25 * 1024 * 1024;
/// Most bytes an account may have uploaded and not used yet.
const MAX_PENDING: u64 = 200 * 1024 * 1024;
/// How often the push channel looks for changes.
const PUSH_POLL: Duration = Duration::from_secs(2);
/// Longest a push connection stays open, so dead ones end.
const PUSH_MAX: Duration = Duration::from_secs(30 * 60);

fn not_found() -> Response {
    problem(StatusCode::NOT_FOUND, "about:blank", "no such blob")
}

/// A content type safe to store and send back.
fn clean_type(t: Option<&str>) -> String {
    t.map(|t| {
        t.split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    })
    .filter(|t| {
        t.contains('/')
            && t.len() < 128
            && t.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"/.+-_".contains(&c))
    })
    .unwrap_or_else(|| "application/octet-stream".into())
}

pub(crate) async fn upload(
    State(ctx): State<Arc<WebContext>>,
    user: JmapUser,
    Path(account): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if account != user.account_id() {
        return problem(StatusCode::NOT_FOUND, "about:blank", "no such account");
    }
    let ctype = clean_type(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok()),
    );
    let id = user.id;
    let size = body.len() as u64;
    let t = ctype.clone();
    let stored = ctx
        .store
        .run(move |st| -> rexmail_store::Result<Option<String>> {
            if st.upload_bytes(id)? + size > MAX_PENDING {
                return Ok(None);
            }
            let blob = st.put_blob(&body)?;
            st.add_upload(id, &blob, &t, size)?;
            Ok(Some(blob))
        })
        .await;
    match stored {
        Ok(Some(blob)) => {
            let mut res = (
                StatusCode::CREATED,
                json!({
                    "accountId": account,
                    "blobId": blob,
                    "type": ctype,
                    "size": size,
                })
                .to_string(),
            )
                .into_response();
            res.headers_mut().insert(
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/json"),
            );
            res
        }
        Ok(None) => problem(
            StatusCode::PAYLOAD_TOO_LARGE,
            "urn:ietf:params:jmap:error:limit",
            "too many uploads waiting to be used; use or wait for them first",
        ),
        Err(e) => crate::error::ApiError::from(e).into_response(),
    }
}

#[derive(Deserialize)]
pub(crate) struct DownloadQuery {
    #[serde(rename = "type")]
    ctype: Option<String>,
}

pub(crate) async fn download(
    State(ctx): State<Arc<WebContext>>,
    user: JmapUser,
    Path((account, blob, name)): Path<(String, String, String)>,
    Query(q): Query<DownloadQuery>,
) -> Response {
    // The signed-in account's own blobs, or messages in folders another
    // account shares with it.
    let Some(owner) = account
        .strip_prefix('a')
        .and_then(|n| n.parse::<i64>().ok())
    else {
        return not_found();
    };
    let id = user.id;
    let found = ctx
        .store
        .run(move |st| {
            let upload_type = if blob.contains('_') || owner != id {
                None
            } else {
                st.upload(id, &blob).ok().flatten().map(|u| u.ctype)
            };
            read_blob_of(st, id, owner, &blob).map(|r| (r, upload_type))
        })
        .await;
    match found {
        Ok((Some((data, info)), upload_type)) => {
            let ctype = q
                .ctype
                .as_deref()
                .map(|t| clean_type(Some(t)))
                .or_else(|| info.map(|(t, _)| t))
                .or(upload_type)
                .unwrap_or_else(|| "message/rfc822".into());
            let name: String = name.chars().filter(|c| !c.is_control()).take(200).collect();
            crate::mail::download(data, &ctype, &name)
        }
        Ok((None, _)) => not_found(),
        Err(e) => problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "about:blank",
            &e.description,
        ),
    }
}

#[derive(Deserialize)]
pub(crate) struct PushQuery {
    types: Option<String>,
    closeafter: Option<String>,
    ping: Option<u64>,
}

/// The states a push event reports, per account: the user's own, and
/// those of people who share folders with them.
fn states(
    st: &rexmail_store::Store,
    account: i64,
) -> rexmail_store::Result<serde_json::Map<String, serde_json::Value>> {
    let mut out = serde_json::Map::new();
    let email = st.change_state(account, ChangeKind::Email)?.to_string();
    let mailbox = st.change_state(account, ChangeKind::Mailbox)?.to_string();
    out.insert(
        format!("a{account}"),
        json!({
            "Email": email,
            "Thread": email,
            "EmailDelivery": email,
            "Mailbox": mailbox,
        }),
    );
    for (owner, _, _) in super::sharers(st, account)? {
        let email = st.change_state(owner, ChangeKind::Email)?.to_string();
        let mailbox = st.change_state(owner, ChangeKind::Mailbox)?.to_string();
        out.insert(
            format!("a{owner}"),
            json!({
                "Email": email,
                "Thread": email,
                "Mailbox": mailbox,
            }),
        );
    }
    Ok(out)
}

pub(crate) async fn event_source(
    State(ctx): State<Arc<WebContext>>,
    user: JmapUser,
    Query(q): Query<PushQuery>,
) -> Response {
    let wanted: Option<Vec<String>> = q
        .types
        .as_deref()
        .filter(|t| *t != "*")
        .map(|t| t.split(',').map(|s| s.trim().to_owned()).collect());
    let close_after_state = q.closeafter.as_deref() == Some("state");
    let ping = q.ping.unwrap_or(0).clamp(0, 600);
    let account = user.id;
    let aid = user.account_id();
    struct Push {
        ctx: Arc<WebContext>,
        last: Option<serde_json::Map<String, serde_json::Value>>,
        version: u64,
        started: tokio::time::Instant,
        done: bool,
    }
    let start = Push {
        ctx: ctx.clone(),
        last: None,
        version: u64::MAX,
        started: tokio::time::Instant::now(),
        done: false,
    };
    let stream = futures_util::stream::unfold(start, move |mut p| {
        let wanted = wanted.clone();
        let aid = aid.clone();
        async move {
            loop {
                if p.done || p.started.elapsed() > PUSH_MAX {
                    return None;
                }
                let v = p.ctx.store.version();
                if v != p.version {
                    p.version = v;
                    let now = p.ctx.store.run(move |st| states(st, account)).await.ok()?;
                    let mut changed = serde_json::Map::new();
                    for (acc, types) in &now {
                        let before = p.last.as_ref().and_then(|l| l.get(acc));
                        let mut diff = serde_json::Map::new();
                        for (k, val) in types.as_object()? {
                            let differs = before.and_then(|b| b.get(k)) != Some(val);
                            let asked = wanted.as_ref().is_none_or(|w| w.iter().any(|x| x == k));
                            if differs && asked {
                                diff.insert(k.clone(), val.clone());
                            }
                        }
                        if !diff.is_empty() {
                            changed.insert(acc.clone(), diff.into());
                        }
                    }
                    let first = p.last.is_none();
                    p.last = Some(now);
                    if first || !changed.is_empty() {
                        if first && changed.is_empty() {
                            changed.insert(aid.clone(), json!({}));
                        }
                        let body = json!({
                            "@type": "StateChange",
                            "changed": changed,
                        });
                        p.done = close_after_state && !first;
                        let ev = Event::default().event("state").data(body.to_string());
                        return Some((Ok::<_, Infallible>(ev), p));
                    }
                }
                tokio::time::sleep(PUSH_POLL).await;
            }
        }
    });
    let keep = if ping > 0 {
        KeepAlive::new().interval(Duration::from_secs(ping)).event(
            Event::default()
                .event("ping")
                .data(format!("{{\"interval\":{ping}}}")),
        )
    } else {
        KeepAlive::new().interval(Duration::from_secs(60))
    };
    let mut res = Sse::new(stream).keep_alive(keep).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn types_are_cleaned() {
        assert_eq!(clean_type(Some("Image/PNG; x=1")), "image/png");
        assert_eq!(
            clean_type(Some("text/html\r\nX: y")),
            "application/octet-stream"
        );
        assert_eq!(clean_type(None), "application/octet-stream");
    }
}
