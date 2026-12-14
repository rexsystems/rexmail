//! The public side of mailing lists, without a login: the subscribe form,
//! the confirmation link and unsubscribing, including the one-click POST
//! of RFC 8058 that mail apps send for `List-Unsubscribe-Post`.
//!
//! Links carry signed tokens (see rexmail-store's lists). Following a
//! link only shows a page with a button: mail scanners that open every
//! link don't confirm or unsubscribe anyone. The subscribe form always
//! gives the same answer, so it doesn't tell who is on a list, and each
//! address may use it only a few times in ten minutes.

use crate::{WebContext, session::ClientIp};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use rexmail_store::{MailingList, SubscribeOutcome, TokenPurpose};
use serde::Deserialize;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// Subscribe requests one address may make in `WINDOW`.
const PER_WINDOW: u32 = 10;
const WINDOW: Duration = Duration::from_secs(600);
/// Addresses remembered at most; past that the oldest are dropped.
const MAX_TRACKED: usize = 100_000;

/// Counts subscribe requests per client address.
#[derive(Default)]
pub struct SubscribeLimiter {
    seen: Mutex<HashMap<IpAddr, (u32, Instant)>>,
}

impl SubscribeLimiter {
    /// Counts one request; false when the address made too many.
    pub fn allow(&self, ip: IpAddr) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if seen.len() >= MAX_TRACKED {
            seen.retain(|_, (_, at)| now.duration_since(*at) < WINDOW);
        }
        let e = seen.entry(ip).or_insert((0, now));
        if now.duration_since(e.1) >= WINDOW {
            *e = (0, now);
        }
        e.0 += 1;
        e.0 <= PER_WINDOW
    }
}

pub fn routes() -> Router<Arc<WebContext>> {
    Router::new()
        .route("/lists/subscribe", get(subscribe_page).post(subscribe))
        .route("/lists/confirm", get(confirm_page).post(confirm))
        .route(
            "/lists/unsubscribe",
            get(unsubscribe_page).post(unsubscribe),
        )
        .layer(DefaultBodyLimit::max(16 * 1024))
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// A small page with the panel's look, no scripts.
fn page(status: StatusCode, title: &str, body: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{t}</title>\
         <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#1c1c1c}}\
         h1{{font-size:1.4rem}}input[type=email]{{width:100%;padding:.5rem;font:inherit;margin:.5rem 0 1rem;box-sizing:border-box}}\
         button{{font:inherit;padding:.5rem 1rem;border-radius:.4rem;border:1px solid #333;background:#1c1c1c;color:#fff;cursor:pointer}}\
         .muted{{color:#666;font-size:.9rem}}</style></head><body><h1>{t}</h1>{body}</body></html>",
        t = escape(title),
    );
    let mut res = (status, html).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn list_name(l: &MailingList) -> String {
    if l.name.is_empty() {
        l.address.clone()
    } else {
        l.name.clone()
    }
}

fn broken_link() -> Response {
    page(
        StatusCode::NOT_FOUND,
        "This link doesn't work",
        "<p>It may be old or cut short. Copy the whole link from the message and try again.</p>",
    )
}

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    list: String,
}

/// A form to join a list, for links that point here.
async fn subscribe_page(
    State(ctx): State<Arc<WebContext>>,
    Query(q): Query<ListQuery>,
) -> Response {
    let address = q.list.chars().take(254).collect::<String>();
    let found = ctx
        .store
        .run(move |s| s.mailing_list_by_address(&address))
        .await
        .ok()
        .flatten();
    let Some(l) = found else {
        return page(
            StatusCode::NOT_FOUND,
            "No such list",
            "<p>Check the address you were given.</p>",
        );
    };
    let description = if l.description.is_empty() {
        String::new()
    } else {
        format!("<p>{}</p>", escape(&l.description).replace('\n', "<br>"))
    };
    page(
        StatusCode::OK,
        &format!("Subscribe to {}", list_name(&l)),
        &format!(
            "{description}<form method=\"post\" action=\"/lists/subscribe\">\
             <input type=\"hidden\" name=\"list\" value=\"{}\">\
             <label for=\"email\">Your mail address</label>\
             <input type=\"email\" id=\"email\" name=\"email\" required autocomplete=\"email\">\
             <input type=\"text\" name=\"website\" tabindex=\"-1\" autocomplete=\"off\" style=\"display:none\">\
             <button type=\"submit\">Subscribe</button></form>",
            escape(&l.address)
        ),
    )
}

/// A field of a form post (`application/x-www-form-urlencoded`).
fn field(body: &[u8], name: &str) -> String {
    url::form_urlencoded::parse(body)
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}

/// What the subscribe form sends.
struct SubscribeForm {
    list: String,
    email: String,
    /// Hidden from people; robots fill it in.
    website: String,
}

/// The answer to every subscribe request, whatever happened.
fn subscribe_answer() -> Response {
    page(
        StatusCode::OK,
        "Thanks",
        "<p>If this address can get the list, it's on its way: when the list asks you to \
         confirm, a message with a link is in your inbox now. Nothing comes until you follow it.</p>",
    )
}

async fn subscribe(
    State(ctx): State<Arc<WebContext>>,
    ClientIp(ip): ClientIp,
    body: Bytes,
) -> Response {
    let f = SubscribeForm {
        list: field(&body, "list"),
        email: field(&body, "email"),
        website: field(&body, "website"),
    };
    if !ctx.list_limiter.allow(ip) {
        return page(
            StatusCode::TOO_MANY_REQUESTS,
            "Too many requests",
            "<p>Try again in a few minutes.</p>",
        );
    }
    if !f.website.is_empty() || f.list.len() > 254 || f.email.len() > 254 {
        return subscribe_answer();
    }
    // The work happens after the answer, so how long the answer takes
    // tells nothing either.
    let ctx2 = ctx.clone();
    tokio::spawn(async move {
        let d = ctx2.delivery.clone();
        let max = d.lists.max_subscribers as usize;
        let r = ctx2
            .store
            .run(move |st| {
                let Some(list) = st.mailing_list_by_address(&f.list)? else {
                    return Ok(());
                };
                let Ok(address) = rexmail_store::normalize_address(&f.email) else {
                    return Ok(());
                };
                let address = address.to_lowercase();
                if address == list.address {
                    return Ok(());
                }
                if let SubscribeOutcome::Confirm(sub) =
                    st.request_subscription(list.id, &address, max)?
                {
                    d.send_list_confirmation(st, &list, sub, &address)?;
                }
                Ok::<_, rexmail_store::StoreError>(())
            })
            .await;
        if let Err(e) = r {
            tracing::warn!("list subscription: {e}");
        }
    });
    subscribe_answer()
}

#[derive(Deserialize)]
pub struct TokenQuery {
    #[serde(default)]
    t: String,
}

/// A page with one button that posts the token back.
fn button_page(ctx_title: &str, text: &str, action: &str, token: &str, button: &str) -> Response {
    page(
        StatusCode::OK,
        ctx_title,
        &format!(
            "<p>{}</p><form method=\"post\" action=\"{action}\">\
             <input type=\"hidden\" name=\"t\" value=\"{}\">\
             <button type=\"submit\">{}</button></form>",
            escape(text),
            escape(token),
            escape(button)
        ),
    )
}

/// The list and subscriber a token names, if it is good.
async fn by_token(
    ctx: &WebContext,
    token: String,
    purpose: TokenPurpose,
) -> Option<(MailingList, rexmail_store::Subscriber)> {
    if token.len() > 200 {
        return None;
    }
    ctx.store
        .run(move |s| {
            let Some(id) = s.check_list_token(&token, purpose)? else {
                return Ok(None);
            };
            let Some(sub) = s.subscriber(id)? else {
                return Ok(None);
            };
            Ok::<_, rexmail_store::StoreError>(s.mailing_list(sub.list_id)?.map(|l| (l, sub)))
        })
        .await
        .ok()
        .flatten()
}

async fn confirm_page(State(ctx): State<Arc<WebContext>>, Query(q): Query<TokenQuery>) -> Response {
    let Some((l, sub)) = by_token(&ctx, q.t.clone(), TokenPurpose::Confirm).await else {
        return broken_link();
    };
    button_page(
        &format!("Subscribe to {}", list_name(&l)),
        &format!("Send {} to {}?", list_name(&l), sub.address),
        "/lists/confirm",
        &q.t,
        "Yes, subscribe",
    )
}

async fn confirm(State(ctx): State<Arc<WebContext>>, body: Bytes) -> Response {
    let Some((l, sub)) = by_token(&ctx, field(&body, "t"), TokenPurpose::Confirm).await else {
        return broken_link();
    };
    let id = sub.id;
    match ctx.store.run(move |s| s.confirm_subscriber(id)).await {
        Ok(Some(_)) => page(
            StatusCode::OK,
            "You're subscribed",
            &format!(
                "<p>{} will come to {}. Every message has a link to leave.</p>",
                escape(&list_name(&l)),
                escape(&sub.address)
            ),
        ),
        Ok(None) => page(
            StatusCode::OK,
            "Nothing to confirm",
            "<p>This address left the list, or its mail couldn't be delivered. Subscribe again \
             from the list's form if you want it back.</p>",
        ),
        Err(_) => page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            "<p>Try again in a moment.</p>",
        ),
    }
}

async fn unsubscribe_page(
    State(ctx): State<Arc<WebContext>>,
    Query(q): Query<TokenQuery>,
) -> Response {
    let Some((l, sub)) = by_token(&ctx, q.t.clone(), TokenPurpose::Unsubscribe).await else {
        return broken_link();
    };
    button_page(
        &format!("Leave {}", list_name(&l)),
        &format!("Stop sending {} to {}?", list_name(&l), sub.address),
        "/lists/unsubscribe",
        &q.t,
        "Unsubscribe",
    )
}

/// Unsubscribes: the page's button, or a mail app's one-click POST to the
/// address in `List-Unsubscribe` (RFC 8058: the token is in the query and
/// the body says `List-Unsubscribe=One-Click`, in whatever form encoding).
async fn unsubscribe(
    State(ctx): State<Arc<WebContext>>,
    Query(q): Query<TokenQuery>,
    body: Bytes,
) -> Response {
    let from_body = field(&body, "t");
    let token = if from_body.is_empty() { q.t } else { from_body };
    let Some((l, sub)) = by_token(&ctx, token, TokenPurpose::Unsubscribe).await else {
        return broken_link();
    };
    let id = sub.id;
    match ctx.store.run(move |s| s.unsubscribe(id)).await {
        Ok(_) => page(
            StatusCode::OK,
            "You're unsubscribed",
            &format!(
                "<p>{} won't come to {} any more.</p>",
                escape(&list_name(&l)),
                escape(&sub.address)
            ),
        ),
        Err(_) => page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Something went wrong",
            "<p>Try again in a moment.</p>",
        ),
    }
}
