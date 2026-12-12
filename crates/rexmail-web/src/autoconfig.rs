//! Where mail apps get their settings: Thunderbird's autoconfig file and
//! Outlook's autodiscover answer, both public, and the Apple profile a
//! signed-in person downloads. What's in them lives in
//! `rexmail-autoconfig`.
//!
//! The public answers only say whether a domain is served here, which its
//! MX record says too. They never tell whether an address exists.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::User,
};
use axum::{
    Router,
    extract::{Query, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use rexmail_autoconfig::{apple, autodiscover, thunderbird};
use rexmail_dav::xml;
use serde::Deserialize;
use std::sync::Arc;

/// Largest autodiscover request; real ones are under 1 KB.
const MAX_REQUEST: usize = 16 * 1024;

pub fn routes() -> Router<Arc<WebContext>> {
    Router::new()
        .route("/mail/config-v1.1.xml", get(thunderbird_config))
        .route(
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            get(thunderbird_config),
        )
}

fn xml_response(body: String) -> Response {
    (
        [
            (header::CONTENT_TYPE, "text/xml; charset=utf-8"),
            (header::CACHE_CONTROL, "no-cache"),
        ],
        body,
    )
        .into_response()
}

#[derive(Deserialize)]
struct ConfigQuery {
    emailaddress: Option<String>,
}

/// `config-v1.1.xml`. The domain comes from the address when the app sends
/// one, otherwise from the name it asked: `autoconfig.<domain>`, or the
/// domain itself for the well-known address.
async fn thunderbird_config(
    State(ctx): State<Arc<WebContext>>,
    Query(q): Query<ConfigQuery>,
    req: Request,
) -> ApiResult<Response> {
    let domain = match q.emailaddress.as_deref().filter(|a| !a.is_empty()) {
        Some(address) => rexmail_store::domain_of(address.trim()).to_lowercase(),
        None => {
            let host = crate::request_host(&req).unwrap_or_default().to_lowercase();
            let host = host.split(':').next().unwrap_or("");
            host.strip_prefix("autoconfig.").unwrap_or(host).to_owned()
        }
    };
    let real = ctx
        .store
        .real_domain(&domain)?
        .ok_or_else(|| ApiError::not_found("settings for this domain"))?;
    thunderbird::config(&ctx.services, &domain, &real)
        .map(xml_response)
        .ok_or_else(|| ApiError::not_found("a mail service"))
}

/// Answers an autodiscover request. Outlook writes the path in several
/// mixes of case, so the panel's fallback sends them here.
pub async fn autodiscover(ctx: Arc<WebContext>, req: Request) -> Response {
    if !matches!(*req.method(), Method::GET | Method::HEAD | Method::POST) {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    let Ok(body) = axum::body::to_bytes(req.into_body(), MAX_REQUEST).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let settings = requested_address(&body).and_then(|address| {
        let domain = rexmail_store::domain_of(&address);
        match ctx.store.real_domain(domain) {
            Ok(Some(real)) => {
                // Alias domains sign in with the address on the real one.
                let login = format!("{}{real}", &address[..address.len() - domain.len()]);
                autodiscover::settings(&ctx.services, &address, &login)
                    .ok_or(autodiscover::Refusal::UnknownAddress)
            }
            Ok(None) => Err(autodiscover::Refusal::UnknownAddress),
            Err(e) => {
                tracing::error!("autodiscover: {e}");
                Err(autodiscover::Refusal::UnknownAddress)
            }
        }
    });
    xml_response(settings.unwrap_or_else(|why| autodiscover::refusal(why, rexmail_store::now())))
}

/// The address an autodiscover request asks about.
fn requested_address(body: &[u8]) -> Result<String, autodiscover::Refusal> {
    use autodiscover::Refusal::{InvalidRequest, UnknownSchema};
    let text = std::str::from_utf8(body).map_err(|_| InvalidRequest)?;
    let root = xml::parse(text.trim_start_matches('\u{feff}')).map_err(|_| InvalidRequest)?;
    // The namespace depends on the client, the names don't.
    let request = root
        .children
        .iter()
        .find(|e| e.name == "Request")
        .filter(|_| root.name == "Autodiscover")
        .ok_or(InvalidRequest)?;
    let field = |name: &str| {
        let e = request.children.iter().find(|e| e.name == name)?;
        Some(e.text.trim()).filter(|t| !t.is_empty())
    };
    if field("AcceptableResponseSchema").is_some_and(|s| s != autodiscover::OUTLOOK_SCHEMA) {
        return Err(UnknownSchema);
    }
    field("EMailAddress")
        .and_then(|a| rexmail_store::normalize_address(a).ok())
        .ok_or(InvalidRequest)
}

/// The signed-in person's profile for an iPhone, iPad or Mac.
pub async fn apple_profile(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Response> {
    let profile = apple::profile(&ctx.services, &user.info.address, &user.info.display_name)
        .ok_or_else(|| ApiError::not_found("a mail service"))?;
    Ok((
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(apple::CONTENT_TYPE),
            ),
            (
                header::CONTENT_DISPOSITION,
                HeaderValue::from_static("attachment; filename=\"mail.mobileconfig\""),
            ),
        ],
        profile,
    )
        .into_response())
}
