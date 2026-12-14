//! The web panel: a JSON API for accounts, domains, aliases, DNS and
//! security, plus the panel's own pages, served over HTTPS.
//!
//! Security choices, in one place:
//! - Sessions are random 256-bit tokens in a `__Host-` cookie that is
//!   `Secure`, `HttpOnly` and `SameSite=Strict`. The database only keeps
//!   their SHA-256, so a stolen database can't be used to sign in.
//! - Every request that changes something must carry the `X-Rexmail`
//!   header and, when the browser sends one, a matching `Origin`. Browsers
//!   can't add that header across sites without a CORS answer, which this
//!   server never gives.
//! - Password logins share the per-IP limit of IMAP and SMTP. Wrong
//!   authenticator codes count toward it too.
//! - A second factor (authenticator app or passkey) is asked for after the
//!   password; a passkey alone can also sign in, because it already proves
//!   both possession and the user's PIN or fingerprint.
//! - Single sign-on (OpenID Connect, off unless set up) counts as a full
//!   sign-in, as the provider runs its own second factor; `require_local_2fa`
//!   asks for the account's own one on top. See `oidc`.
//! - Pages get a strict Content-Security-Policy, no framing, HSTS and no
//!   referrer.

mod addressing;
mod admin;
mod ai;
mod assets;
mod auth;
mod autoconfig;
mod backups;
mod bimi;
mod dav;
mod dmarc;
mod error;
mod forwarding;
mod imapsync;
mod jmap;
mod limits;
mod lists;
mod lists_public;
mod logs;
mod mail;
mod me;
mod monitor;
pub mod oidc;
pub mod openpgp;
mod pgpkey;
mod push;
mod resources;
mod rules;
mod search;
mod server;
mod session;
mod spam;
mod tls;
mod totp;
mod webhooks;

pub use ai::Ai;
pub use monitor::{Monitor, serve_monitoring};
pub use server::{http_redirect, https_config, serve_https, serve_https_behind};

use axum::{
    Router,
    extract::{DefaultBodyLimit, Request},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
};
use rexmail_store::Store;
use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use webauthn_rs::prelude::{
    DiscoverableAuthentication, PasskeyAuthentication, PasskeyRegistration, Url, Webauthn,
    WebauthnBuilder,
};

/// Everything the panel needs.
pub struct WebContext {
    pub store: Store,
    pub auth: Arc<rexmail_auth::Authenticator>,
    pub hostname: String,
    /// The address people type, like `https://mail.example.com`.
    pub public_url: String,
    /// The certificate in use, to show when it expires.
    pub live_cert: Option<Arc<rexmail_tls::LiveCert>>,
    /// The listeners, to show on the overview.
    pub listeners: Vec<(String, SocketAddr)>,
    pub started: Instant,
    /// Hands mail sent from the webmail to mailboxes and the queue.
    pub delivery: Arc<rexmail_delivery::Delivery>,
    /// Largest message the webmail may send, in bytes.
    pub max_message_size: usize,
    /// What mail apps are told to connect to.
    pub services: rexmail_autoconfig::Services,
    /// JMAP's login cache.
    pub jmap: jmap::JmapState,
    /// CalDAV and CardDAV, when the server runs them.
    pub dav: Option<Arc<rexmail_dav::Dav>>,
    webauthn: Option<Webauthn>,
    pending: Mutex<Pending>,
    /// IMAP sync jobs, when the server runs them.
    pub sync: Option<Arc<rexmail_sync::SyncService>>,
    /// Backups, when the server runs them.
    pub backup: Option<Arc<rexmail_backup::BackupService>>,
    /// How long the logs are kept, to say so on their page.
    pub logs: rexmail_config::LogsConfig,
    /// Health and metrics.
    pub monitor: Arc<Monitor>,
    /// Single sign-on with OpenID Connect, when it is set up.
    pub oidc: Option<Arc<oidc::Oidc>>,
    /// Help from Claude in the webmail; off unless configured.
    pub ai: Arc<Ai>,
    /// Counts requests to the public list subscribe form.
    list_limiter: lists_public::SubscribeLimiter,
}

/// Short-lived state between two steps of a login or a setup.
#[derive(Default)]
struct Pending {
    /// Password checked, second factor still to come.
    tickets: HashMap<String, Ticket>,
    /// Passkey sign-ins in progress.
    passkey_logins: HashMap<String, (PasskeyLogin, Instant)>,
    /// Passkeys being added, by account.
    passkey_regs: HashMap<i64, (PasskeyRegistration, Instant)>,
    /// Authenticator secrets shown but not confirmed yet, by account.
    totp_setups: HashMap<i64, (Vec<u8>, Instant)>,
}

struct Ticket {
    account_id: i64,
    expires: Instant,
    failures: u32,
    /// The first step was single sign-on, not a password.
    sso: bool,
}

enum PasskeyLogin {
    /// Second factor for this account.
    For(i64, PasskeyAuthentication),
    /// Passkey alone; the passkey says whose it is.
    Discoverable(DiscoverableAuthentication),
}

/// How long the second step of a login may take.
const STEP_TIMEOUT: Duration = Duration::from_secs(5 * 60);

impl Pending {
    fn sweep(&mut self) {
        let now = Instant::now();
        self.tickets.retain(|_, t| t.expires > now);
        self.passkey_logins
            .retain(|_, (_, at)| now.duration_since(*at) < STEP_TIMEOUT);
        self.passkey_regs
            .retain(|_, (_, at)| now.duration_since(*at) < STEP_TIMEOUT);
        self.totp_setups
            .retain(|_, (_, at)| now.duration_since(*at) < Duration::from_secs(15 * 60));
    }
}

impl WebContext {
    pub fn new(
        store: Store,
        auth: Arc<rexmail_auth::Authenticator>,
        hostname: &str,
        public_url: &str,
    ) -> Self {
        let webauthn = make_webauthn(public_url);
        if webauthn.is_none() {
            tracing::warn!("passkeys are off: {public_url} isn't an address they can be tied to");
        }
        let delivery = Arc::new(rexmail_delivery::Delivery::new(store.clone(), hostname));
        WebContext {
            monitor: Arc::new(Monitor::new(store.clone(), None)),
            store,
            auth,
            delivery,
            max_message_size: 25 * 1024 * 1024,
            hostname: hostname.to_owned(),
            public_url: public_url.to_owned(),
            live_cert: None,
            listeners: Vec::new(),
            services: rexmail_autoconfig::Services::standard(hostname, public_url),
            started: Instant::now(),
            jmap: jmap::JmapState::default(),
            dav: None,
            webauthn,
            pending: Mutex::new(Pending::default()),
            sync: None,
            backup: None,
            logs: rexmail_config::LogsConfig::default(),
            oidc: None,
            ai: Arc::new(Ai::off()),
            list_limiter: lists_public::SubscribeLimiter::default(),
        }
    }

    /// Forgets the remembered mail-app logins of an account (JMAP,
    /// CalDAV, CardDAV), after its password or app passwords change.
    pub fn forget_logins(&self, account: i64) {
        self.jmap.forget(account);
        if let Some(dav) = &self.dav {
            dav.forget(account);
        }
    }

    fn pending(&self) -> std::sync::MutexGuard<'_, Pending> {
        let mut p = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        p.sweep();
        p
    }
}

fn make_webauthn(public_url: &str) -> Option<Webauthn> {
    let url = Url::parse(public_url).ok()?;
    let host = url.host_str()?.to_owned();
    // Passkeys need a name, not an IP address.
    if host.parse::<std::net::IpAddr>().is_ok() {
        return None;
    }
    WebauthnBuilder::new(&host, &url)
        .ok()?
        .rp_name("rexmail")
        .build()
        .ok()
}

/// What scripts can do with an API key, in the OpenAPI format. The panel's
/// API page is made from it, and so can be other people's clients.
async fn openapi() -> impl IntoResponse {
    (
        [(header::CONTENT_TYPE, "application/json")],
        include_str!("../openapi.json"),
    )
}

/// A random token, 256 bits, URL-safe.
pub(crate) fn random_token() -> String {
    use base64::Engine as _;
    let mut b = [0u8; 32];
    getrandom::fill(&mut b).expect("the system has no randomness");
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

/// The panel's routes: the API under `/api`, the pages for everything else.
pub fn router(ctx: Arc<WebContext>) -> Router {
    let api = Router::new()
        .route("/auth/login", post(auth::login))
        .route("/auth/totp", post(auth::totp))
        .route("/auth/passkey/start", post(auth::passkey_start))
        .route("/auth/passkey/finish", post(auth::passkey_finish))
        .route("/auth/logout", post(auth::logout))
        .route("/auth/sso", get(oidc::info))
        .route("/auth/sso/start", get(oidc::start))
        .route("/auth/sso/callback", get(oidc::callback))
        .route("/me", get(me::get_me))
        .route("/me/password", post(me::change_password))
        .route("/me/apple-profile", get(autoconfig::apple_profile))
        .route("/me/name", post(me::change_name))
        .route("/me/totp/setup", post(me::totp_setup))
        .route("/me/totp/enable", post(me::totp_enable))
        .route("/me/totp/disable", post(me::totp_disable))
        .route("/me/passkeys/start", post(me::passkey_start))
        .route("/me/passkeys/finish", post(me::passkey_finish))
        .route("/me/passkeys/{id}", delete(me::passkey_delete))
        .route(
            "/me/app-passwords",
            get(me::app_passwords).post(me::add_app_password),
        )
        .route("/me/app-passwords/{id}", delete(me::delete_app_password))
        .route("/me/api-keys", get(me::api_keys).post(me::add_api_key))
        .route("/me/api-keys/{id}", delete(me::delete_api_key))
        .route("/me/rules", get(rules::get_rules).put(rules::set_rules))
        .route(
            "/me/auto-replies",
            get(rules::list_auto_replies).put(rules::save_auto_reply),
        )
        .route("/me/auto-replies/{id}", delete(rules::delete_auto_reply))
        .route("/me/reply-templates", put(rules::save_template))
        .route("/me/reply-templates/{id}", delete(rules::delete_template))
        .route("/me/sieve", get(rules::list_scripts))
        .route("/me/sieve-check", post(rules::check_script))
        .route("/me/sieve-active", put(rules::set_active))
        .route(
            "/me/sieve/{name}",
            get(rules::get_script)
                .put(rules::put_script)
                .delete(rules::delete_script),
        )
        .route("/me/sieve/{name}/rename", post(rules::rename_script))
        .route("/me/tls", get(tls::get_mine).put(tls::set_mine))
        .route("/me/usage", get(limits::my_usage))
        .route(
            "/me/temporary-aliases",
            get(addressing::my_temporary_aliases).post(addressing::add_temporary_alias),
        )
        .route(
            "/me/temporary-aliases/{address}",
            delete(addressing::delete_temporary_alias),
        )
        .route("/limits", get(limits::overview))
        .route("/limits/defaults", put(limits::set_defaults))
        .route("/domains/{name}/limits", put(limits::set_domain))
        .route(
            "/accounts/{id}/limits",
            get(limits::get_account).put(limits::set_account),
        )
        .route("/me/webhooks", get(webhooks::list).post(webhooks::add))
        .route(
            "/me/webhooks/{id}",
            patch(webhooks::update).delete(webhooks::remove),
        )
        .route("/me/webhooks/{id}/secret", post(webhooks::new_secret_for))
        .route("/me/webhooks/{id}/test", post(webhooks::test))
        .route(
            "/me/push",
            get(push::get)
                .post(push::subscribe)
                .delete(push::unsubscribe),
        )
        .route("/me/push/key", get(push::key))
        .route("/me/push/settings", put(push::set_settings))
        .route("/me/push/test", post(push::test))
        .route("/me/push/{id}", delete(push::remove))
        .route(
            "/me/openpgp",
            get(openpgp::get_mine)
                .put(openpgp::upload)
                .patch(openpgp::set_settings)
                .delete(openpgp::remove)
                .layer(DefaultBodyLimit::max(256 * 1024)),
        )
        .route("/me/ai", get(ai::get_mine).put(ai::set_mine))
        .route("/me/ai/summarize", post(ai::summarize))
        .route("/me/ai/draft", post(ai::draft))
        .route("/ai", get(ai::status))
        .route("/me/lists", get(lists::list).post(lists::create))
        .route(
            "/me/lists/{id}",
            get(lists::get_one)
                .patch(lists::update)
                .delete(lists::remove),
        )
        .route(
            "/me/lists/{id}/subscribers",
            get(lists::subscribers)
                .post(lists::import)
                .layer(DefaultBodyLimit::max(2 * 1024 * 1024)),
        )
        .route(
            "/me/lists/{id}/subscribers/{sub}",
            delete(lists::remove_subscriber),
        )
        .route("/me/lists/{id}/subscribers.csv", get(lists::export))
        .route(
            "/me/lists/{id}/campaigns",
            get(lists::campaigns)
                .post(lists::send)
                .layer(DefaultBodyLimit::max(LIST_POST_LIMIT)),
        )
        .route(
            "/me/lists/{id}/campaigns/{campaign}/cancel",
            post(lists::cancel),
        )
        .route(
            "/me/lists/{id}/preview",
            post(lists::preview).layer(DefaultBodyLimit::max(LIST_POST_LIMIT)),
        )
        .route(
            "/me/lists/{id}/test",
            post(lists::test).layer(DefaultBodyLimit::max(LIST_POST_LIMIT)),
        )
        .route("/me/spam", get(spam::get_spam).put(spam::set_spam))
        .route("/me/spam/notify", put(spam::set_notify))
        .route("/me/spam/lists", post(spam::add_list))
        .route("/me/spam/lists/{id}", delete(spam::delete_list))
        .route("/me/quarantine", get(spam::my_quarantine))
        .route(
            "/quarantine/{id}",
            get(spam::quarantine_preview).delete(spam::delete_held),
        )
        .route("/quarantine/{id}/release", post(spam::release))
        .route("/quarantine", get(spam::all_quarantine))
        .route(
            "/spam/lists",
            get(spam::server_lists).post(spam::add_server_list),
        )
        .route("/spam/lists/{id}", delete(spam::delete_server_list))
        .route("/relays", get(admin::relays).post(admin::add_relay))
        .route("/relays/default", put(admin::set_default_relay))
        .route("/relays/{id}", delete(admin::delete_relay))
        .route(
            "/forwarding-hosts",
            get(forwarding::list).post(forwarding::add),
        )
        .route(
            "/forwarding-hosts/{id}",
            patch(forwarding::update).delete(forwarding::remove),
        )
        .route("/domains/{name}/relay", put(admin::set_domain_relay))
        .route("/overview", get(admin::overview))
        .route("/domains", get(admin::domains).post(admin::add_domain))
        .route("/domains/{name}", delete(admin::delete_domain))
        .route("/domains/{name}/dns", get(admin::domain_dns))
        .route(
            "/domains/{name}/dmarc",
            get(dmarc::get_settings).put(dmarc::set_settings),
        )
        .route(
            "/domains/{name}/bimi",
            get(bimi::get_settings)
                .put(bimi::set_settings)
                .delete(bimi::remove)
                .layer(DefaultBodyLimit::max(BIMI_LIMIT)),
        )
        .route("/dmarc/summary", get(dmarc::summary))
        .route("/dmarc/reports", get(dmarc::reports))
        .route("/dmarc/reports/{id}", get(dmarc::report))
        .route("/accounts", get(admin::accounts).post(admin::add_account))
        .route(
            "/accounts/{id}",
            patch(admin::update_account).delete(admin::delete_account),
        )
        .route(
            "/accounts/{id}/tls",
            get(tls::get_account).put(tls::set_account),
        )
        .route("/tls", get(tls::overview))
        .route(
            "/tls/policies/{domain}",
            put(tls::set_policy).delete(tls::delete_policy),
        )
        .route("/accounts/{id}/password", post(admin::reset_password))
        .route("/accounts/{id}/manages", put(admin::set_managed_domains))
        .route("/resources", get(resources::list).post(resources::create))
        .route(
            "/accounts/{id}/resource",
            put(resources::set).delete(resources::clear),
        )
        .route("/accounts/{id}/bookings", get(resources::bookings))
        .route("/accounts/{id}/reset-2fa", post(admin::reset_2fa))
        .route("/aliases", get(admin::aliases).post(admin::add_alias))
        .route("/aliases/{address}", delete(admin::delete_alias))
        .route(
            "/domains/{name}/options",
            get(addressing::get_options).put(addressing::set_options),
        )
        .route(
            "/alias-domains",
            get(addressing::alias_domains).post(addressing::add_alias_domain),
        )
        .route(
            "/alias-domains/{name}",
            delete(addressing::delete_alias_domain),
        )
        .route(
            "/send-as",
            get(addressing::send_as)
                .post(addressing::grant_send_as)
                .delete(addressing::revoke_send_as),
        )
        .route(
            "/bcc-maps",
            get(addressing::bcc_maps).post(addressing::add_bcc_map),
        )
        .route(
            "/bcc-maps/{id}",
            patch(addressing::update_bcc_map).delete(addressing::delete_bcc_map),
        )
        .route(
            "/recipient-maps",
            get(addressing::recipient_maps).post(addressing::add_recipient_map),
        )
        .route(
            "/recipient-maps/{original}",
            delete(addressing::delete_recipient_map),
        )
        .route("/audit", get(admin::audit))
        .route("/search", get(search::search))
        .route("/openapi.json", get(openapi))
        .route("/logs/deliveries", get(logs::deliveries))
        .route("/logs/logins", get(logs::logins))
        .route("/metrics", get(monitor::panel_metrics))
        .route("/mail/identities", get(mail::get_identities))
        .route(
            "/mail/mailboxes",
            get(mail::mailboxes).post(mail::create_mailbox),
        )
        .route(
            "/mail/mailboxes/{id}",
            patch(mail::rename_mailbox).delete(mail::delete_mailbox),
        )
        .route(
            "/mail/mailboxes/{id}/shares",
            get(mail::folder_shares).put(mail::share_folder),
        )
        .route(
            "/mail/mailboxes/{id}/shares/{address}",
            delete(mail::unshare_folder),
        )
        .route("/mail/mailboxes/{id}/messages", get(mail::messages))
        .route("/mail/mailboxes/{id}/messages/{uid}", get(mail::message))
        .route("/mail/mailboxes/{id}/messages/{uid}/raw", get(mail::raw))
        .route(
            "/mail/mailboxes/{id}/messages/{uid}/attachments/{index}",
            get(mail::attachment),
        )
        .route("/mail/scheduled", get(mail::scheduled))
        .route(
            "/mail/scheduled/{id}",
            delete(mail::cancel_scheduled).patch(mail::move_scheduled),
        )
        .route("/mail/flags", post(mail::set_flags))
        .route("/mail/move", post(mail::move_messages))
        .route("/mail/delete", post(mail::delete_messages))
        .route("/mail/snooze", post(mail::snooze))
        .route("/mail/unsnooze", post(mail::unsnooze))
        .route(
            "/mail/send",
            post(mail::send).layer(DefaultBodyLimit::max(COMPOSE_LIMIT)),
        )
        .route(
            "/v1/send",
            post(mail::api_send).layer(DefaultBodyLimit::max(COMPOSE_LIMIT)),
        )
        .route(
            "/mail/drafts",
            post(mail::save_draft).layer(DefaultBodyLimit::max(COMPOSE_LIMIT)),
        )
        .route("/dav/collections", get(dav::list).post(dav::create))
        .route(
            "/dav/collections/{id}",
            patch(dav::update).delete(dav::remove),
        )
        .route("/dav/collections/{id}/shares", post(dav::share))
        .route(
            "/dav/collections/{id}/shares/{account}",
            delete(dav::unshare),
        )
        .route("/dav/shared/{id}", delete(dav::leave))
        .merge(imapsync::routes())
        .merge(backups::routes())
        .fallback(|| async { error::ApiError::not_found("this API address") })
        .layer(middleware::from_fn(api_guard));
    let dav = ctx
        .dav
        .clone()
        .map(|d| rexmail_dav::routes(d, dav::client_ip));
    let mut app = Router::new()
        .nest("/api", api)
        .route("/healthz", get(monitor::panel_health))
        .route("/.well-known/bimi/{file}", get(bimi::logo))
        .merge(jmap::routes())
        .merge(autoconfig::routes())
        .merge(openpgp::routes())
        .merge(lists_public::routes())
        .fallback(dav::fallback)
        .with_state(ctx);
    // CalDAV and CardDAV: /dav/… and the two well-known addresses.
    if let Some(dav) = dav {
        app = app.merge(dav);
    }
    app.layer(middleware::from_fn(security_headers))
}

/// Largest BIMI request: a 32 KB logo, escaped in JSON.
const BIMI_LIMIT: usize = 128 * 1024;
/// Largest list post: its text and HTML as JSON.
const LIST_POST_LIMIT: usize = 2 * 1024 * 1024;

/// Largest compose request: attachments travel as base64 in JSON.
const COMPOSE_LIMIT: usize = 36 * 1024 * 1024;

/// Writes must come from the panel itself: they carry `X-Rexmail` and, if
/// the browser says where it is, the same origin. API answers are never
/// cached.
async fn api_guard(req: Request, next: Next) -> Response {
    let writes = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    // A request with an API key comes from a script, not a browser: a
    // page can't add that header to a cross-site request without the
    // server's say-so, which it never gives.
    let with_key = session::bearer(req.headers()).is_some();
    if writes && !with_key {
        let has_header = req.headers().contains_key("x-rexmail");
        let origin_ok = match (req.headers().get(header::ORIGIN), request_host(&req)) {
            (None, _) => true,
            (Some(o), Some(h)) => {
                o.to_str().ok().and_then(|o| o.strip_prefix("https://")) == Some(h.as_str())
            }
            (Some(_), None) => false,
        };
        if !has_header || !origin_ok {
            return error::ApiError::new(
                StatusCode::FORBIDDEN,
                "this request didn't come from the panel",
            )
            .into_response();
        }
    }
    let mut res = next.run(req).await;
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// The host the browser asked for: the `Host` header in HTTP/1.1, the
/// `:authority` in HTTP/2.
pub(crate) fn request_host<B>(req: &axum::http::Request<B>) -> Option<String> {
    req.headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .map(str::to_owned)
        .or_else(|| req.uri().authority().map(|a| a.as_str().to_owned()))
}

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
    img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; \
    base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

async fn security_headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (name, value) in [
        ("content-security-policy", CSP),
        ("strict-transport-security", "max-age=31536000"),
        ("x-content-type-options", "nosniff"),
        ("x-frame-options", "DENY"),
        ("referrer-policy", "no-referrer"),
        ("cross-origin-opener-policy", "same-origin"),
        ("cross-origin-resource-policy", "same-origin"),
        (
            "permissions-policy",
            "camera=(), microphone=(), geolocation=(), payment=()",
        ),
    ] {
        // A handler may have set a stricter policy (downloads are
        // sandboxed); keep it.
        if !h.contains_key(name) {
            h.insert(name, HeaderValue::from_static(value));
        }
    }
    res
}
