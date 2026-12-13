//! CalDAV (RFC 4791) and CardDAV (RFC 6352) for rexmail: calendars, tasks
//! and contacts over WebDAV, served on the web panel's HTTPS port.
//!
//! Choices, in one place:
//! - Logins use HTTP Basic with the account password or an app password
//!   limited to calendars and contacts, through the same authenticator
//!   (and per-IP limits) as IMAP, SMTP and JMAP. Accounts with a second
//!   factor need an app password. Cookies are never accepted here.
//! - Every resource belongs to one account. A request may only reach the
//!   signed-in account's own principal, homes and collections, plus the
//!   collections shared with it, which appear in its own homes as
//!   `shared-<id>`. Anything else answers 404, so addresses can't be
//!   probed.
//! - Paths are decoded segment by segment; a segment can't hold `/`,
//!   `\`, control characters, `.` or `..`. Nothing here touches files:
//!   names are only keys in the database.
//! - Request bodies, resources, collections per account, items per
//!   collection, bytes per account, multiget sizes, recurrence expansion
//!   and per-account request rates all have limits.
//! - Data lives in its own SQLite database, `dav.db`, in the data
//!   directory.
//! - Discovery: `/.well-known/caldav` and `/.well-known/carddav` lead to
//!   `/dav/`, which answers with the signed-in principal; a PROPFIND on
//!   `/` does too, for clients that start there.

pub mod backup;
pub mod calendar;
pub mod db;
pub mod filter;
mod methods;
mod panel;
mod paths;
mod props;
mod report;
pub mod rrule;
mod sched;
pub mod time;
pub mod vcard;
pub mod vobject;
pub mod xml;

pub use panel::{CollectionInfo, ContactHit, EventHit, PanelError, ShareInfo};

use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode, header},
    response::{IntoResponse, Redirect, Response},
    routing::any,
};
use base64::Engine as _;
use db::{Db, Owner};
use rexmail_auth::{Authenticator, LoginResult};
use rexmail_store::{Protocol, Store};
use sha2::{Digest, Sha256};
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr},
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub const PRODID: &str = "-//rexmail//CalDAV//EN";

/// Largest request body.
pub const MAX_BODY: usize = 4 * 1024 * 1024;
/// Largest calendar object or vCard.
pub const MAX_RESOURCE: usize = 3 * 1024 * 1024;
/// Most hrefs in one multiget.
pub const MAX_MULTIGET: usize = 1000;
/// How long a checked login is remembered, so each request doesn't pay
/// for Argon2.
const LOGIN_CACHE: Duration = Duration::from_secs(60);
/// Requests one account may make in a burst, and per second after that.
const RATE_BURST: f64 = 600.0;
const RATE_PER_SEC: f64 = 30.0;
/// Requests one account may have running at once.
const MAX_INFLIGHT: usize = 16;
/// Invitation and reply emails one account may send per hour.
pub const MAX_IMIP_PER_HOUR: u32 = 200;

/// The prefix every CalDAV and CardDAV path starts with.
pub const BASE: &str = "/dav";

/// Gets the client's address from the request, which the HTTPS server
/// puts in the request's extensions.
pub type ClientIpFn = fn(&axum::http::Extensions) -> Option<IpAddr>;

struct Bucket {
    tokens: f64,
    at: Instant,
    inflight: usize,
}

/// The signed-in account of a request.
#[derive(Debug, Clone)]
pub(crate) struct User {
    pub owner: Owner,
    pub display_name: String,
}

/// CalDAV and CardDAV state, shared by every request.
pub struct Dav {
    pub db: Db,
    pub(crate) store: Store,
    auth: Arc<Authenticator>,
    /// Sends invitations by email to people on other servers.
    pub(crate) delivery: Option<Arc<rexmail_delivery::Delivery>>,
    logins: Mutex<HashMap<[u8; 32], (i64, Instant)>>,
    buckets: Mutex<HashMap<i64, Bucket>>,
    provisioned: Mutex<HashSet<(i64, String)>>,
    /// Emails sent per account in the current hour.
    imip_sent: Mutex<HashMap<i64, (Instant, u32)>>,
}

impl Dav {
    /// Opens `dav.db` in `data_dir`.
    pub fn open(
        data_dir: &Path,
        store: Store,
        auth: Arc<Authenticator>,
        delivery: Option<Arc<rexmail_delivery::Delivery>>,
    ) -> db::Result<Self> {
        Ok(Self::with_db(Db::open(data_dir)?, store, auth, delivery))
    }

    pub fn with_db(
        db: Db,
        store: Store,
        auth: Arc<Authenticator>,
        delivery: Option<Arc<rexmail_delivery::Delivery>>,
    ) -> Self {
        Dav {
            db,
            store,
            auth,
            delivery,
            logins: Mutex::new(HashMap::new()),
            buckets: Mutex::new(HashMap::new()),
            provisioned: Mutex::new(HashSet::new()),
            imip_sent: Mutex::new(HashMap::new()),
        }
    }

    /// Forgets remembered logins of an account, after its password or app
    /// passwords change.
    pub fn forget(&self, account: i64) {
        let mut m = self.logins.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, (id, _)| *id != account);
    }

    /// Removes calendars, contacts and shares of accounts that no longer
    /// exist. Run now and then.
    pub fn sweep(&self) -> Result<usize, String> {
        let accounts = self.store.accounts().map_err(|e| e.to_string())?;
        let owners: Vec<Owner> = accounts
            .into_iter()
            .map(|a| Owner {
                id: a.id,
                address: a.address,
            })
            .collect();
        let n = self.db.sweep_owners(&owners).map_err(|e| e.to_string())?;
        self.provisioned
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|(id, addr)| owners.iter().any(|o| o.id == *id && &o.address == addr));
        Ok(n)
    }

    /// Runs `sweep` every hour, for as long as the server runs.
    pub fn spawn_sweeper(self: &Arc<Self>) {
        let this = self.clone();
        tokio::spawn(async move {
            let mut every = tokio::time::interval(Duration::from_secs(3600));
            loop {
                every.tick().await;
                let t = this.clone();
                match tokio::task::spawn_blocking(move || t.sweep()).await {
                    Ok(Ok(n)) if n > 0 => {
                        tracing::info!("dav: removed {n} collections of deleted accounts")
                    }
                    Ok(Err(e)) => tracing::warn!("dav: sweep failed: {e}"),
                    _ => {}
                }
            }
        });
    }

    /// Counts one scheduling email for an account; false when it has sent
    /// its hourly share, so a calendar can't be turned into a mass mailer.
    pub(crate) fn may_send_imip(&self, account: i64) -> bool {
        let mut m = self.imip_sent.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, (at, _)| at.elapsed() < Duration::from_secs(3600));
        let e = m.entry(account).or_insert((Instant::now(), 0));
        if e.1 >= MAX_IMIP_PER_HOUR {
            return false;
        }
        e.1 += 1;
        true
    }

    /// Takes a request slot for an account; `None` when it is over its
    /// rate or has too many requests running.
    fn admit(self: &Arc<Self>, account: i64) -> Option<Slot> {
        let mut b = self.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if b.len() > 50_000 {
            b.retain(|_, x| x.inflight > 0 || x.at.elapsed() < Duration::from_secs(60));
        }
        let now = Instant::now();
        let e = b.entry(account).or_insert(Bucket {
            tokens: RATE_BURST,
            at: now,
            inflight: 0,
        });
        e.tokens =
            (e.tokens + now.duration_since(e.at).as_secs_f64() * RATE_PER_SEC).min(RATE_BURST);
        e.at = now;
        if e.tokens < 1.0 || e.inflight >= MAX_INFLIGHT {
            return None;
        }
        e.tokens -= 1.0;
        e.inflight += 1;
        Some(Slot {
            dav: self.clone(),
            account,
        })
    }

    /// Makes the default calendar, address book and scheduling inbox the
    /// first time an account shows up.
    pub(crate) fn provision(&self, owner: &Owner) -> db::Result<()> {
        let key = (owner.id, owner.address.clone());
        if self
            .provisioned
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(&key)
        {
            return Ok(());
        }
        if self
            .db
            .collection(owner, db::Kind::Inbox, "inbox")?
            .is_none()
        {
            let cals = self.db.collections(owner, db::Kind::Calendar)?;
            let books = self.db.collections(owner, db::Kind::AddressBook)?;
            if cals.is_empty() {
                self.db.create_collection(
                    owner,
                    db::Kind::Calendar,
                    "default",
                    &db::CollectionPatch {
                        displayname: Some("Calendar".into()),
                        components: Some(vec!["VEVENT".into(), "VTODO".into()]),
                        ..Default::default()
                    },
                )?;
            }
            if books.is_empty() {
                self.db.create_collection(
                    owner,
                    db::Kind::AddressBook,
                    "default",
                    &db::CollectionPatch {
                        displayname: Some("Contacts".into()),
                        ..Default::default()
                    },
                )?;
            }
            match self.db.create_collection(
                owner,
                db::Kind::Inbox,
                "inbox",
                &db::CollectionPatch {
                    displayname: Some("Inbox".into()),
                    ..Default::default()
                },
            ) {
                Ok(_) | Err(db::DbError::Exists(_)) => {}
                Err(e) => return Err(e),
            }
        }
        self.provisioned
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(key);
        Ok(())
    }

    /// Checks the request's Basic login.
    async fn authenticate(&self, headers: &HeaderMap, ip: IpAddr) -> Result<User, Response> {
        let Some((user, pass)) = basic_credentials(headers) else {
            return Err(unauthorized(
                "sign in with your address and an app password",
            ));
        };
        let mut h = Sha256::new();
        h.update(user.to_lowercase().as_bytes());
        h.update([0]);
        h.update(pass.as_bytes());
        let key: [u8; 32] = h.finalize().into();
        let cached = {
            let mut m = self.logins.lock().unwrap_or_else(|p| p.into_inner());
            m.retain(|_, (_, at)| at.elapsed() < LOGIN_CACHE);
            m.get(&key).map(|(id, _)| *id)
        };
        let account = match cached {
            Some(id) => id,
            None => match self.auth.login(ip, &user, &pass, Protocol::Dav).await {
                LoginResult::Ok(acc) => {
                    let mut m = self.logins.lock().unwrap_or_else(|p| p.into_inner());
                    if m.len() < 10_000 {
                        m.insert(key, (acc.id, Instant::now()));
                    }
                    acc.id
                }
                LoginResult::NeedsAppPassword => {
                    return Err(unauthorized(
                        "this account uses two-step sign-in; use an app password from the web panel",
                    ));
                }
                LoginResult::BadCredentials => {
                    return Err(unauthorized("wrong address or password"));
                }
                LoginResult::Blocked => {
                    return Err(text(
                        StatusCode::TOO_MANY_REQUESTS,
                        "too many failed attempts from your address; try again in a few minutes",
                    ));
                }
            },
        };
        let info = self
            .store
            .run(move |st| st.account_info(account))
            .await
            .map_err(internal)?;
        match info {
            Some(i) if !i.disabled => Ok(User {
                owner: Owner {
                    id: i.id,
                    address: i.address,
                },
                display_name: i.display_name,
            }),
            _ => {
                self.forget(account);
                Err(unauthorized("wrong address or password"))
            }
        }
    }
}

/// A running request of an account; frees its place when dropped.
struct Slot {
    dav: Arc<Dav>,
    account: i64,
}

impl Drop for Slot {
    fn drop(&mut self) {
        let mut b = self.dav.buckets.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(e) = b.get_mut(&self.account) {
            e.inflight = e.inflight.saturating_sub(1);
        }
    }
}

fn basic_credentials(headers: &HeaderMap) -> Option<(String, String)> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, b64) = v.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .ok()?;
    let s = String::from_utf8(raw).ok()?;
    let (u, p) = s.split_once(':')?;
    Some((u.to_owned(), p.to_owned()))
}

pub(crate) fn text(status: StatusCode, msg: &str) -> Response {
    let mut res = (status, format!("{msg}\n")).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    res
}

fn unauthorized(msg: &str) -> Response {
    let mut res = text(StatusCode::UNAUTHORIZED, msg);
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"rexmail\", charset=\"UTF-8\""),
    );
    res
}

pub(crate) fn internal(e: impl std::fmt::Display) -> Response {
    tracing::error!("dav: {e}");
    text(
        StatusCode::INTERNAL_SERVER_ERROR,
        "something went wrong on the server",
    )
}

/// The `DAV` header: what this server speaks.
pub(crate) const DAV_HEADER: &str = "1, 3, access-control, calendar-access, addressbook, extended-mkcol, calendar-auto-schedule, calendar-schedule";

#[derive(Clone)]
struct RouteState {
    dav: Arc<Dav>,
    client_ip: ClientIpFn,
}

/// The CalDAV and CardDAV routes: `/dav/...` and the two well-known
/// addresses.
pub fn routes(dav: Arc<Dav>, client_ip: ClientIpFn) -> Router {
    let state = RouteState { dav, client_ip };
    Router::new()
        .route("/.well-known/caldav", any(well_known))
        .route("/.well-known/carddav", any(well_known))
        .route(BASE, any(handle))
        .route(&format!("{BASE}/"), any(handle))
        .route(&format!("{BASE}/{{*rest}}"), any(handle))
        .with_state(state)
}

async fn well_known() -> Response {
    let mut res = Redirect::permanent(&format!("{BASE}/")).into_response();
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// Whether a request to `/` is a DAV client looking for its principal
/// (some start there instead of the well-known addresses).
pub fn is_root_discovery(method: &Method, path: &str) -> bool {
    path == "/" && (method.as_str() == "PROPFIND" || method.as_str() == "REPORT")
}

/// Answers a DAV request whose path isn't under `/dav` (a PROPFIND on
/// `/`), as if it were for `/dav/`.
pub async fn handle_root(dav: Arc<Dav>, client_ip: ClientIpFn, req: Request) -> Response {
    let state = RouteState { dav, client_ip };
    serve(state, req, true).await
}

async fn handle(State(state): State<RouteState>, req: Request) -> Response {
    serve(state, req, false).await
}

async fn serve(state: RouteState, req: Request, at_root: bool) -> Response {
    let mut res = serve_inner(state, req, at_root).await;
    let h = res.headers_mut();
    h.insert("dav", HeaderValue::from_static(DAV_HEADER));
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    }
    res
}

async fn serve_inner(state: RouteState, req: Request, at_root: bool) -> Response {
    let ip = (state.client_ip)(req.extensions()).unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    // Browsers can't add a Basic login to a cross-site request without a
    // CORS answer, which we never give; refuse any that still say where
    // they come from.
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let host = req
            .headers()
            .get(header::HOST)
            .and_then(|h| h.to_str().ok())
            .map(str::to_owned)
            .or_else(|| req.uri().authority().map(|a| a.to_string()));
        let ok = matches!((origin.to_str().ok().and_then(|o| o.strip_prefix("https://")), host.as_deref()), (Some(o), Some(h)) if o == h);
        if !ok {
            return text(StatusCode::FORBIDDEN, "cross-site requests aren't allowed");
        }
    }
    if req.method() == Method::OPTIONS {
        return methods::options();
    }
    let user = match state.dav.authenticate(req.headers(), ip).await {
        Ok(u) => u,
        Err(r) => return r,
    };
    let Some(_slot) = state.dav.admit(user.owner.id) else {
        let mut r = text(
            StatusCode::TOO_MANY_REQUESTS,
            "too many requests; slow down",
        );
        r.headers_mut()
            .insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
        return r;
    };
    let dav = state.dav.clone();
    let owner = user.owner.clone();
    if let Err(e) = tokio::task::spawn_blocking(move || dav.provision(&owner))
        .await
        .map_err(|e| e.to_string())
        .and_then(|r| r.map_err(|e| e.to_string()))
    {
        return internal(e);
    }
    let (parts, body) = req.into_parts();
    let path = if at_root {
        format!("{BASE}/")
    } else {
        parts.uri.path().to_owned()
    };
    let body = match axum::body::to_bytes(Body::new(body), MAX_BODY).await {
        Ok(b) => b,
        Err(_) => {
            return text(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the request body is too large",
            );
        }
    };
    let dav = state.dav.clone();
    let method = parts.method.clone();
    let headers = parts.headers.clone();
    let ctx = methods::Ctx { dav, user, headers };
    // Methods block on the database; keep them off the async threads.
    // Scheduling may send mail, which needs the runtime.
    let handle = tokio::runtime::Handle::current();
    match tokio::task::spawn_blocking(move || {
        let _guard = handle.enter();
        methods::dispatch(&ctx, &method, &path, &body)
    })
    .await
    {
        Ok(r) => r,
        Err(e) => internal(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dav() -> (tempfile::TempDir, Arc<Dav>) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(dir.path()).unwrap();
        let auth = Arc::new(Authenticator::new(
            store.clone(),
            5,
            Duration::from_secs(60),
        ));
        let dav = Arc::new(Dav::with_db(Db::memory().unwrap(), store, auth, None));
        (dir, dav)
    }

    #[test]
    fn invitation_mail_is_limited() {
        let (_dir, dav) = dav();
        for _ in 0..MAX_IMIP_PER_HOUR {
            assert!(dav.may_send_imip(1));
        }
        assert!(!dav.may_send_imip(1));
        assert!(dav.may_send_imip(2), "per account");
    }

    #[tokio::test]
    async fn requests_are_limited() {
        let (_dir, dav) = dav();
        let mut slots = Vec::new();
        for _ in 0..MAX_INFLIGHT {
            slots.push(dav.admit(1).unwrap());
        }
        assert!(dav.admit(1).is_none(), "too many at once");
        slots.pop();
        assert!(dav.admit(1).is_some(), "a finished request frees its place");
        drop(slots);
        let mut admitted = 0;
        while dav.admit(2).is_some() {
            admitted += 1;
            assert!(admitted <= RATE_BURST as usize + 10);
        }
        assert!(admitted >= RATE_BURST as usize - 5);
    }
}
