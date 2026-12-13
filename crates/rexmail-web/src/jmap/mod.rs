//! JMAP for mail (RFC 8620, 8621): the modern JSON protocol mail apps use
//! instead of IMAP and SMTP.
//!
//! Choices, in one place:
//! - Logins use HTTP Basic with the account password or an app password,
//!   through the same authenticator (and per-IP limits) as IMAP and SMTP.
//!   Accounts with a second factor need an app password, as in IMAP.
//! - Ids: `e<n>` for messages (the id stays the same when a message
//!   moves), `m<n>` for folders, `T<n>` for threads. A message lives in
//!   exactly one folder, as in IMAP.
//! - States come from a change log the database keeps with triggers, so
//!   `/changes` works whatever wrote the change: IMAP, SMTP, the webmail
//!   or JMAP itself.
//! - The API takes only `application/json`, so a form on another site
//!   can't post to it with a browser's saved Basic login.

mod blob;
mod email;
mod email_set;
mod mailbox;
mod quota;
pub(crate) mod submission;

use crate::{WebContext, session::ClientIp};
use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, FromRequestParts, State},
    http::{HeaderMap, HeaderValue, StatusCode, header, request::Parts},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
};
use base64::Engine as _;
use rexmail_auth::LoginResult;
use rexmail_store::{ChangeKind, Protocol, Store};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub(crate) const CORE: &str = "urn:ietf:params:jmap:core";
pub(crate) const MAIL: &str = "urn:ietf:params:jmap:mail";
pub(crate) const SUBMISSION: &str = "urn:ietf:params:jmap:submission";
pub(crate) const QUOTA: &str = "urn:ietf:params:jmap:quota";

/// Largest API request body.
const MAX_REQUEST: usize = 10 * 1024 * 1024;
const MAX_CALLS: usize = 32;
pub(crate) const MAX_OBJECTS_GET: usize = 500;
pub(crate) const MAX_OBJECTS_SET: usize = 500;
const MAX_CONCURRENT_REQUESTS: usize = 8;
const MAX_CONCURRENT_UPLOAD: usize = 4;
/// How long a checked login is remembered, so each request doesn't pay
/// for Argon2.
const LOGIN_CACHE: Duration = Duration::from_secs(60);

/// JMAP's shared state.
#[derive(Default)]
pub struct JmapState {
    /// SHA-256 of `user\0password` to the account it opened and when.
    logins: Mutex<HashMap<[u8; 32], (i64, Instant)>>,
}

impl JmapState {
    fn cached(&self, key: &[u8; 32]) -> Option<i64> {
        let mut m = self.logins.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, (_, at)| at.elapsed() < LOGIN_CACHE);
        m.get(key).map(|(id, _)| *id)
    }

    fn remember(&self, key: [u8; 32], account: i64) {
        let mut m = self.logins.lock().unwrap_or_else(|p| p.into_inner());
        m.insert(key, (account, Instant::now()));
    }

    /// Forgets the remembered logins of an account, after its password or
    /// app passwords change.
    pub fn forget(&self, account: i64) {
        let mut m = self.logins.lock().unwrap_or_else(|p| p.into_inner());
        m.retain(|_, (id, _)| *id != account);
    }
}

/// The JMAP routes, mounted at the root of the panel's address.
pub fn routes() -> Router<Arc<WebContext>> {
    Router::new()
        .route(
            "/.well-known/jmap",
            get(|| async { Redirect::permanent("/jmap/session") }),
        )
        .route("/jmap/session", get(session))
        .route(
            "/jmap/api",
            post(api).layer(DefaultBodyLimit::max(MAX_REQUEST)),
        )
        .route(
            "/jmap/upload/{account}",
            post(blob::upload).layer(DefaultBodyLimit::max(blob::MAX_UPLOAD)),
        )
        .route(
            "/jmap/download/{account}/{blob}/{name}",
            get(blob::download),
        )
        .route("/jmap/eventsource", get(blob::event_source))
}

// ---------------------------------------------------------------- errors

/// A request-level problem (RFC 7807), for when the request as a whole
/// can't be handled.
pub(crate) fn problem(status: StatusCode, kind: &str, detail: &str) -> Response {
    let body = json!({
        "type": kind,
        "status": status.as_u16(),
        "detail": detail,
    });
    let mut res = (status, body.to_string()).into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json"),
    );
    res
}

/// A method-level error: `["error", {"type": ..}, callId]`.
#[derive(Debug)]
pub(crate) struct MethodError {
    pub kind: &'static str,
    pub description: String,
}

pub(crate) type MethodResult<T = Value> = Result<T, MethodError>;

impl MethodError {
    pub fn new(kind: &'static str, description: impl Into<String>) -> Self {
        MethodError {
            kind,
            description: description.into(),
        }
    }
    pub fn invalid(description: impl Into<String>) -> Self {
        Self::new("invalidArguments", description)
    }
    pub fn server(e: impl std::fmt::Display) -> Self {
        tracing::error!("jmap: {e}");
        Self::new("serverFail", "something went wrong on the server")
    }
    fn to_json(&self) -> Value {
        json!({ "type": self.kind, "description": self.description })
    }
}

impl From<rexmail_store::StoreError> for MethodError {
    fn from(e: rexmail_store::StoreError) -> Self {
        MethodError::server(e)
    }
}

/// An error for one object in a `/set`: `{"type": .., "description": ..}`.
pub(crate) fn set_error(kind: &str, description: impl Into<String>) -> Value {
    json!({ "type": kind, "description": description.into() })
}

// ---------------------------------------------------------------- login

/// An account signed in to JMAP.
pub(crate) struct JmapUser {
    pub id: i64,
    pub address: String,
    pub display_name: String,
    pub ip: IpAddr,
}

impl JmapUser {
    pub fn account_id(&self) -> String {
        format!("a{}", self.id)
    }
}

fn unauthorized(detail: &str) -> Response {
    let mut res = problem(StatusCode::UNAUTHORIZED, "about:blank", detail);
    res.headers_mut().insert(
        header::WWW_AUTHENTICATE,
        HeaderValue::from_static("Basic realm=\"rexmail\", charset=\"UTF-8\""),
    );
    res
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

impl FromRequestParts<Arc<WebContext>> for JmapUser {
    type Rejection = Response;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebContext>,
    ) -> Result<Self, Self::Rejection> {
        let ClientIp(ip) = ClientIp::from_request_parts(parts, state)
            .await
            .map_err(IntoResponse::into_response)?;
        let ctx = state.clone();
        let Some((user, pass)) = basic_credentials(&parts.headers) else {
            return Err(unauthorized("sign in with your address and password"));
        };
        let mut h = Sha256::new();
        h.update(user.to_lowercase().as_bytes());
        h.update([0]);
        h.update(pass.as_bytes());
        let key: [u8; 32] = h.finalize().into();
        let account = match ctx.jmap.cached(&key) {
            Some(id) => id,
            None => match ctx.auth.login(ip, &user, &pass, Protocol::Jmap).await {
                LoginResult::Ok(acc) => {
                    ctx.jmap.remember(key, acc.id);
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
                    return Err(problem(
                        StatusCode::TOO_MANY_REQUESTS,
                        "about:blank",
                        "too many failed attempts from your address; try again in a few minutes",
                    ));
                }
            },
        };
        let info = ctx
            .store
            .run(move |st| st.account_info(account))
            .await
            .map_err(|e| crate::error::ApiError::from(e).into_response())?;
        match info {
            Some(i) if !i.disabled => Ok(JmapUser {
                id: i.id,
                address: i.address,
                display_name: i.display_name,
                ip,
            }),
            _ => {
                ctx.jmap.forget(account);
                Err(unauthorized("wrong address or password"))
            }
        }
    }
}

// ---------------------------------------------------------------- session

fn no_store(mut res: Response) -> Response {
    res.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

fn json_response(v: &Value) -> Response {
    let mut res = v.to_string().into_response();
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    no_store(res)
}

/// The session state: changes when the account's identities or address
/// change. Neither changes often, so it's a short hash of them.
/// The session's state: it changes when the name or the accounts that
/// share folders with this one change, so clients fetch it again.
fn session_state(user: &JmapUser, owners: &[(i64, String, bool)]) -> String {
    let mut s = format!("{}\0{}", user.address, user.display_name);
    for (id, _, ro) in owners {
        s.push_str(&format!("\0{id}:{ro}"));
    }
    let h = Sha256::digest(s);
    hex::encode(&h[..6])
}

/// The people who share folders with this account: their id, address
/// and whether everything they share is read-only.
pub(super) fn sharers(st: &Store, account: i64) -> rexmail_store::Result<Vec<(i64, String, bool)>> {
    let mut out: Vec<(i64, String, bool)> = Vec::new();
    for sh in st.shared_with(account)? {
        let writes = sh.rights.chars().any(|c| "swipte".contains(c));
        match out.iter_mut().find(|(id, ..)| *id == sh.mailbox.account_id) {
            Some(o) => o.2 &= !writes,
            None => out.push((sh.mailbox.account_id, sh.owner, !writes)),
        }
    }
    Ok(out)
}

/// Methods that work on an account that shares folders with this one.
const SHARED_METHODS: &[&str] = &[
    "Mailbox/get",
    "Mailbox/changes",
    "Mailbox/query",
    "Mailbox/queryChanges",
    "Mailbox/set",
    "Email/get",
    "Email/changes",
    "Email/query",
    "Email/queryChanges",
    "Email/set",
    "Thread/get",
    "Thread/changes",
    "SearchSnippet/get",
];

async fn session(State(ctx): State<Arc<WebContext>>, user: JmapUser) -> Response {
    let base = ctx.public_url.trim_end_matches('/');
    let aid = user.account_id();
    let max_upload = blob::MAX_UPLOAD;
    let id = user.id;
    let owners = ctx
        .store
        .run(move |st| sharers(st, id))
        .await
        .unwrap_or_default();
    let mut body = json!({
        "capabilities": {
            CORE: {
                "maxSizeUpload": max_upload,
                "maxConcurrentUpload": MAX_CONCURRENT_UPLOAD,
                "maxSizeRequest": MAX_REQUEST,
                "maxConcurrentRequests": MAX_CONCURRENT_REQUESTS,
                "maxCallsInRequest": MAX_CALLS,
                "maxObjectsInGet": MAX_OBJECTS_GET,
                "maxObjectsInSet": MAX_OBJECTS_SET,
                "collationAlgorithms": ["i;ascii-numeric", "i;ascii-casemap", "i;unicode-casemap"],
            },
            MAIL: {},
            SUBMISSION: {},
            QUOTA: {},
        },
        "accounts": {
            &aid: {
                "name": user.address,
                "isPersonal": true,
                "isReadOnly": false,
                "accountCapabilities": {
                    MAIL: {
                        "maxMailboxesPerEmail": 1,
                        "maxMailboxDepth": 10,
                        "maxSizeMailboxName": 100,
                        "maxSizeAttachmentsPerEmail": ctx.max_message_size,
                        "emailQuerySortOptions": email::SORT_OPTIONS,
                        "mayCreateTopLevelMailbox": true,
                    },
                    SUBMISSION: {
                        "maxDelayedSend": rexmail_store::MAX_SCHEDULE_AHEAD,
                        "submissionExtensions": { "FUTURERELEASE": [] },
                    },
                    QUOTA: {},
                },
            },
        },
        "primaryAccounts": { MAIL: &aid, SUBMISSION: &aid, QUOTA: &aid },
        "username": user.address,
        "apiUrl": format!("{base}/jmap/api"),
        "downloadUrl": format!("{base}/jmap/download/{{accountId}}/{{blobId}}/{{name}}?type={{type}}"),
        "uploadUrl": format!("{base}/jmap/upload/{{accountId}}"),
        "eventSourceUrl": format!("{base}/jmap/eventsource?types={{types}}&closeafter={{closeafter}}&ping={{ping}}"),
        "state": session_state(&user, &owners),
    });
    // Folders others share show as their accounts, holding just those.
    for (id, address, read_only) in &owners {
        body["accounts"][format!("a{id}")] = json!({
            "name": address,
            "isPersonal": false,
            "isReadOnly": read_only,
            "accountCapabilities": {
                MAIL: {
                    "maxMailboxesPerEmail": 1,
                    "maxMailboxDepth": 10,
                    "maxSizeMailboxName": 100,
                    "maxSizeAttachmentsPerEmail": ctx.max_message_size,
                    "emailQuerySortOptions": email::SORT_OPTIONS,
                    "mayCreateTopLevelMailbox": false,
                },
            },
        });
    }
    json_response(&body)
}

// ---------------------------------------------------------------- calls

/// Everything a method needs: the store, who is asking and what earlier
/// calls in the same request created.
pub(crate) struct Call<'a> {
    pub ctx: &'a Arc<WebContext>,
    pub user: &'a JmapUser,
    /// Creation ids from this request to the ids they became.
    pub created: HashMap<String, String>,
    /// For the few calls that must wait on async work (sending mail).
    pub rt: tokio::runtime::Handle,
    /// The account the current method works on: the signed-in one, or
    /// one that shares folders with it.
    pub owner: i64,
    /// For another person's account, the folders they share with the
    /// signed-in one and the rights on each.
    pub shared: Option<HashMap<i64, String>>,
}

impl Call<'_> {
    pub fn st(&self) -> &Store {
        &self.ctx.store
    }

    /// The account whose data the current method works on.
    pub fn account(&self) -> i64 {
        self.owner
    }

    /// The `accountId` of the current method's answers.
    pub fn account_id(&self) -> String {
        format!("a{}", self.owner)
    }

    /// Whether the signed-in account holds `right` (an RFC 4314 letter)
    /// on a folder of the current account: always in its own.
    pub fn may(&self, mailbox: i64, right: char) -> bool {
        match &self.shared {
            None => true,
            Some(m) => m.get(&mailbox).is_some_and(|r| r.contains(right)),
        }
    }

    /// A message of the current account the signed-in one may read.
    pub fn message(&self, id: i64) -> MethodResult<Option<rexmail_store::MessageMeta>> {
        Ok(self
            .st()
            .message_by_id(self.owner, id)?
            .filter(|m| self.may(m.mailbox_id, 'r')))
    }

    /// Picks the account a method works on from its `accountId`.
    fn scope(&mut self, name: &str, args: &Map<String, Value>) -> MethodResult<()> {
        self.owner = self.user.id;
        self.shared = None;
        let Some(Value::String(a)) = args.get("accountId") else {
            return Ok(());
        };
        let Some(id) = a.strip_prefix('a').and_then(|n| n.parse::<i64>().ok()) else {
            return Ok(());
        };
        if id == self.user.id {
            return Ok(());
        }
        let rights: HashMap<i64, String> = self
            .st()
            .shared_with(self.user.id)?
            .into_iter()
            .filter(|s| s.mailbox.account_id == id)
            .map(|s| (s.mailbox.id, s.rights))
            .collect();
        if rights.is_empty() {
            return Ok(());
        }
        if !SHARED_METHODS.contains(&name) {
            return Err(MethodError::new(
                "accountNotSupportedByMethod",
                "folders others share can't be used with this method",
            ));
        }
        self.owner = id;
        self.shared = Some(rights);
        Ok(())
    }

    /// Checks the `accountId` argument.
    pub fn check_account(&self, args: &Map<String, Value>) -> MethodResult<()> {
        match args.get("accountId") {
            Some(Value::String(a)) if *a == self.account_id() => Ok(()),
            Some(Value::String(_)) => Err(MethodError::new(
                "accountNotFound",
                "this login has no such account",
            )),
            _ => Err(MethodError::invalid("accountId is needed")),
        }
    }

    pub fn state(&self, kind: ChangeKind) -> MethodResult<String> {
        Ok(self.st().change_state(self.account(), kind)?.to_string())
    }

    /// An id from the client, with `#creationId` looked up.
    pub fn resolve<'s>(&'s self, id: &'s str) -> Option<&'s str> {
        match id.strip_prefix('#') {
            Some(c) => self.created.get(c).map(String::as_str),
            None => Some(id),
        }
    }
}

/// A numeric id with its one-letter prefix, like `e42`.
pub(crate) fn parse_id(id: &str, prefix: char) -> Option<i64> {
    let n = id.strip_prefix(prefix)?;
    if n.is_empty() || n.len() > 18 || !n.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    n.parse().ok().filter(|n| *n > 0)
}

pub(crate) fn email_id(id: i64) -> String {
    format!("e{id}")
}

pub(crate) fn mailbox_id(id: i64) -> String {
    format!("m{id}")
}

pub(crate) fn thread_id(id: i64) -> String {
    format!("T{id}")
}

/// `ids` of a `/get`: a list, or null for all.
pub(crate) fn get_ids(
    call: &Call<'_>,
    args: &Map<String, Value>,
) -> MethodResult<Option<Vec<String>>> {
    match args.get("ids") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) => {
            if a.len() > MAX_OBJECTS_GET {
                return Err(MethodError::new("requestTooLarge", "too many ids"));
            }
            a.iter()
                .map(|v| {
                    v.as_str()
                        .map(|s| call.resolve(s).unwrap_or(s).to_owned())
                        .ok_or_else(|| MethodError::invalid("ids must be strings"))
                })
                .collect::<MethodResult<Vec<_>>>()
                .map(Some)
        }
        _ => Err(MethodError::invalid("ids must be a list or null")),
    }
}

/// `properties` of a `/get`: the asked ones, or the defaults.
pub(crate) fn get_properties(
    args: &Map<String, Value>,
    defaults: &[&str],
) -> MethodResult<Vec<String>> {
    match args.get("properties") {
        None | Some(Value::Null) => Ok(defaults.iter().map(|s| (*s).to_owned()).collect()),
        Some(Value::Array(a)) => {
            let mut out: Vec<String> = a
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| MethodError::invalid("properties must be strings"))
                })
                .collect::<MethodResult<_>>()?;
            if !out.iter().any(|p| p == "id") {
                out.insert(0, "id".into());
            }
            Ok(out)
        }
        _ => Err(MethodError::invalid("properties must be a list or null")),
    }
}

/// A `/changes` answer from the change log.
pub(crate) fn changes(
    call: &Call<'_>,
    args: &Map<String, Value>,
    kind: ChangeKind,
    prefix: fn(i64) -> String,
) -> MethodResult {
    call.check_account(args)?;
    let since = args
        .get("sinceState")
        .and_then(Value::as_str)
        .ok_or_else(|| MethodError::invalid("sinceState is needed"))?;
    let since: u64 = since
        .parse()
        .map_err(|_| MethodError::new("cannotCalculateChanges", "unknown state"))?;
    let max = match args.get("maxChanges") {
        None | Some(Value::Null) => 5000,
        Some(v) => match v.as_u64() {
            Some(n) if n > 0 => n.min(5000) as usize,
            _ => return Err(MethodError::invalid("maxChanges must be a positive number")),
        },
    };
    // The change log covers all of another person's mail, not just what
    // they share, so a shared account can only say "nothing changed".
    if call.shared.is_some() {
        let now = call.st().change_state(call.account(), kind)?;
        if now != since {
            return Err(MethodError::new(
                "cannotCalculateChanges",
                "fetch the shared folders again",
            ));
        }
    }
    let c = call
        .st()
        .changes_since(call.account(), kind, since, max)?
        .ok_or_else(|| {
            MethodError::new(
                "cannotCalculateChanges",
                "that state is too old; fetch everything again",
            )
        })?;
    let ids = |v: &[i64]| v.iter().map(|i| prefix(*i)).collect::<Vec<_>>();
    let mut out = json!({
        "accountId": call.account_id(),
        "oldState": since.to_string(),
        "newState": c.new_state.to_string(),
        "hasMoreChanges": c.has_more,
        "created": ids(&c.created),
        "updated": ids(&c.updated),
        "destroyed": ids(&c.destroyed),
    });
    if kind == ChangeKind::Mailbox {
        out["updatedProperties"] = Value::Null;
    }
    Ok(out)
}

/// Answers for one method call: usually one, more when a call has
/// side effects to report (like `EmailSubmission/set` updating emails).
pub(crate) type Responses = Vec<(String, Value)>;

fn dispatch(call: &mut Call<'_>, name: &str, args: &Map<String, Value>) -> MethodResult<Responses> {
    call.scope(name, args)?;
    let one = |r: MethodResult| r.map(|v| vec![(name.to_owned(), v)]);
    match name {
        "Core/echo" => Ok(vec![(name.to_owned(), Value::Object(args.clone()))]),
        "Mailbox/get" => one(mailbox::get(call, args)),
        "Mailbox/changes" => one(changes(call, args, ChangeKind::Mailbox, mailbox_id)),
        "Mailbox/query" => one(mailbox::query(call, args)),
        "Mailbox/queryChanges" => one(query_changes(call, args, ChangeKind::Mailbox)),
        "Mailbox/set" => one(mailbox::set(call, args)),
        "Email/get" => one(email::get(call, args)),
        "Email/changes" => one(changes(call, args, ChangeKind::Email, email_id)),
        "Email/query" => one(email::query(call, args)),
        "Email/queryChanges" => one(query_changes(call, args, ChangeKind::Email)),
        "Email/set" => one(email_set::set(call, args)),
        "Email/import" => one(email_set::import(call, args)),
        "Email/parse" => one(email::parse(call, args)),
        "Thread/get" => one(email::thread_get(call, args)),
        "Thread/changes" => one(changes(call, args, ChangeKind::Email, thread_id)),
        "SearchSnippet/get" => one(email::snippets(call, args)),
        "Identity/get" => one(submission::identity_get(call, args)),
        "Identity/changes" => one(submission::identity_changes(call, args)),
        "Identity/set" => one(submission::identity_set(call, args)),
        "EmailSubmission/get" => one(submission::get(call, args)),
        "EmailSubmission/changes" => one(submission::changes(call, args)),
        "EmailSubmission/query" => one(submission::query(call, args)),
        "EmailSubmission/set" => submission::set(call, args),
        "Quota/get" => one(quota::get(call, args)),
        "Quota/changes" => one(quota::changes(call, args)),
        "Quota/query" => one(quota::query(call, args)),
        _ => Err(MethodError::new(
            "unknownMethod",
            format!("this server doesn't know {name}"),
        )),
    }
}

/// `/queryChanges`: only "nothing changed" can be answered; otherwise the
/// client runs the query again.
fn query_changes(call: &Call<'_>, args: &Map<String, Value>, kind: ChangeKind) -> MethodResult {
    call.check_account(args)?;
    let since = args
        .get("sinceQueryState")
        .and_then(Value::as_str)
        .ok_or_else(|| MethodError::invalid("sinceQueryState is needed"))?;
    let now = call.state(kind)?;
    if since != now {
        return Err(MethodError::new(
            "cannotCalculateChanges",
            "run the query again",
        ));
    }
    Ok(json!({
        "accountId": call.account_id(),
        "oldQueryState": since,
        "newQueryState": now,
        "removed": [],
        "added": [],
    }))
}

/// Evaluates a JMAP filter: a condition object, or an operator with
/// `AND`, `OR` or `NOT` over more filters.
/// Tests one filter condition against an item.
pub(crate) type Condition<'a, T> = dyn Fn(&Map<String, Value>, &T) -> MethodResult<bool> + 'a;

pub(crate) fn matches<T>(filter: &Value, item: &T, cond: &Condition<'_, T>) -> MethodResult<bool> {
    let Some(f) = filter.as_object() else {
        return Err(MethodError::new(
            "unsupportedFilter",
            "a filter must be an object",
        ));
    };
    if let Some(op) = f.get("operator") {
        let list = f
            .get("conditions")
            .and_then(Value::as_array)
            .ok_or_else(|| MethodError::new("unsupportedFilter", "an operator needs conditions"))?;
        return match op.as_str() {
            Some("AND") => {
                for c in list {
                    if !matches(c, item, cond)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            Some("OR") => {
                for c in list {
                    if matches(c, item, cond)? {
                        return Ok(true);
                    }
                }
                Ok(false)
            }
            Some("NOT") => {
                for c in list {
                    if matches(c, item, cond)? {
                        return Ok(false);
                    }
                }
                Ok(true)
            }
            _ => Err(MethodError::new("unsupportedFilter", "unknown operator")),
        };
    }
    cond(f, item)
}

/// Picks the page a `/query` asked for from the full sorted list.
/// Returns the position of the first id and the page.
pub(crate) fn page(
    ids: &[String],
    args: &Map<String, Value>,
) -> MethodResult<(usize, Vec<String>)> {
    let limit = match args.get("limit") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .ok_or_else(|| MethodError::invalid("limit must be a positive number"))?
                as usize,
        ),
    };
    let limit = limit.unwrap_or(MAX_QUERY).min(MAX_QUERY);
    let start = if let Some(anchor) = args.get("anchor").filter(|v| !v.is_null()) {
        let anchor = anchor
            .as_str()
            .ok_or_else(|| MethodError::invalid("anchor must be an id"))?;
        let at = ids.iter().position(|i| i == anchor).ok_or_else(|| {
            MethodError::new("anchorNotFound", "the anchor is not in the results")
        })?;
        let off = args
            .get("anchorOffset")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        (at as i64 + off).max(0) as usize
    } else {
        let pos = args.get("position").and_then(Value::as_i64).unwrap_or(0);
        if pos < 0 {
            (ids.len() as i64 + pos).max(0) as usize
        } else {
            pos as usize
        }
    };
    let start = start.min(ids.len());
    let end = (start + limit).min(ids.len());
    Ok((start, ids[start..end].to_vec()))
}

/// Most ids one `/query` returns.
pub(crate) const MAX_QUERY: usize = 5000;

/// Checks `ifInState` of a `/set`.
pub(crate) fn check_state(args: &Map<String, Value>, now: &str) -> MethodResult<()> {
    match args.get("ifInState") {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(s)) if s == now => Ok(()),
        _ => Err(MethodError::new(
            "stateMismatch",
            "the data changed since that state",
        )),
    }
}

/// The `create`, `update` and `destroy` maps of a `/set`, checked.
pub(crate) struct SetArgs {
    pub create: Vec<(String, Map<String, Value>)>,
    pub update: Vec<(String, Map<String, Value>)>,
    pub destroy: Vec<String>,
}

pub(crate) fn set_args(call: &Call<'_>, args: &Map<String, Value>) -> MethodResult<SetArgs> {
    let obj = |k: &str| -> MethodResult<Vec<(String, Map<String, Value>)>> {
        match args.get(k) {
            None | Some(Value::Null) => Ok(Vec::new()),
            Some(Value::Object(o)) => o
                .iter()
                .map(|(id, v)| match v {
                    Value::Object(m) => Ok((id.clone(), m.clone())),
                    _ => Err(MethodError::invalid(format!("{k} values must be objects"))),
                })
                .collect(),
            _ => Err(MethodError::invalid(format!("{k} must be an object"))),
        }
    };
    let create = obj("create")?;
    let update = obj("update")?
        .into_iter()
        .map(|(id, m)| (call.resolve(&id).unwrap_or(&id).to_owned(), m))
        .collect::<Vec<_>>();
    let destroy = match args.get("destroy") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| {
                v.as_str()
                    .map(|s| call.resolve(s).unwrap_or(s).to_owned())
                    .ok_or_else(|| MethodError::invalid("destroy must list ids"))
            })
            .collect::<MethodResult<_>>()?,
        _ => return Err(MethodError::invalid("destroy must be a list")),
    };
    if create.len() + update.len() + destroy.len() > MAX_OBJECTS_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            "too many changes at once",
        ));
    }
    Ok(SetArgs {
        create,
        update,
        destroy,
    })
}

/// The answer of a `/set`, filled as the changes are made.
#[derive(Default)]
pub(crate) struct SetResult {
    pub created: Map<String, Value>,
    pub not_created: Map<String, Value>,
    pub updated: Map<String, Value>,
    pub not_updated: Map<String, Value>,
    pub destroyed: Vec<String>,
    pub not_destroyed: Map<String, Value>,
}

impl SetResult {
    pub fn into_json(self, account: String, old: String, new: String) -> Value {
        let nul = |m: Map<String, Value>| {
            if m.is_empty() {
                Value::Null
            } else {
                Value::Object(m)
            }
        };
        json!({
            "accountId": account,
            "oldState": old,
            "newState": new,
            "created": nul(self.created),
            "notCreated": nul(self.not_created),
            "updated": nul(self.updated),
            "notUpdated": nul(self.not_updated),
            "destroyed": if self.destroyed.is_empty() { Value::Null } else { json!(self.destroyed) },
            "notDestroyed": nul(self.not_destroyed),
        })
    }
}

// ---------------------------------------------------------------- references

/// Follows a JSON pointer, where `*` maps over a list and flattens.
fn pointer(v: &Value, path: &str) -> Option<Value> {
    if path.is_empty() {
        return Some(v.clone());
    }
    let rest = path.strip_prefix('/')?;
    let (head, tail) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    let head = head.replace("~1", "/").replace("~0", "~");
    match v {
        Value::Array(a) if head == "*" => {
            let mut out = Vec::new();
            for item in a {
                match pointer(item, tail)? {
                    Value::Array(inner) => out.extend(inner),
                    other => out.push(other),
                }
            }
            Some(Value::Array(out))
        }
        Value::Array(a) => pointer(a.get(head.parse::<usize>().ok()?)?, tail),
        Value::Object(o) => pointer(o.get(&head)?, tail),
        _ => None,
    }
}

/// Replaces `#name` arguments with what the earlier call they point at
/// answered.
fn resolve_references(
    args: Map<String, Value>,
    done: &[(String, Value, String)],
) -> MethodResult<Map<String, Value>> {
    let mut out = Map::new();
    for (k, v) in &args {
        let Some(name) = k.strip_prefix('#') else {
            continue;
        };
        if args.contains_key(name) {
            return Err(MethodError::invalid(format!(
                "{name} and #{name} can't both be given"
            )));
        }
        let (Some(of), Some(rname), Some(path)) = (
            v.get("resultOf").and_then(Value::as_str),
            v.get("name").and_then(Value::as_str),
            v.get("path").and_then(Value::as_str),
        ) else {
            return Err(MethodError::invalid(format!(
                "#{name} is not a result reference"
            )));
        };
        let found = done
            .iter()
            .find(|(n, _, id)| id == of && n == rname)
            .ok_or_else(|| MethodError::invalid(format!("#{name} points at no earlier result")))?;
        let value = pointer(&found.1, path)
            .ok_or_else(|| MethodError::invalid(format!("#{name}: {path} leads nowhere")))?;
        out.insert(name.to_owned(), value);
    }
    for (k, v) in args {
        if !k.starts_with('#') {
            out.insert(k, v);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- the API

/// Requests running now across the server: a backstop well above what
/// `maxConcurrentRequests` asks of each client.
static RUNNING: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct Running;

impl Running {
    fn start() -> Option<Self> {
        use std::sync::atomic::Ordering;
        let n = RUNNING.fetch_add(1, Ordering::AcqRel);
        if n >= MAX_CONCURRENT_REQUESTS * 64 {
            RUNNING.fetch_sub(1, Ordering::AcqRel);
            return None;
        }
        Some(Running)
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        RUNNING.fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

async fn api(
    State(ctx): State<Arc<WebContext>>,
    user: JmapUser,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let json_type = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';')
                .next()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/json"))
        });
    if !json_type {
        return problem(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "urn:ietf:params:jmap:error:notJSON",
            "send the request as application/json",
        );
    }
    let Ok(req) = serde_json::from_slice::<Value>(&body) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:jmap:error:notJSON",
            "the request is not valid JSON",
        );
    };
    let Some(_running) = Running::start() else {
        return problem(
            StatusCode::TOO_MANY_REQUESTS,
            "urn:ietf:params:jmap:error:limit",
            "too many requests at once",
        );
    };
    let (Some(using), Some(calls)) = (
        req.get("using").and_then(Value::as_array),
        req.get("methodCalls").and_then(Value::as_array),
    ) else {
        return problem(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:jmap:error:notRequest",
            "a request needs using and methodCalls",
        );
    };
    for cap in using {
        match cap.as_str() {
            Some(CORE | MAIL | SUBMISSION | QUOTA) => {}
            Some(other) => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "urn:ietf:params:jmap:error:unknownCapability",
                    &format!("this server doesn't support {other}"),
                );
            }
            None => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "urn:ietf:params:jmap:error:notRequest",
                    "using must list strings",
                );
            }
        }
    }
    if calls.len() > MAX_CALLS {
        return problem(
            StatusCode::BAD_REQUEST,
            "urn:ietf:params:jmap:error:limit",
            &format!("at most {MAX_CALLS} method calls per request"),
        );
    }
    let mut parsed = Vec::with_capacity(calls.len());
    for c in calls {
        match c.as_array().map(Vec::as_slice) {
            Some([Value::String(n), Value::Object(a), Value::String(id)]) => {
                parsed.push((n.clone(), a.clone(), id.clone()));
            }
            _ => {
                return problem(
                    StatusCode::BAD_REQUEST,
                    "urn:ietf:params:jmap:error:notRequest",
                    "each method call is [name, arguments, callId]",
                );
            }
        }
    }
    let created: HashMap<String, String> = req
        .get("createdIds")
        .and_then(Value::as_object)
        .map(|o| {
            o.iter()
                .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                .collect()
        })
        .unwrap_or_default();
    let echo_created = req.get("createdIds").is_some();
    let rt = tokio::runtime::Handle::current();
    let ctx2 = ctx.clone();
    let result = tokio::task::spawn_blocking(move || {
        let mut call = Call {
            ctx: &ctx2,
            user: &user,
            created,
            rt,
            owner: user.id,
            shared: None,
        };
        let mut done: Vec<(String, Value, String)> = Vec::new();
        for (name, args, id) in parsed {
            let answer =
                resolve_references(args, &done).and_then(|args| dispatch(&mut call, &name, &args));
            match answer {
                Ok(list) => {
                    for (n, v) in list {
                        done.push((n, v, id.clone()));
                    }
                }
                Err(e) => done.push(("error".into(), e.to_json(), id)),
            }
        }
        let owners = sharers(&ctx2.store, user.id).unwrap_or_default();
        (done, call.created, session_state(&user, &owners))
    })
    .await;
    let Ok((done, created, state)) = result else {
        return problem(
            StatusCode::INTERNAL_SERVER_ERROR,
            "about:blank",
            "something went wrong on the server",
        );
    };
    let mut body = json!({
        "methodResponses": done
            .into_iter()
            .map(|(n, v, id)| json!([n, v, id]))
            .collect::<Vec<_>>(),
        "sessionState": state,
    });
    if echo_created {
        body["createdIds"] = json!(created);
    }
    json_response(&body)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointers_map_over_lists() {
        let v = json!({ "list": [{"id": "a", "x": [1, 2]}, {"id": "b", "x": [3]}], "ids": ["e1"] });
        assert_eq!(pointer(&v, "/ids"), Some(json!(["e1"])));
        assert_eq!(pointer(&v, "/list/*/id"), Some(json!(["a", "b"])));
        assert_eq!(pointer(&v, "/list/*/x"), Some(json!([1, 2, 3])));
        assert_eq!(pointer(&v, "/list/1/id"), Some(json!("b")));
        assert_eq!(pointer(&v, "/nope"), None);
    }

    #[test]
    fn references_resolve() {
        let done = vec![(
            "Email/query".to_owned(),
            json!({ "ids": ["e1", "e2"] }),
            "c0".to_owned(),
        )];
        let args: Map<String, Value> = serde_json::from_value(json!({
            "accountId": "a1",
            "#ids": { "resultOf": "c0", "name": "Email/query", "path": "/ids" },
        }))
        .unwrap();
        let out = resolve_references(args, &done).unwrap();
        assert_eq!(out["ids"], json!(["e1", "e2"]));
        let bad: Map<String, Value> = serde_json::from_value(json!({
            "ids": [],
            "#ids": { "resultOf": "c0", "name": "Email/query", "path": "/ids" },
        }))
        .unwrap();
        assert!(resolve_references(bad, &done).is_err());
    }

    #[test]
    fn ids_parse() {
        assert_eq!(parse_id("e42", 'e'), Some(42));
        assert_eq!(parse_id("e0", 'e'), None);
        assert_eq!(parse_id("m42", 'e'), None);
        assert_eq!(parse_id("e4x", 'e'), None);
        assert_eq!(parse_id("e", 'e'), None);
    }
}
