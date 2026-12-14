//! The webmail: folders, message lists, reading, flags, moving, drafts and
//! sending, for whoever is signed in.
//!
//! Mail is untrusted HTML. It is cleaned here with ammonia (no scripts, no
//! event handlers, no forms) and the panel shows it inside a shadow root,
//! under the page's Content-Security-Policy, which blocks every image and
//! style that would load from another server. Pictures sent inside the
//! message (`cid:`) are turned into `data:` addresses so they still show.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::{KeySender, User},
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::Engine;
use mail_parser::{Address, AddressList, MessageParser, MessagePart, MessageRef};
use rexmail_delivery::SubmitError;
use rexmail_store::{
    ListFilter, Mailbox, SNOOZED_FOLDER, Store, StoreError, Summary, normalize_address, now,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    borrow::Cow,
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

/// Folders every account has, in the order the webmail lists them.
pub(crate) const SPECIAL: &[(&str, &str)] = &[
    ("INBOX", "inbox"),
    ("Drafts", "drafts"),
    ("Sent", "sent"),
    ("Archive", "archive"),
    ("Junk", "junk"),
    ("Trash", "trash"),
];

/// How much text a summary keeps for searching.
const SEARCH_TEXT: usize = 32 * 1024;
/// Largest picture inlined as a `data:` address.
const MAX_INLINE_IMAGE: usize = 2 * 1024 * 1024;
/// Most messages one list page may hold.
const MAX_PAGE: usize = 200;

pub(crate) fn role_of(name: &str) -> Option<&'static str> {
    SPECIAL
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, r)| *r)
}

/// The webmail's role for a folder: the special ones, and Snoozed, which
/// only the webmail treats apart (mail apps see a plain folder).
fn webmail_role(name: &str) -> Option<&'static str> {
    role_of(name).or((name == SNOOZED_FOLDER).then_some("snoozed"))
}

/// A folder of the signed-in account, or 404.
pub(crate) fn own_mailbox(st: &Store, account_id: i64, id: i64) -> ApiResult<Mailbox> {
    match st.mailbox_by_id(id)? {
        Some(m) if m.account_id == account_id => Ok(m),
        _ => Err(ApiError::not_found("folder")),
    }
}

/// A folder the signed-in account owns, or one shared with it that grants
/// every right in `need` (RFC 4314 letters). Folders it can't see are
/// 404; ones it sees but may not do this in are 403.
pub(crate) fn mailbox_with(st: &Store, account_id: i64, id: i64, need: &str) -> ApiResult<Mailbox> {
    let rights = st.rights_on(account_id, id)?.unwrap_or_default();
    if !rights.contains('r') {
        return Err(ApiError::not_found("folder"));
    }
    if need.chars().any(|r| !rights.contains(r)) {
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "the owner of this folder hasn't allowed that",
        ));
    }
    st.mailbox_by_id(id)?
        .ok_or_else(|| ApiError::not_found("folder"))
}

/// The rights a flag change needs: `s` for \Seen, `t` for \Deleted and
/// `w` for the rest.
fn rights_for_flags<'a>(flags: impl IntoIterator<Item = &'a str>) -> String {
    let mut need = String::new();
    for f in flags {
        let r = if f.eq_ignore_ascii_case("\\Seen") {
            's'
        } else if f.eq_ignore_ascii_case("\\Deleted") {
            't'
        } else {
            'w'
        };
        if !need.contains(r) {
            need.push(r);
        }
    }
    need
}

pub(crate) fn special_mailbox(st: &Store, account_id: i64, name: &str) -> ApiResult<Mailbox> {
    if let Some(m) = st.mailbox(account_id, name)? {
        return Ok(m);
    }
    Ok(st.create_mailbox(account_id, name)?)
}

// ---------------------------------------------------------------- parsing

pub(crate) fn clip(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(crate) fn one_line(s: &str, max_chars: usize) -> String {
    let mut out = String::new();
    let mut space = false;
    for c in s.chars() {
        if c.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(c);
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out
}

/// Text of a message for previews and search: the text part, or the HTML
/// part with its tags taken out.
pub(crate) fn plain_text(msg: &MessageRef<'_>) -> String {
    if let Some(t) = msg.body_text(0) {
        return t.into_owned();
    }
    if let Some(h) = msg.body_html(0) {
        return html_to_text(&h);
    }
    String::new()
}

pub(crate) fn html_to_text(html: &str) -> String {
    let cleaned = ammonia::Builder::empty()
        .clean_content_tags(["style", "script", "head", "title"].into_iter().collect())
        .clean(html)
        .to_string();
    let mut out = String::with_capacity(cleaned.len());
    for part in cleaned.split('&') {
        if out.is_empty() && !cleaned.starts_with('&') {
            out.push_str(part);
            continue;
        }
        let decoded = [
            ("amp;", "&"),
            ("lt;", "<"),
            ("gt;", ">"),
            ("quot;", "\""),
            ("#39;", "'"),
            ("nbsp;", " "),
        ]
        .iter()
        .find_map(|(e, r)| part.strip_prefix(e).map(|rest| format!("{r}{rest}")));
        match decoded {
            Some(d) => out.push_str(&d),
            None => {
                out.push('&');
                out.push_str(part);
            }
        }
    }
    out
}

pub(crate) struct Person {
    pub name: String,
    pub address: String,
}

pub(crate) fn people(list: Option<AddressList<'_>>) -> Vec<Person> {
    let Some(list) = list else { return Vec::new() };
    list.mailboxes()
        .map(|m| Person {
            name: m.name().unwrap_or_default().to_owned(),
            address: m.address().unwrap_or_default().to_owned(),
        })
        .collect()
}

fn people_json(p: &[Person]) -> Value {
    Value::Array(
        p.iter()
            .map(|p| json!({ "name": p.name, "address": p.address }))
            .collect(),
    )
}

fn people_text(p: &[Person]) -> String {
    p.iter()
        .map(|p| {
            if p.name.is_empty() {
                p.address.clone()
            } else {
                p.name.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// What the list shows about a raw message.
pub fn summarize(raw: &[u8]) -> Summary {
    let Some(parsed) = MessageParser::default().parse(raw) else {
        return Summary {
            subject: String::new(),
            preview: one_line(&String::from_utf8_lossy(clip_bytes(raw, 400)), 160),
            ..Default::default()
        };
    };
    let msg = parsed.root();
    let from = people(msg.from());
    let mut to = people(msg.to());
    to.extend(people(msg.cc()));
    let subject = msg.subject().unwrap_or_default().to_owned();
    let text = plain_text(&msg);
    let preview = one_line(&text, 160);
    let (from_name, from_addr) = from
        .first()
        .map(|p| (p.name.clone(), p.address.clone()))
        .unwrap_or_default();
    let mut search = format!(
        "{subject}\n{from_name} {from_addr}\n{}\n{}\n",
        people_text(&to),
        to.iter()
            .map(|p| p.address.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    search.push_str(clip(&text, SEARCH_TEXT));
    Summary {
        subject,
        from_name,
        from_addr,
        recipients: people_text(&to),
        sent_at: msg.date().map(|d| d.to_timestamp()),
        preview,
        attachments: msg.attachments().filter(|p| !p.is_inline()).count() as u32,
        search: search.to_lowercase(),
    }
}

fn clip_bytes(b: &[u8], n: usize) -> &[u8] {
    &b[..b.len().min(n)]
}

/// Fills in missing summaries for a folder.
pub(crate) fn fill_summaries(st: &Store, mailbox_id: i64) -> ApiResult<()> {
    loop {
        let blobs = st.blobs_without_summary(mailbox_id, 200)?;
        if blobs.is_empty() {
            return Ok(());
        }
        for blob in blobs {
            let s = match st.read_blob(&blob) {
                Ok(raw) => summarize(&raw),
                Err(e) => {
                    tracing::warn!("cannot read message {blob}: {e}");
                    Summary {
                        subject: "(this message could not be read)".into(),
                        ..Default::default()
                    }
                }
            };
            st.put_summary(&blob, &s)?;
        }
    }
}

/// Cleans mail HTML for showing in the panel. Returns the HTML and how
/// many pictures from other servers were left out.
pub fn clean_html(html: &str, inline: HashMap<String, String>) -> (String, usize) {
    let blocked = Arc::new(AtomicUsize::new(0));
    let counter = blocked.clone();
    let inline = Arc::new(inline);
    let mut b = ammonia::Builder::default();
    b.add_tags(["style", "center", "font"])
        .rm_clean_content_tags(["style"])
        .add_generic_attributes([
            "style",
            "class",
            "align",
            "valign",
            "width",
            "height",
            "bgcolor",
            "color",
            "border",
            "cellpadding",
            "cellspacing",
            "dir",
        ])
        .add_tag_attributes("font", ["face", "size", "color"])
        .add_url_schemes(["data", "cid"])
        .link_rel(Some("noopener noreferrer nofollow"))
        .set_tag_attribute_value("a", "target", "_blank")
        .attribute_filter(move |element, attribute, value| {
            let v = value.trim();
            let lower = v.to_ascii_lowercase();
            if element == "img" && attribute == "src" {
                if let Some(id) = lower.strip_prefix("cid:") {
                    return inline.get(id).map(|d| Cow::Owned(d.clone()));
                }
                if lower.starts_with("data:image/") {
                    return Some(Cow::Borrowed(value));
                }
                if lower.starts_with("http:")
                    || lower.starts_with("https:")
                    || lower.starts_with("//")
                {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
                return None;
            }
            if attribute == "srcset" {
                counter.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if lower.starts_with("data:") || lower.starts_with("cid:") {
                return None;
            }
            Some(Cow::Borrowed(value))
        });
    let out = b.clean(html).to_string();
    (out, blocked.load(Ordering::Relaxed))
}

// ---------------------------------------------------------------- folders

pub async fn mailboxes(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let st = &ctx.store;
    let account = user.info.id;
    for (name, _) in SPECIAL {
        special_mailbox(st, account, name)?;
    }
    let counts: HashMap<i64, (u64, u64)> = st
        .mailbox_counts(account)?
        .into_iter()
        .map(|c| (c.mailbox_id, (c.total, c.unread)))
        .collect();
    let mut list = st.mailboxes(account)?;
    // Snoozed comes right after INBOX.
    list.sort_by_key(|m| {
        let rank = SPECIAL
            .iter()
            .position(|(n, _)| n.eq_ignore_ascii_case(&m.name))
            .map(|i| i * 2)
            .unwrap_or(if m.name == SNOOZED_FOLDER {
                1
            } else {
                SPECIAL.len() * 2
            });
        (rank, m.name.to_lowercase())
    });
    let out: Vec<Value> = list
        .iter()
        .map(|m| {
            let (total, unread) = counts.get(&m.id).copied().unwrap_or_default();
            json!({
                "id": m.id,
                "name": m.name,
                "role": webmail_role(&m.name),
                "total": total,
                "unread": unread,
            })
        })
        .collect();
    let mut shared = Vec::new();
    for sh in st.shared_with(account)? {
        if !sh.rights.contains('r') {
            continue;
        }
        let msgs = st.messages(sh.mailbox.id)?;
        let unread = msgs
            .iter()
            .filter(|m| !has_flag(&m.flags, "\\Seen"))
            .count();
        shared.push(json!({
            "id": sh.mailbox.id,
            "name": sh.mailbox.name,
            "role": null,
            "total": msgs.len(),
            "unread": unread,
            "owner": sh.owner,
            "rights": sh.rights,
        }));
    }
    Ok(Json(json!({ "mailboxes": out, "shared": shared })))
}

#[derive(Deserialize)]
pub struct FolderName {
    name: String,
}

pub(crate) fn check_folder_name(name: &str) -> ApiResult<String> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > 100 {
        return Err(ApiError::bad_request(
            "a folder name needs 1 to 100 characters",
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '*' | '%' | '"' | '\\'))
    {
        return Err(ApiError::bad_request(
            "a folder name can't have / * % \" or \\ in it",
        ));
    }
    if role_of(name).is_some() {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("{name} already exists"),
        ));
    }
    if name == "Shared" {
        return Err(ApiError::bad_request(
            "Shared is where mail apps show folders other people share with you",
        ));
    }
    Ok(name.to_owned())
}

pub async fn create_mailbox(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<FolderName>,
) -> ApiResult<Json<Value>> {
    let name = check_folder_name(&body.name)?;
    let m = ctx.store.create_mailbox(user.info.id, &name)?;
    Ok(Json(json!({ "id": m.id, "name": m.name })))
}

pub async fn rename_mailbox(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(body): Json<FolderName>,
) -> ApiResult<Json<Value>> {
    let m = own_mailbox(&ctx.store, user.info.id, id)?;
    if webmail_role(&m.name).is_some() {
        return Err(ApiError::bad_request("this folder can't be renamed"));
    }
    let name = check_folder_name(&body.name)?;
    ctx.store.rename_mailbox(user.info.id, &m.name, &name)?;
    Ok(Json(json!({ "id": m.id, "name": name })))
}

pub async fn delete_mailbox(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<StatusCode> {
    let m = own_mailbox(&ctx.store, user.info.id, id)?;
    if webmail_role(&m.name).is_some() {
        return Err(ApiError::bad_request("this folder can't be deleted"));
    }
    ctx.store.delete_mailbox(user.info.id, &m.name)?;
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- sharing

/// Who one of the signed-in account's folders is shared with.
pub async fn folder_shares(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let account = user.info.id;
    let shares = ctx
        .store
        .run(move |st| -> ApiResult<_> {
            own_mailbox(st, account, id)?;
            Ok(st.mailbox_acl(id)?)
        })
        .await?;
    let list: Vec<Value> = shares
        .iter()
        .map(|s| json!({ "address": s.address, "rights": s.rights }))
        .collect();
    Ok(Json(json!({
        "shares": list,
        "grantable": rexmail_store::GRANTABLE_RIGHTS,
        "max": rexmail_store::MAX_SHARES_PER_FOLDER,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ShareBody {
    address: String,
    rights: String,
}

/// Shares a folder with another account here, or changes what they may
/// do; empty rights stop sharing it with them.
pub async fn share_folder(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(body): Json<ShareBody>,
) -> ApiResult<StatusCode> {
    let account = user.info.id;
    let address = normalize_address(&body.address)
        .map_err(|_| ApiError::bad_request(format!("{} is not an email address", body.address)))?;
    let rights = body.rights.clone();
    let who = address.clone();
    let name = ctx
        .store
        .run(move |st| -> ApiResult<String> {
            let m = own_mailbox(st, account, id)?;
            if st.account_by_address(&who)?.is_none() {
                return Err(ApiError::bad_request(format!(
                    "{who} has no mailbox on this server"
                )));
            }
            st.share_mailbox(account, &m.name, &who, &rights)?;
            Ok(m.name)
        })
        .await?;
    let _ = ctx.store.audit(
        &user.info.address,
        if body.rights.is_empty() {
            "mail.unshare"
        } else {
            "mail.share"
        },
        &format!("{name} with {address} ({})", body.rights),
        &user.ip.to_string(),
    );
    Ok(StatusCode::NO_CONTENT)
}

/// Stops sharing a folder with one person.
pub async fn unshare_folder(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path((id, address)): Path<(i64, String)>,
) -> ApiResult<StatusCode> {
    let account = user.info.id;
    let who = address.to_ascii_lowercase();
    let w2 = who.clone();
    let name = ctx
        .store
        .run(move |st| -> ApiResult<String> {
            let m = own_mailbox(st, account, id)?;
            st.share_mailbox(account, &m.name, &w2, "")?;
            Ok(m.name)
        })
        .await?;
    let _ = ctx.store.audit(
        &user.info.address,
        "mail.unshare",
        &format!("{name} with {who}"),
        &user.ip.to_string(),
    );
    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------- lists

#[derive(Deserialize)]
pub struct ListQuery {
    #[serde(default)]
    offset: usize,
    limit: Option<usize>,
    q: Option<String>,
    #[serde(default)]
    unread: bool,
    #[serde(default)]
    flagged: bool,
}

pub(crate) fn has_flag(flags: &[String], f: &str) -> bool {
    flags.iter().any(|x| x.eq_ignore_ascii_case(f))
}

pub async fn messages(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Query(q): Query<ListQuery>,
) -> ApiResult<Json<Value>> {
    let account = user.info.id;
    let limit = q.limit.unwrap_or(50).clamp(1, MAX_PAGE);
    let filter = ListFilter {
        query: q.q.filter(|s| !s.trim().is_empty()),
        unread_only: q.unread,
        flagged_only: q.flagged,
    };
    let offset = q.offset;
    let (total, page, snoozes) = ctx
        .store
        .run(move |st| -> ApiResult<_> {
            let m = mailbox_with(st, account, id, "r")?;
            fill_summaries(st, id)?;
            let (total, page) = st.list_messages(id, &filter, offset, limit)?;
            // Only the owner snoozes, so only the owner sees when.
            let snoozes = if m.account_id == account {
                st.snoozes_in(id)?
            } else {
                HashMap::new()
            };
            Ok((total, page, snoozes))
        })
        .await?;
    let items: Vec<Value> = page
        .into_iter()
        .map(|m| {
            let f = &m.meta.flags;
            json!({
                "uid": m.meta.uid,
                "subject": m.summary.subject,
                "from": { "name": m.summary.from_name, "address": m.summary.from_addr },
                "recipients": m.summary.recipients,
                "date": m.summary.sent_at.unwrap_or(m.meta.internal_date),
                "received": m.meta.internal_date,
                "preview": m.summary.preview,
                "size": m.meta.size,
                "attachments": m.summary.attachments,
                "seen": has_flag(f, "\\Seen"),
                "flagged": has_flag(f, "\\Flagged"),
                "answered": has_flag(f, "\\Answered"),
                "draft": has_flag(f, "\\Draft"),
                "snoozed_until": snoozes.get(&m.meta.uid),
            })
        })
        .collect();
    Ok(Json(json!({ "total": total, "messages": items })))
}

// ---------------------------------------------------------------- reading

fn load(
    st: &Store,
    account: i64,
    mailbox: i64,
    uid: u32,
) -> ApiResult<(rexmail_store::MessageMeta, Vec<u8>)> {
    mailbox_with(st, account, mailbox, "r")?;
    let meta = st
        .message_by_uid(mailbox, uid)?
        .ok_or_else(|| ApiError::not_found("message"))?;
    let raw = st.read_blob(&meta.blob)?;
    Ok((meta, raw))
}

pub(crate) fn part_type(p: &MessagePart<'_>) -> String {
    p.content_type()
        .map(|c| match c.subtype() {
            Some(s) => format!("{}/{}", c.ctype(), s),
            None => c.ctype().to_owned(),
        })
        .unwrap_or_else(|| "application/octet-stream".into())
        .to_ascii_lowercase()
}

pub async fn message(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path((mailbox, uid)): Path<(i64, u32)>,
) -> ApiResult<Json<Value>> {
    let account = user.info.id;
    let (meta, raw) = ctx
        .store
        .run(move |st| load(st, account, mailbox, uid))
        .await?;
    let out = tokio::task::spawn_blocking(move || render(&meta, &raw))
        .await
        .map_err(ApiError::internal)?;
    Ok(Json(out))
}

fn render(meta: &rexmail_store::MessageMeta, raw: &[u8]) -> Value {
    let f = &meta.flags;
    let base = json!({
        "uid": meta.uid,
        "mailbox_id": meta.mailbox_id,
        "size": meta.size,
        "received": meta.internal_date,
        "seen": has_flag(f, "\\Seen"),
        "flagged": has_flag(f, "\\Flagged"),
        "answered": has_flag(f, "\\Answered"),
        "draft": has_flag(f, "\\Draft"),
    });
    let Some(parsed) = MessageParser::default().parse(raw) else {
        let mut v = base;
        v["subject"] = json!("");
        v["text"] = json!(String::from_utf8_lossy(raw));
        v["attachments"] = json!([]);
        return v;
    };
    let msg = parsed.root();
    let mut inline: HashMap<String, String> = HashMap::new();
    let mut attachments = Vec::new();
    for (i, p) in msg.attachments().enumerate() {
        let ctype = part_type(&p);
        let data = p.decoded();
        if let Some(cid) = p.content_id()
            && ctype.starts_with("image/")
            && data.len() <= MAX_INLINE_IMAGE
        {
            let cid = cid.trim_matches(['<', '>']).to_ascii_lowercase();
            let b64 = base64::engine::general_purpose::STANDARD.encode(&data);
            inline.insert(cid, format!("data:{ctype};base64,{b64}"));
            if p.is_inline() {
                continue;
            }
        }
        attachments.push(json!({
            "index": i,
            "name": p.attachment_name().unwrap_or("attachment"),
            "type": ctype,
            "size": data.len(),
        }));
    }
    let (html, blocked) = match msg.body_html(0) {
        Some(h)
            if msg
                .html_body()
                .next()
                .is_some_and(|p| p.is_content_type("text", "html")) =>
        {
            let (h, n) = clean_html(&h, inline);
            (Some(h), n)
        }
        _ => (None, 0),
    };
    let text = msg.body_text(0).map(|t| t.into_owned());
    let unsubscribe = msg.list_unsubscribe().and_then(|l| {
        l.iter().find_map(|a| match a {
            Address::Mailbox(m) => m.address().map(str::to_owned),
            _ => None,
        })
    });
    let mut v = base;
    v["subject"] = json!(msg.subject().unwrap_or_default());
    v["from"] = people_json(&people(msg.from()));
    v["to"] = people_json(&people(msg.to()));
    v["cc"] = people_json(&people(msg.cc()));
    v["bcc"] = people_json(&people(msg.bcc()));
    v["reply_to"] = people_json(&people(msg.reply_to()));
    v["date"] = json!(
        msg.date()
            .map(|d| d.to_timestamp())
            .unwrap_or(meta.internal_date)
    );
    v["message_id"] = json!(msg.message_id());
    v["html"] = json!(html);
    v["text"] = json!(text);
    v["blocked_images"] = json!(blocked);
    v["attachments"] = Value::Array(attachments);
    v["unsubscribe"] = json!(unsubscribe);
    v["openpgp"] = json!(openpgp_kind(&msg, text.as_deref()));
    v
}

/// Whether a message is OpenPGP-encrypted or signed (RFC 3156, or the
/// older inline form), for the webmail to say so. It never decrypts.
fn openpgp_kind(msg: &mail_parser::MessageRef<'_>, text: Option<&str>) -> Option<&'static str> {
    if let Some(ct) = msg.content_type()
        && ct.ctype().eq_ignore_ascii_case("multipart")
    {
        let protocol = ct.attribute("protocol").unwrap_or_default();
        match ct
            .subtype()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str()
        {
            "encrypted" if protocol.eq_ignore_ascii_case("application/pgp-encrypted") => {
                return Some("encrypted");
            }
            "signed" if protocol.eq_ignore_ascii_case("application/pgp-signature") => {
                return Some("signed");
            }
            _ => {}
        }
    }
    let text = text.unwrap_or_default();
    if text.contains("-----BEGIN PGP MESSAGE-----") {
        Some("encrypted")
    } else if text.contains("-----BEGIN PGP SIGNED MESSAGE-----") {
        Some("signed")
    } else {
        None
    }
}

/// Types a browser could run or show as a page; these are always sent as
/// plain downloads.
pub(crate) fn risky_type(t: &str) -> bool {
    t.contains("html")
        || t.contains("xml")
        || t.contains("svg")
        || t.contains("javascript")
        || t.contains("ecmascript")
        || t == "application/pdf"
}

pub(crate) fn download(data: Vec<u8>, ctype: &str, name: &str) -> Response {
    let ctype = if risky_type(ctype) || HeaderValue::from_str(ctype).is_err() {
        "application/octet-stream"
    } else {
        ctype
    };
    // RFC 6266: an ASCII fallback plus the UTF-8 name.
    let ascii: String = name
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && c != '"' && c != '\\' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let encoded: String = name
        .bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect();
    let disposition = format!("attachment; filename=\"{ascii}\"; filename*=UTF-8''{encoded}");
    let mut res = data.into_response();
    let h = res.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(ctype)
            .unwrap_or(HeaderValue::from_static("application/octet-stream")),
    );
    if let Ok(v) = HeaderValue::from_str(&disposition) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    h.insert(
        "content-security-policy",
        HeaderValue::from_static("sandbox; default-src 'none'"),
    );
    res
}

pub async fn attachment(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path((mailbox, uid, index)): Path<(i64, u32, usize)>,
) -> ApiResult<Response> {
    let account = user.info.id;
    let (_, raw) = ctx
        .store
        .run(move |st| load(st, account, mailbox, uid))
        .await?;
    let parsed = MessageParser::default()
        .parse(&raw)
        .ok_or_else(|| ApiError::not_found("attachment"))?;
    let msg = parsed.root();
    let p = msg
        .attachments()
        .nth(index)
        .ok_or_else(|| ApiError::not_found("attachment"))?;
    let name = p.attachment_name().unwrap_or("attachment").to_owned();
    let ctype = part_type(&p);
    Ok(download(p.decoded().into_owned(), &ctype, &name))
}

pub async fn raw(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path((mailbox, uid)): Path<(i64, u32)>,
) -> ApiResult<Response> {
    let account = user.info.id;
    let (_, raw) = ctx
        .store
        .run(move |st| load(st, account, mailbox, uid))
        .await?;
    Ok(download(
        raw,
        "message/rfc822",
        &format!("message-{uid}.eml"),
    ))
}

// ---------------------------------------------------------------- changes

#[derive(Deserialize)]
pub struct FlagChange {
    mailbox_id: i64,
    uids: Vec<u32>,
    #[serde(default)]
    add: Vec<String>,
    #[serde(default)]
    remove: Vec<String>,
}

fn flag_name(f: &str) -> ApiResult<&'static str> {
    Ok(match f {
        "seen" => "\\Seen",
        "flagged" => "\\Flagged",
        "answered" => "\\Answered",
        _ => return Err(ApiError::bad_request(format!("unknown flag {f}"))),
    })
}

fn check_uids(uids: &[u32]) -> ApiResult<()> {
    if uids.is_empty() || uids.len() > 5000 {
        return Err(ApiError::bad_request("pick between 1 and 5000 messages"));
    }
    Ok(())
}

pub async fn set_flags(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<FlagChange>,
) -> ApiResult<StatusCode> {
    check_uids(&body.uids)?;
    let add = body
        .add
        .iter()
        .map(|f| flag_name(f))
        .collect::<ApiResult<Vec<_>>>()?;
    let remove = body
        .remove
        .iter()
        .map(|f| flag_name(f))
        .collect::<ApiResult<Vec<_>>>()?;
    let account = user.info.id;
    let need = rights_for_flags(add.iter().chain(remove.iter()).copied());
    ctx.store
        .run(move |st| -> ApiResult<()> {
            mailbox_with(st, account, body.mailbox_id, &need)?;
            let changes: Vec<(u32, Vec<String>)> = st
                .messages(body.mailbox_id)?
                .into_iter()
                .filter(|m| body.uids.contains(&m.uid))
                .map(|m| {
                    let mut flags: Vec<String> = m
                        .flags
                        .into_iter()
                        .filter(|f| !remove.iter().any(|r| r.eq_ignore_ascii_case(f)))
                        .collect();
                    for a in &add {
                        if !has_flag(&flags, a) {
                            flags.push((*a).to_owned());
                        }
                    }
                    (m.uid, flags)
                })
                .collect();
            st.set_flags_many(body.mailbox_id, &changes)?;
            Ok(())
        })
        .await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct MoveRequest {
    mailbox_id: i64,
    uids: Vec<u32>,
    to: i64,
}

pub async fn move_messages(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<MoveRequest>,
) -> ApiResult<Json<Value>> {
    check_uids(&body.uids)?;
    let account = user.info.id;
    let moved = ctx
        .store
        .run(move |st| -> ApiResult<usize> {
            let from = mailbox_with(st, account, body.mailbox_id, "")?;
            let to = mailbox_with(st, account, body.to, "")?;
            if body.to == body.mailbox_id {
                return Ok(0);
            }
            // Moving out of a shared folder removes the mail there; moving
            // into one adds to it.
            if from.account_id != account {
                mailbox_with(st, account, from.id, "te")?;
            }
            if to.account_id != account {
                mailbox_with(st, account, to.id, "i")?;
            }
            if from.account_id != to.account_id {
                let size: u64 = st
                    .messages(from.id)?
                    .iter()
                    .filter(|m| body.uids.contains(&m.uid))
                    .map(|m| u64::from(m.size))
                    .sum();
                if st.quota_check(to.account_id, size)?.is_some() {
                    return Err(ApiError::new(
                        StatusCode::INSUFFICIENT_STORAGE,
                        "that folder has no room for these messages",
                    ));
                }
            }
            Ok(st
                .move_messages(body.mailbox_id, &body.uids, body.to)?
                .len())
        })
        .await?;
    Ok(Json(json!({ "moved": moved })))
}

#[derive(Deserialize)]
pub struct DeleteRequest {
    mailbox_id: i64,
    uids: Vec<u32>,
}

/// Moves messages to Trash; in Trash, deletes them for good.
pub async fn delete_messages(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<DeleteRequest>,
) -> ApiResult<Json<Value>> {
    check_uids(&body.uids)?;
    let account = user.info.id;
    let (n, gone) = ctx
        .store
        .run(move |st| -> ApiResult<(usize, bool)> {
            let from = mailbox_with(st, account, body.mailbox_id, "")?;
            // In a folder someone shares, deleting removes the mail there
            // for good, if its owner allows that.
            let shared = from.account_id != account;
            if shared {
                mailbox_with(st, account, from.id, "te")?;
            }
            let trash = special_mailbox(st, account, "Trash")?;
            if !shared && from.id != trash.id {
                return Ok((
                    st.move_messages(from.id, &body.uids, trash.id)?.len(),
                    false,
                ));
            }
            let changes: Vec<(u32, Vec<String>)> = st
                .messages(from.id)?
                .into_iter()
                .filter(|m| body.uids.contains(&m.uid))
                .map(|m| {
                    let mut f = m.flags;
                    f.push("\\Deleted".into());
                    (m.uid, f)
                })
                .collect();
            st.set_flags_many(from.id, &changes)?;
            Ok((st.expunge(from.id, Some(&body.uids))?.len(), true))
        })
        .await?;
    Ok(Json(json!({ "count": n, "deleted_for_good": gone })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnoozeRequest {
    mailbox_id: i64,
    uids: Vec<u32>,
    /// Unix time to bring the messages back at.
    until: i64,
}

/// Snoozes messages of one's own folder until a time: they wait in
/// Snoozed and come back to that folder then, unread, at the top.
pub async fn snooze(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<SnoozeRequest>,
) -> ApiResult<Json<Value>> {
    check_uids(&body.uids)?;
    let account = user.info.id;
    let until = body.until;
    let (n, folder) = ctx
        .store
        .run(move |st| -> ApiResult<(usize, i64)> {
            // Shared folders are someone else's mail: never snoozed.
            own_mailbox(st, account, body.mailbox_id)?;
            rexmail_store::check_snooze_until(until, now())?;
            let n = st.snooze(account, body.mailbox_id, &body.uids, until)?;
            Ok((n, st.snooze_folder(account)?.id))
        })
        .await?;
    Ok(Json(
        json!({ "snoozed": n, "until": until, "folder_id": folder }),
    ))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsnoozeRequest {
    mailbox_id: i64,
    uids: Vec<u32>,
}

/// Brings snoozed messages back now.
pub async fn unsnooze(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<UnsnoozeRequest>,
) -> ApiResult<Json<Value>> {
    check_uids(&body.uids)?;
    let account = user.info.id;
    let n = ctx
        .store
        .run(move |st| -> ApiResult<usize> {
            own_mailbox(st, account, body.mailbox_id)?;
            Ok(st.unsnooze(account, body.mailbox_id, &body.uids)?)
        })
        .await?;
    Ok(Json(json!({ "returned": n })))
}

// ---------------------------------------------------------------- writing

#[derive(Deserialize)]
pub struct Upload {
    name: String,
    #[serde(rename = "type")]
    ctype: String,
    /// Base64.
    data: String,
}

#[derive(Deserialize)]
pub struct Reference {
    mailbox_id: i64,
    uid: u32,
}

#[derive(Deserialize)]
pub struct Compose {
    /// Which of the account's addresses to send from; the account's own by
    /// default.
    from: Option<String>,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    text: String,
    html: Option<String>,
    #[serde(default)]
    attachments: Vec<Upload>,
    /// The message this answers or forwards.
    in_reply_to: Option<Reference>,
    /// The draft this replaces, removed once the message is sent or saved.
    draft_uid: Option<u32>,
    /// A message whose attachments go along, when forwarding.
    forward_from: Option<Reference>,
    /// Hold the message and send it at this Unix time instead of now.
    #[serde(default)]
    send_at: Option<i64>,
}

/// `Name <a@b>` or `a@b` into a name and a checked address.
fn parse_recipient(s: &str) -> ApiResult<(String, String)> {
    let s = s.trim();
    let (name, addr) = match (s.rfind('<'), s.ends_with('>')) {
        (Some(i), true) => (
            s[..i].trim().trim_matches('"').trim(),
            &s[i + 1..s.len() - 1],
        ),
        _ => ("", s),
    };
    let addr = normalize_address(addr)
        .map_err(|_| ApiError::bad_request(format!("{s} is not an email address")))?;
    Ok((name.to_owned(), addr))
}

fn parse_list(list: &[String]) -> ApiResult<Vec<(String, String)>> {
    list.iter()
        .flat_map(|s| s.split([',', ';']))
        .filter(|s| !s.trim().is_empty())
        .map(parse_recipient)
        .collect()
}

/// The addresses an account may send as: its own and its aliases.
pub(crate) fn identities(st: &Store, address: &str) -> ApiResult<Vec<String>> {
    let mut out = vec![address.to_owned()];
    for a in st.aliases()? {
        if a.target == address && !a.address.starts_with('@') {
            out.push(a.address);
        }
    }
    Ok(out)
}

pub async fn get_identities(
    State(ctx): State<Arc<WebContext>>,
    user: User,
) -> ApiResult<Json<Value>> {
    let list = identities(&ctx.store, &user.info.address)?;
    Ok(Json(json!({
        "display_name": user.info.display_name,
        "addresses": list,
    })))
}

struct Built {
    raw: Vec<u8>,
    rcpts: Vec<String>,
    message_id: String,
}

/// Attachments of a message, decoded: name, type and bytes.
type Files = Vec<(String, String, Vec<u8>)>;

fn attachments_of(st: &Store, account: i64, r: &Reference) -> ApiResult<Files> {
    let (_, raw) = load(st, account, r.mailbox_id, r.uid)?;
    let Some(parsed) = MessageParser::default().parse(&raw) else {
        return Ok(Vec::new());
    };
    let msg = parsed.root();
    Ok(msg
        .attachments()
        .filter(|p| !p.is_inline() || p.content_id().is_none())
        .map(|p| {
            (
                p.attachment_name().unwrap_or("attachment").to_owned(),
                part_type(&p),
                p.decoded().into_owned(),
            )
        })
        .collect())
}

fn build(
    ctx: &WebContext,
    user: &User,
    c: &Compose,
    reply: Option<(Option<String>, Vec<String>)>,
) -> ApiResult<Built> {
    use mail_builder::{MessageBuilder, headers::address::Address};
    let from_addr = match &c.from {
        Some(f) => {
            normalize_address(f).map_err(|_| ApiError::bad_request("pick a valid sender"))?
        }
        None => user.info.address.clone(),
    };
    if !identities(&ctx.store, &user.info.address)?.contains(&from_addr) {
        return Err(ApiError::bad_request("you can't send as that address"));
    }
    let to = parse_list(&c.to)?;
    let cc = parse_list(&c.cc)?;
    let bcc = parse_list(&c.bcc)?;
    if c.subject.chars().count() > 998 {
        return Err(ApiError::bad_request("the subject is too long"));
    }
    let message_id = ctx.delivery.message_id(user.info.id as u64);
    let addr = |l: &[(String, String)]| -> Address<'static> {
        Address::new_list(
            l.iter()
                .map(|(n, a)| {
                    if n.is_empty() {
                        Address::from(a.clone())
                    } else {
                        Address::from((n.clone(), a.clone()))
                    }
                })
                .collect(),
        )
    };
    let from: Address<'static> = if user.info.display_name.is_empty() {
        Address::from(from_addr.clone())
    } else {
        Address::from((user.info.display_name.clone(), from_addr.clone()))
    };
    let mut b = MessageBuilder::new()
        .from(from)
        .subject(c.subject.clone())
        .message_id(message_id.trim_matches(['<', '>']).to_owned())
        .date(now())
        .text_body(c.text.replace("\r\n", "\n").replace('\n', "\r\n"));
    if !to.is_empty() {
        b = b.to(addr(&to));
    }
    if !cc.is_empty() {
        b = b.cc(addr(&cc));
    }
    if let Some(html) = &c.html {
        b = b.html_body(html.clone());
    }
    if let Some((in_reply_to, references)) = reply {
        if let Some(id) = in_reply_to {
            b = b.in_reply_to(id);
        }
        if !references.is_empty() {
            b = b.references(references);
        }
    }
    b = b.header(
        "User-Agent",
        mail_builder::headers::text::Text::new("rexmail"),
    );
    let mut total = 0usize;
    if let Some(r) = &c.forward_from {
        for (name, ctype, data) in attachments_of(&ctx.store, user.info.id, r)? {
            total += data.len();
            if total > ctx.max_message_size {
                return Err(ApiError::new(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "the attachments are too big",
                ));
            }
            b = b.attachment(ctype, name, data);
        }
    }
    for a in &c.attachments {
        let data = base64::engine::general_purpose::STANDARD
            .decode(a.data.as_bytes())
            .map_err(|_| ApiError::bad_request(format!("{} could not be read", a.name)))?;
        total += data.len();
        if total > ctx.max_message_size {
            return Err(ApiError::new(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the attachments are too big",
            ));
        }
        let ctype = if a.ctype.contains('/') && HeaderValue::from_str(&a.ctype).is_ok() {
            a.ctype.clone()
        } else {
            "application/octet-stream".into()
        };
        let name: String = a
            .name
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        b = b.attachment(ctype, name, data);
    }
    let raw = b.write_to_vec().map_err(ApiError::internal)?;
    if raw.len() > ctx.max_message_size {
        return Err(ApiError::new(
            StatusCode::PAYLOAD_TOO_LARGE,
            "the message is too big",
        ));
    }
    let rcpts = to
        .iter()
        .chain(&cc)
        .chain(&bcc)
        .map(|(_, a)| a.clone())
        .collect();
    Ok(Built {
        raw,
        rcpts,
        message_id,
    })
}

/// The In-Reply-To and References a reply to this message needs.
fn reply_headers(
    st: &Store,
    account: i64,
    r: &Reference,
) -> ApiResult<(Option<String>, Vec<String>)> {
    let (_, raw) = load(st, account, r.mailbox_id, r.uid)?;
    let Some(parsed) = MessageParser::default().parse_headers(&raw) else {
        return Ok((None, Vec::new()));
    };
    let msg = parsed.root();
    let id = msg.message_id().map(str::to_owned);
    let mut refs: Vec<String> = msg
        .references()
        .map(|l| l.iter().map(str::to_owned).collect())
        .unwrap_or_default();
    if refs.is_empty()
        && let Some(irt) = msg.in_reply_to()
    {
        refs.extend(irt.iter().map(str::to_owned));
    }
    if let Some(id) = &id {
        refs.push(id.clone());
    }
    // Keep the header a sensible length.
    if refs.len() > 20 {
        refs.drain(1..refs.len() - 19);
    }
    Ok((id, refs))
}

fn drop_draft(st: &Store, account: i64, uid: u32) -> ApiResult<()> {
    let drafts = special_mailbox(st, account, "Drafts")?;
    if let Some(m) = st.message_by_uid(drafts.id, uid)? {
        let mut f = m.flags;
        f.push("\\Deleted".into());
        st.set_flags(drafts.id, uid, &f)?;
        st.expunge(drafts.id, Some(&[uid]))?;
    }
    Ok(())
}

pub async fn send(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(c): Json<Compose>,
) -> ApiResult<Json<Value>> {
    let account = user.info.id;
    let reply = match &c.in_reply_to {
        Some(r) => Some(reply_headers(&ctx.store, account, r)?),
        None => None,
    };
    let built = build(&ctx, &user, &c, reply)?;
    if built.rcpts.is_empty() {
        return Err(ApiError::bad_request("add at least one recipient"));
    }
    let n = built.rcpts.len();
    if let Some(t) = c.send_at {
        let held = ctx
            .delivery
            .schedule(account, built.rcpts, built.raw, "HTTPSA", true, t)
            .await?;
        if let Some(uid) = c.draft_uid {
            drop_draft(&ctx.store, account, uid)?;
        }
        user.audit(
            &ctx,
            "mail.schedule",
            &format!("{n} recipient(s), to send at {t}"),
        );
        return Ok(Json(json!({
            "message_id": built.message_id,
            "scheduled": held.id,
            "send_at": held.send_at,
        })));
    }
    let res = ctx
        .delivery
        .submit(account, built.rcpts, built.raw, "HTTPSA", true)
        .await?;
    if let Some(r) = &c.in_reply_to
        && let Ok(Some(m)) = ctx.store.message_by_uid(r.mailbox_id, r.uid)
        && !has_flag(&m.flags, "\\Answered")
        && mailbox_with(&ctx.store, account, r.mailbox_id, "w").is_ok()
    {
        let mut f = m.flags;
        f.push("\\Answered".into());
        ctx.store.set_flags(r.mailbox_id, r.uid, &f)?;
    }
    if let Some(uid) = c.draft_uid {
        drop_draft(&ctx.store, account, uid)?;
    }
    let _ = ctx.store.audit(
        &user.info.address,
        "mail.send",
        &format!("{n} recipient(s), {} queued", res.queued),
        &user.ip.to_string(),
    );
    Ok(Json(json!({
        "message_id": built.message_id,
        "local": res.local,
        "queued": res.queued,
    })))
}

pub async fn save_draft(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(c): Json<Compose>,
) -> ApiResult<Json<Value>> {
    let account = user.info.id;
    let reply = match &c.in_reply_to {
        Some(r) => Some(reply_headers(&ctx.store, account, r)?),
        None => None,
    };
    let mut built = build(&ctx, &user, &c, reply)?;
    // Bcc only lives in drafts, so the next edit still has it.
    let bcc = parse_list(&c.bcc)?;
    if !bcc.is_empty() {
        let line = format!(
            "Bcc: {}\r\n",
            bcc.iter()
                .map(|(_, a)| a.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        let mut raw = line.into_bytes();
        raw.extend_from_slice(&built.raw);
        built.raw = raw;
    }
    let draft_uid = c.draft_uid;
    let uid = ctx
        .store
        .run(move |st| -> ApiResult<u32> {
            let drafts = special_mailbox(st, account, "Drafts")?;
            if st.quota_check(account, built.raw.len() as u64)?.is_some() {
                return Err(ApiError::new(
                    axum::http::StatusCode::INSUFFICIENT_STORAGE,
                    "Your mailbox is full. Delete some messages to save drafts.",
                ));
            }
            let blob = st.put_blob(&built.raw)?;
            let uid = st.append(
                drafts.id,
                &blob,
                built.raw.len() as u32,
                now(),
                &["\\Draft".to_owned(), "\\Seen".to_owned()],
            )?;
            if let Some(old) = draft_uid {
                drop_draft(st, account, old)?;
            }
            Ok(uid)
        })
        .await?;
    Ok(Json(json!({ "uid": uid })))
}

impl From<SubmitError> for ApiError {
    fn from(e: SubmitError) -> Self {
        match e {
            SubmitError::Store(StoreError::Invalid(m)) => ApiError::bad_request(m),
            SubmitError::SendLimit(hit) => {
                let mut m = hit.to_string();
                if let Some(c) = m.get_mut(0..1) {
                    c.make_ascii_uppercase();
                }
                ApiError::new(axum::http::StatusCode::TOO_MANY_REQUESTS, m)
            }
            SubmitError::Store(e) => ApiError::from(e),
            SubmitError::ScanFailed => {
                ApiError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE, e.to_string())
            }
            other => ApiError::bad_request(other.to_string()),
        }
    }
}

// ------------------------------------------------------- sending later

fn held_json(m: &rexmail_store::Scheduled) -> Value {
    json!({
        "id": m.id,
        "subject": m.subject,
        "to": m.rcpts,
        "send_at": m.send_at,
        "status": m.status.as_str(),
        "error": m.error,
        "size": m.size,
        "created_at": m.created_at,
    })
}

/// The signed-in person's mail waiting to be sent, soonest first.
pub async fn scheduled(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .scheduled_for(user.info.id)?
        .iter()
        .map(held_json)
        .collect();
    Ok(Json(json!({ "scheduled": list })))
}

/// A held message as a draft again: the stored message, with a Bcc line
/// for the recipients its To and Cc don't name.
fn as_draft(raw: &[u8], rcpts: &[String]) -> Vec<u8> {
    let shown: Vec<String> = MessageParser::default()
        .parse_headers(raw)
        .map(|m| {
            let r = m.root();
            [r.to(), r.cc()]
                .into_iter()
                .flatten()
                .flat_map(|l| l.mailboxes())
                .filter_map(|a| a.address().map(str::to_lowercase))
                .collect()
        })
        .unwrap_or_default();
    let hidden: Vec<&str> = rcpts
        .iter()
        .filter(|r| !shown.contains(&r.to_lowercase()))
        .map(String::as_str)
        .collect();
    let mut out = Vec::with_capacity(raw.len() + 64);
    if !hidden.is_empty() {
        out.extend_from_slice(format!("Bcc: {}\r\n", hidden.join(", ")).as_bytes());
    }
    out.extend_from_slice(raw);
    out
}

/// Calls off a held message and puts it back in Drafts.
pub async fn cancel_scheduled(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let account = user.info.id;
    let uid = ctx
        .store
        .run(move |st| -> ApiResult<u32> {
            let Some(m) = st.cancel_scheduled(account, id)? else {
                return Err(ApiError::not_found(
                    "no such message waiting, or it is being sent right now",
                ));
            };
            let raw = as_draft(&st.read_blob(&m.blob)?, &m.rcpts);
            let drafts = special_mailbox(st, account, "Drafts")?;
            let blob = st.put_blob(&raw)?;
            Ok(st.append(
                drafts.id,
                &blob,
                raw.len() as u32,
                now(),
                &["\\Draft".to_owned(), "\\Seen".to_owned()],
            )?)
        })
        .await?;
    user.audit(&ctx, "mail.schedule.cancel", &id.to_string());
    Ok(Json(json!({ "draft_uid": uid })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MoveHeld {
    /// The new time, or none to send it now.
    send_at: Option<i64>,
}

/// Moves a held message to another time, or sends it now.
pub async fn move_scheduled(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
    Json(b): Json<MoveHeld>,
) -> ApiResult<Json<Value>> {
    let at = b.send_at.unwrap_or(0);
    if !ctx.store.move_scheduled(user.info.id, id, at)? {
        return Err(ApiError::not_found(
            "no such message waiting, or it is being sent right now",
        ));
    }
    if b.send_at.is_none() {
        ctx.delivery.send_due().await;
    }
    let left = ctx.store.scheduled(user.info.id, id)?;
    Ok(Json(json!({
        "sent": b.send_at.is_none() && left.is_none(),
        "scheduled": left.as_ref().map(held_json),
    })))
}

// ------------------------------------------------------- HTTP send API

/// A message for `POST /api/v1/send`: either its parts, which the server
/// puts together like the webmail does, or a finished message in `raw`
/// with the recipients in `to`, `cc` and `bcc`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSend {
    from: Option<String>,
    #[serde(default)]
    to: Vec<String>,
    #[serde(default)]
    cc: Vec<String>,
    #[serde(default)]
    bcc: Vec<String>,
    #[serde(default)]
    subject: String,
    #[serde(default)]
    text: String,
    html: Option<String>,
    #[serde(default)]
    attachments: Vec<Upload>,
    /// A whole message, in base64.
    raw: Option<String>,
    /// Keeps a copy in the sender's Sent folder.
    #[serde(default)]
    keep_sent: bool,
    /// Hold the message and send it at this Unix time instead of now.
    send_at: Option<i64>,
}

/// Sends mail for scripts and services, with an API key that has the
/// send scope. The key's owner is the sender, as if they sent it from
/// the webmail.
pub async fn api_send(
    State(ctx): State<Arc<WebContext>>,
    KeySender(user): KeySender,
    Json(b): Json<ApiSend>,
) -> ApiResult<(StatusCode, Json<Value>)> {
    let account = user.info.id;
    let (raw, rcpts) = match &b.raw {
        Some(raw) => {
            if b.from.is_some()
                || !b.subject.is_empty()
                || !b.text.is_empty()
                || b.html.is_some()
                || !b.attachments.is_empty()
            {
                return Err(ApiError::bad_request(
                    "send either a raw message or its parts, not both",
                ));
            }
            let data = base64::engine::general_purpose::STANDARD
                .decode(raw.trim())
                .map_err(|_| ApiError::bad_request("raw must be base64"))?;
            let mut rcpts: Vec<String> = Vec::new();
            for (_, a) in parse_list(&b.to)?
                .into_iter()
                .chain(parse_list(&b.cc)?)
                .chain(parse_list(&b.bcc)?)
            {
                if !rcpts.contains(&a) {
                    rcpts.push(a);
                }
            }
            (crate::jmap::submission::strip_bcc(&data), rcpts)
        }
        None => {
            let c = Compose {
                from: b.from.clone(),
                to: b.to.clone(),
                cc: b.cc.clone(),
                bcc: b.bcc.clone(),
                subject: b.subject.clone(),
                text: b.text.clone(),
                html: b.html.clone(),
                attachments: b.attachments,
                in_reply_to: None,
                draft_uid: None,
                forward_from: None,
                send_at: None,
            };
            let built = build(&ctx, &user, &c, None)?;
            (built.raw, built.rcpts)
        }
    };
    if rcpts.is_empty() {
        return Err(ApiError::bad_request("add at least one recipient"));
    }
    let n = rcpts.len();
    if let Some(t) = b.send_at {
        let held = ctx
            .delivery
            .schedule(account, rcpts, raw, "HTTPSA", b.keep_sent, t)
            .await?;
        user.audit(
            &ctx,
            "mail.schedule",
            &format!("{n} recipient(s), to send at {t}"),
        );
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "message_id": held.message_id,
                "scheduled": held.id,
                "send_at": held.send_at,
            })),
        ));
    }
    let res = ctx
        .delivery
        .submit(account, rcpts, raw, "HTTPSA", b.keep_sent)
        .await?;
    user.audit(
        &ctx,
        "mail.send",
        &format!("{n} recipient(s), {} queued", res.queued),
    );
    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "message_id": res.message_id,
            "local": res.local,
            "queued": res.queued,
        })),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn openpgp_mail_is_spotted() {
        let kind = |raw: &str| {
            let p = MessageParser::default().parse(raw.as_bytes()).unwrap();
            let msg = p.root();
            let text = msg.body_text(0).map(|t| t.into_owned());
            openpgp_kind(&msg, text.as_deref())
        };
        let encrypted = "From: a@x.org\r\nContent-Type: multipart/encrypted; \
            protocol=\"application/pgp-encrypted\"; boundary=b\r\n\r\n--b\r\n\
            Content-Type: application/pgp-encrypted\r\n\r\nVersion: 1\r\n--b\r\n\
            Content-Type: application/octet-stream\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\
            x\r\n-----END PGP MESSAGE-----\r\n--b--\r\n";
        assert_eq!(kind(encrypted), Some("encrypted"));
        let signed = "From: a@x.org\r\nContent-Type: multipart/signed; micalg=pgp-sha256; \
            protocol=\"application/pgp-signature\"; boundary=b\r\n\r\n--b\r\n\
            Content-Type: text/plain\r\n\r\nhello\r\n--b\r\n\
            Content-Type: application/pgp-signature\r\n\r\nsig\r\n--b--\r\n";
        assert_eq!(kind(signed), Some("signed"));
        let inline = "From: a@x.org\r\n\r\n-----BEGIN PGP MESSAGE-----\r\nx\r\n";
        assert_eq!(kind(inline), Some("encrypted"));
        assert_eq!(kind("From: a@x.org\r\n\r\nhello\r\n"), None);
        // S/MIME is something else.
        let smime = "From: a@x.org\r\nContent-Type: multipart/signed; \
            protocol=\"application/pkcs7-signature\"; boundary=b\r\n\r\n--b--\r\n";
        assert_eq!(kind(smime), None);
    }

    #[test]
    fn html_is_cleaned_and_remote_images_blocked() {
        let mut inline = HashMap::new();
        inline.insert("logo@x".to_owned(), "data:image/png;base64,AAAA".to_owned());
        let (out, blocked) = clean_html(
            r#"<style>p{color:red}</style><p onclick="x()" style="margin:0">Hi
            <script>alert(1)</script><img src="https://t.example/pixel.gif">
            <img src="cid:LOGO@x"><a href="javascript:alert(1)">bad</a>
            <a href="https://example.com/">ok</a><form action="/x"><input></form>
            <a href="data:text/html,hi">d</a></p>"#,
            inline,
        );
        assert!(!out.contains("script"));
        assert!(!out.contains("onclick"));
        assert!(!out.contains("pixel.gif"));
        assert!(!out.contains("javascript"));
        assert!(!out.contains("<form"));
        assert!(!out.contains("data:text"));
        assert!(out.contains("data:image/png;base64,AAAA"), "{out}");
        assert!(out.contains("<style>p{color:red}</style>"));
        assert!(out.contains("style=\"margin:0\""));
        assert!(out.contains("target=\"_blank\""));
        assert!(out.contains("rel=\"noopener noreferrer nofollow\""));
        assert_eq!(blocked, 1);
    }

    #[test]
    fn summaries_read_people_subject_and_text() {
        let raw =
            b"From: Ana Pop <ana@example.com>\r\nTo: Bob <bob@example.com>, c@example.com\r\n\
Subject: =?UTF-8?Q?Factur=C4=83?=\r\nDate: Sat, 12 Dec 2026 10:00:00 +0000\r\n\
Content-Type: text/html\r\n\r\n<p>Hello&nbsp;<b>there</b></p><style>x{}</style>\r\n";
        let s = summarize(raw);
        assert_eq!(s.subject, "Factură");
        assert_eq!(s.from_name, "Ana Pop");
        assert_eq!(s.from_addr, "ana@example.com");
        assert_eq!(s.recipients, "Bob, c@example.com");
        assert_eq!(s.preview, "Hello there");
        assert_eq!(s.sent_at, Some(1_797_069_600));
        assert!(s.search.contains("factură"));
    }

    #[test]
    fn recipients_parse() {
        assert_eq!(
            parse_recipient("\"Ana Pop\" <Ana@Example.com>").unwrap(),
            ("Ana Pop".into(), "ana@example.com".into())
        );
        assert!(parse_recipient("nope").is_err());
        assert_eq!(parse_list(&["a@x.ro, b@y.ro".into()]).unwrap().len(), 2);
    }
}
