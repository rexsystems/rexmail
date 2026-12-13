//! Email/get, Email/query, Email/parse, Thread/get and SearchSnippet/get.

use super::{
    Call, MAX_OBJECTS_GET, MethodError, MethodResult, email_id, get_ids, get_properties,
    mailbox_id, matches, page, parse_id, thread_id,
};
use crate::mail::{fill_summaries, has_flag, one_line, part_type, plain_text};
use mail_parser::{AddressList, HeaderForm, MessageParser, MessagePart, MessageRef};
use rexmail_store::{ChangeKind, ListedMessage, MessageMeta, Store, time::utc_date};
use serde_json::{Map, Value, json};

pub(crate) const SORT_OPTIONS: &[&str] = &[
    "receivedAt",
    "sentAt",
    "size",
    "from",
    "to",
    "subject",
    "hasKeyword",
];

const DEFAULTS: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

const BODY_DEFAULTS: &[&str] = &[
    "partId",
    "blobId",
    "size",
    "name",
    "type",
    "charset",
    "disposition",
    "cid",
    "language",
    "location",
];

/// Properties that need only the database, not the message itself.
const META_ONLY: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
];

// ---------------------------------------------------------------- keywords

/// IMAP flags as JMAP keywords.
pub(crate) fn keywords(flags: &[String]) -> Map<String, Value> {
    let mut out = Map::new();
    for f in flags {
        let k = match f.to_ascii_lowercase().as_str() {
            "\\seen" => "$seen".to_owned(),
            "\\flagged" => "$flagged".to_owned(),
            "\\answered" => "$answered".to_owned(),
            "\\draft" => "$draft".to_owned(),
            s if s.starts_with('\\') => continue,
            s => s.to_owned(),
        };
        out.insert(k, Value::Bool(true));
    }
    out
}

/// A JMAP keyword as an IMAP flag.
pub(crate) fn flag_of(keyword: &str) -> String {
    match keyword.to_ascii_lowercase().as_str() {
        "$seen" => "\\Seen".into(),
        "$flagged" => "\\Flagged".into(),
        "$answered" => "\\Answered".into(),
        "$draft" => "\\Draft".into(),
        k => k.to_owned(),
    }
}

/// Whether a keyword is allowed: 1 to 255 printable ASCII characters
/// without the ones IMAP gives a meaning to.
pub(crate) fn valid_keyword(k: &str) -> bool {
    !k.is_empty()
        && k.len() <= 255
        && k.bytes()
            .all(|b| b.is_ascii_graphic() && !b"()[]{}%*\"\\".contains(&b))
}

fn has_keyword(flags: &[String], keyword: &str) -> bool {
    has_flag(flags, &flag_of(keyword))
}

// ---------------------------------------------------------------- blobs

/// A blob's bytes and, for one part of a message, its type and name.
pub(crate) type BlobData = (Vec<u8>, Option<(String, Option<String>)>);

/// A blob the signed-in account may use in the current method: its own
/// (messages and uploads), or, in another person's account, a message in
/// a folder that person shares with it. Never the rest of their mail.
pub(crate) fn call_blob(call: &Call<'_>, blob_id: &str) -> MethodResult<Option<BlobData>> {
    let me = call.user.id;
    if let Some(b) = read_blob_of(call.st(), me, me, blob_id)? {
        return Ok(Some(b));
    }
    if call.account() == me {
        return Ok(None);
    }
    read_blob_of(call.st(), me, call.account(), blob_id)
}

/// Reads a blob of `owner`'s that the signed-in `account` may see (its
/// own, or a message in a folder `owner` shares with it): a whole message
/// (`<hash>`) or one part of it, decoded (`<hash>_<part>`). Gives the
/// bytes and, for a part, its type and name.
pub(crate) fn read_blob_of(
    st: &Store,
    account: i64,
    owner: i64,
    blob_id: &str,
) -> MethodResult<Option<BlobData>> {
    let (hash, part) = match blob_id.split_once('_') {
        Some((h, p)) => (h, Some(p)),
        None => (blob_id, None),
    };
    if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(None);
    }
    let allowed = if owner == account {
        st.account_has_blob(account, hash)?
    } else {
        st.shared_blob(account, owner, hash)?
    };
    if !allowed {
        return Ok(None);
    }
    let raw = match st.read_blob(hash) {
        Ok(r) => r,
        Err(rexmail_store::StoreError::Io(_)) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let Some(part) = part else {
        return Ok(Some((raw, None)));
    };
    let Ok(n) = part.parse::<u32>() else {
        return Ok(None);
    };
    let Some(parsed) = MessageParser::default().parse(&raw) else {
        return Ok(None);
    };
    let Some(p) = parsed.part(n) else {
        return Ok(None);
    };
    if p.is_multipart() {
        return Ok(None);
    }
    let info = (part_type(&p), p.attachment_name().map(str::to_owned));
    Ok(Some((p.decoded().into_owned(), Some(info))))
}

// ---------------------------------------------------------------- rendering

/// What the client asked to see of bodies.
pub(crate) struct BodyOptions {
    pub props: Vec<String>,
    pub text_values: bool,
    pub html_values: bool,
    pub all_values: bool,
    pub max_bytes: usize,
}

impl BodyOptions {
    pub fn from_args(args: &Map<String, Value>) -> MethodResult<Self> {
        let flag = |k: &str| args.get(k).and_then(Value::as_bool).unwrap_or(false);
        let props = match args.get("bodyProperties") {
            None | Some(Value::Null) => BODY_DEFAULTS.iter().map(|s| (*s).to_owned()).collect(),
            Some(Value::Array(a)) => a
                .iter()
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| MethodError::invalid("bodyProperties must be strings"))
                })
                .collect::<MethodResult<_>>()?,
            _ => return Err(MethodError::invalid("bodyProperties must be a list")),
        };
        Ok(BodyOptions {
            props,
            text_values: flag("fetchTextBodyValues"),
            html_values: flag("fetchHTMLBodyValues"),
            all_values: flag("fetchAllBodyValues"),
            max_bytes: args
                .get("maxBodyValueBytes")
                .and_then(Value::as_u64)
                .unwrap_or(0) as usize,
        })
    }
}

fn addresses(list: Option<AddressList<'_>>) -> Value {
    match list {
        None => Value::Null,
        Some(l) => Value::Array(
            l.mailboxes()
                .map(|m| {
                    json!({
                        "name": m.name().filter(|n| !n.is_empty()),
                        "email": m.address().unwrap_or_default(),
                    })
                })
                .collect(),
        ),
    }
}

fn text_list(list: Option<mail_parser::TextList<'_>>) -> Value {
    match list {
        Some(l) if !l.is_empty() => Value::Array(
            l.iter()
                .map(|s| Value::String(s.trim_matches(['<', '>']).to_owned()))
                .collect(),
        ),
        _ => Value::Null,
    }
}

fn header_list(headers: mail_parser::Headers<'_>) -> Value {
    Value::Array(
        headers
            .iter()
            .map(|h| {
                json!({
                    "name": h.raw_name(),
                    "value": String::from_utf8_lossy(h.raw_value()),
                })
            })
            .collect(),
    )
}

/// `header:Name[:asForm][:all]` for one part's headers.
fn header_property(headers: mail_parser::Headers<'_>, prop: &str) -> MethodResult<Value> {
    let mut parts = prop.split_once(':').map_or("", |x| x.1).split(':');
    let name = parts.next().unwrap_or("");
    let mut form = "asRaw";
    let mut all = false;
    for p in parts {
        match p {
            "all" => all = true,
            f if f.starts_with("as") => form = f,
            _ => return Err(MethodError::invalid(format!("unknown property {prop}"))),
        }
    }
    if name.is_empty() {
        return Err(MethodError::invalid(format!("unknown property {prop}")));
    }
    let one = |h: mail_parser::Header<'_>| -> MethodResult<Value> {
        Ok(match form {
            "asRaw" => json!(String::from_utf8_lossy(h.raw_value())),
            "asText" => json!(h.parse_as(HeaderForm::Text).value().as_text()),
            "asAddresses" => addresses(h.parse_as(HeaderForm::Addresses).value().as_address()),
            "asMessageIds" => text_list(h.parse_as(HeaderForm::MessageIds).value().as_text_list()),
            "asDate" => json!(
                h.parse_as(HeaderForm::Date)
                    .value()
                    .as_datetime()
                    .map(|d| utc_date(d.to_timestamp()))
            ),
            "asURLs" => {
                let raw = String::from_utf8_lossy(h.raw_value()).to_string();
                let urls: Vec<&str> = raw
                    .split(',')
                    .filter_map(|u| {
                        let u = u.trim();
                        u.strip_prefix('<')?.strip_suffix('>')
                    })
                    .collect();
                if urls.is_empty() {
                    Value::Null
                } else {
                    json!(urls)
                }
            }
            other => {
                return Err(MethodError::invalid(format!("unknown header form {other}")));
            }
        })
    };
    let found: Vec<mail_parser::Header<'_>> = headers
        .iter()
        .filter(|h| h.raw_name().eq_ignore_ascii_case(name))
        .collect();
    if all {
        Ok(Value::Array(
            found.into_iter().map(one).collect::<MethodResult<_>>()?,
        ))
    } else {
        match found.into_iter().last() {
            Some(h) => one(h),
            None => Ok(Value::Null),
        }
    }
}

fn charset(p: &MessagePart<'_>) -> Value {
    let ct = p.content_type();
    match ct.as_ref().and_then(|c| c.attribute("charset")) {
        Some(c) => json!(c),
        None if p.is_text() => json!("us-ascii"),
        None => Value::Null,
    }
}

fn body_part(p: &MessagePart<'_>, blob: &str, opts: &BodyOptions) -> MethodResult<Value> {
    let mut o = Map::new();
    let multipart = p.is_multipart();
    for prop in &opts.props {
        let v = match prop.as_str() {
            "partId" => {
                if multipart {
                    Value::Null
                } else {
                    json!(p.id().to_string())
                }
            }
            "blobId" => {
                if multipart {
                    Value::Null
                } else {
                    json!(format!("{blob}_{}", p.id()))
                }
            }
            "size" => json!(if multipart { 0 } else { p.decoded_len() }),
            "name" => json!(p.attachment_name()),
            "type" => json!(part_type(p)),
            "charset" => charset(p),
            "disposition" => json!(
                p.content_disposition()
                    .map(|d| d.ctype().to_ascii_lowercase())
            ),
            "cid" => json!(p.content_id().map(|c| c.trim_matches(['<', '>']))),
            "language" => match p.content_language() {
                Some(l) if !l.is_empty() => json!(l.iter().collect::<Vec<_>>()),
                _ => Value::Null,
            },
            "location" => json!(p.content_location()),
            "headers" => header_list(p.headers()),
            "subParts" => {
                if multipart {
                    Value::Array(
                        p.children()
                            .map(|c| body_part(&c, blob, opts))
                            .collect::<MethodResult<_>>()?,
                    )
                } else {
                    Value::Null
                }
            }
            h if h.starts_with("header:") => header_property(p.headers(), h)?,
            other => {
                return Err(MethodError::invalid(format!(
                    "unknown body property {other}"
                )));
            }
        };
        o.insert(prop.clone(), v);
    }
    Ok(Value::Object(o))
}

fn body_value(p: &MessagePart<'_>, max: usize) -> Value {
    let (text, problem) = match p.text_checked() {
        Some((t, problems)) => (t.into_owned(), !problems.is_empty()),
        None => (String::from_utf8_lossy(&p.decoded()).into_owned(), true),
    };
    let truncated = max > 0 && text.len() > max;
    let text = if truncated {
        crate::mail::clip(&text, max).to_owned()
    } else {
        text
    };
    json!({ "value": text, "isEncodingProblem": problem, "isTruncated": truncated })
}

/// One email as JSON. `meta` is None for Email/parse.
pub(crate) fn render(
    meta: Option<&MessageMeta>,
    blob: &str,
    size: usize,
    raw: Option<&[u8]>,
    props: &[String],
    opts: &BodyOptions,
) -> MethodResult<Value> {
    let parsed = raw.and_then(|r| MessageParser::default().parse(r));
    let msg: Option<MessageRef<'_>> = parsed.as_ref().map(|p| p.root());
    let mut o = Map::new();
    for prop in props {
        let v = match prop.as_str() {
            "id" => json!(meta.map(|m| email_id(m.id))),
            "blobId" => json!(blob),
            "threadId" => json!(meta.map(|m| thread_id(m.id))),
            "mailboxIds" => match meta {
                Some(m) => json!({ mailbox_id(m.mailbox_id): true }),
                None => Value::Null,
            },
            "keywords" => match meta {
                Some(m) => Value::Object(keywords(&m.flags)),
                None => Value::Null,
            },
            "size" => json!(size),
            "receivedAt" => json!(meta.map(|m| utc_date(m.internal_date))),
            _ if msg.is_none() => match prop.as_str() {
                "bodyValues" => json!({}),
                "textBody" | "htmlBody" | "attachments" | "headers" => json!([]),
                "hasAttachment" => json!(false),
                "preview" => json!(""),
                _ => Value::Null,
            },
            other => {
                let msg = msg.as_ref().expect("checked above");
                match other {
                    "headers" => header_list(msg.headers()),
                    "messageId" => match msg.message_id() {
                        Some(id) => json!([id.trim_matches(['<', '>'])]),
                        None => Value::Null,
                    },
                    "inReplyTo" => text_list(msg.in_reply_to()),
                    "references" => text_list(msg.references()),
                    "sender" => addresses(msg.sender()),
                    "from" => addresses(msg.from()),
                    "to" => addresses(msg.to()),
                    "cc" => addresses(msg.cc()),
                    "bcc" => addresses(msg.bcc()),
                    "replyTo" => addresses(msg.reply_to()),
                    "subject" => json!(msg.subject()),
                    "sentAt" => json!(msg.date().map(|d| utc_date(d.to_timestamp()))),
                    "hasAttachment" => json!(msg.attachments().any(|p| !p.is_inline())),
                    "preview" => json!(one_line(&plain_text(msg), 256)),
                    "bodyStructure" => body_part(&msg.root_part(), blob, opts)?,
                    "textBody" => Value::Array(
                        msg.text_body()
                            .map(|p| body_part(&p, blob, opts))
                            .collect::<MethodResult<_>>()?,
                    ),
                    "htmlBody" => Value::Array(
                        msg.html_body()
                            .map(|p| body_part(&p, blob, opts))
                            .collect::<MethodResult<_>>()?,
                    ),
                    "attachments" => Value::Array(
                        msg.attachments()
                            .map(|p| body_part(&p, blob, opts))
                            .collect::<MethodResult<_>>()?,
                    ),
                    "bodyValues" => {
                        let mut values = Map::new();
                        let mut add = |p: MessagePart<'_>| {
                            if p.is_text() {
                                values.insert(p.id().to_string(), body_value(&p, opts.max_bytes));
                            }
                        };
                        if opts.all_values {
                            msg.parts().filter(|p| p.is_text()).for_each(&mut add);
                        } else {
                            if opts.text_values {
                                msg.text_body().for_each(&mut add);
                            }
                            if opts.html_values {
                                msg.html_body().for_each(&mut add);
                            }
                        }
                        Value::Object(values)
                    }
                    h if h.starts_with("header:") => header_property(msg.headers(), h)?,
                    unknown => {
                        return Err(MethodError::invalid(format!("unknown property {unknown}")));
                    }
                }
            }
        };
        o.insert(prop.clone(), v);
    }
    Ok(Value::Object(o))
}

pub(crate) fn get(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let props = get_properties(args, DEFAULTS)?;
    let opts = BodyOptions::from_args(args)?;
    let state = call.state(ChangeKind::Email)?;
    let ids = match get_ids(call, args)? {
        Some(ids) => ids,
        None => {
            // "All" is capped at the most a get may return.
            let all = call.st().account_messages(call.account(), None, false)?;
            all.iter()
                .filter(|m| call.may(m.meta.mailbox_id, 'r'))
                .take(MAX_OBJECTS_GET)
                .map(|m| email_id(m.meta.id))
                .collect()
        }
    };
    let need_body = props.iter().any(|p| !META_ONLY.contains(&p.as_str()));
    let mut list = Vec::with_capacity(ids.len());
    let mut not_found = Vec::new();
    for id in ids {
        let meta = match parse_id(&id, 'e') {
            Some(n) => call.message(n)?,
            None => None,
        };
        let Some(meta) = meta else {
            not_found.push(id);
            continue;
        };
        let raw = if need_body {
            match call.st().read_blob(&meta.blob) {
                Ok(r) => Some(r),
                Err(e) => {
                    tracing::warn!("jmap: cannot read message {}: {e}", meta.blob);
                    None
                }
            }
        } else {
            None
        };
        list.push(render(
            Some(&meta),
            &meta.blob,
            meta.size as usize,
            raw.as_deref(),
            &props,
            &opts,
        )?);
    }
    Ok(json!({
        "accountId": call.account_id(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) fn parse(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let blob_ids: Vec<String> = args
        .get("blobIds")
        .and_then(Value::as_array)
        .ok_or_else(|| MethodError::invalid("blobIds is needed"))?
        .iter()
        .filter_map(|v| v.as_str().map(str::to_owned))
        .collect();
    if blob_ids.len() > MAX_OBJECTS_GET {
        return Err(MethodError::new("requestTooLarge", "too many blobs"));
    }
    let defaults: Vec<&str> = DEFAULTS
        .iter()
        .copied()
        .filter(|p| {
            !matches!(
                *p,
                "id" | "threadId" | "mailboxIds" | "keywords" | "receivedAt"
            )
        })
        .collect();
    let mut props = get_properties(args, &defaults)?;
    if args.get("properties").is_none_or(Value::is_null) {
        props.retain(|p| p != "id");
    }
    let opts = BodyOptions::from_args(args)?;
    let mut parsed = Map::new();
    let mut not_parsable = Vec::new();
    let mut not_found = Vec::new();
    for b in blob_ids {
        match call_blob(call, &b)? {
            None => not_found.push(b),
            Some((raw, info)) => {
                let is_message = info
                    .as_ref()
                    .is_none_or(|(t, _)| t == "message/rfc822" || t == "message/global");
                if !is_message || MessageParser::default().parse(&raw).is_none() {
                    not_parsable.push(b);
                    continue;
                }
                let v = render(None, &b, raw.len(), Some(&raw), &props, &opts)?;
                parsed.insert(b, v);
            }
        }
    }
    Ok(json!({
        "accountId": call.account_id(),
        "parsed": parsed,
        "notParsable": not_parsable,
        "notFound": not_found,
    }))
}

// ---------------------------------------------------------------- query

/// Lowercased words of a search.
fn words(v: &Value) -> MethodResult<Vec<String>> {
    let s = v
        .as_str()
        .ok_or_else(|| MethodError::new("unsupportedFilter", "search terms must be text"))?;
    Ok(s.to_lowercase()
        .split_whitespace()
        .take(16)
        .map(str::to_owned)
        .collect())
}

fn contains_all(hay: &str, words: &[String]) -> bool {
    let hay = hay.to_lowercase();
    words.iter().all(|w| hay.contains(w.as_str()))
}

fn date_arg(v: &Value) -> MethodResult<i64> {
    v.as_str()
        .and_then(rexmail_store::time::parse_utc_date)
        .ok_or_else(|| MethodError::new("unsupportedFilter", "dates must be UTC dates"))
}

/// Whether a filter needs the search text of each message.
fn needs_search(v: &Value) -> bool {
    match v {
        Value::Object(o) => o.iter().any(|(k, v)| {
            matches!(k.as_str(), "text" | "body" | "to" | "cc" | "bcc") || needs_search(v)
        }),
        Value::Array(a) => a.iter().any(needs_search),
        _ => false,
    }
}

/// A folder the whole filter is limited to, so only it is read.
fn only_mailbox(call: &Call<'_>, filter: Option<&Value>) -> Option<i64> {
    let f = filter?.as_object()?;
    let pick = |o: &Map<String, Value>| {
        o.get("inMailbox")
            .and_then(Value::as_str)
            .and_then(|s| call.resolve(s))
            .and_then(|s| parse_id(s, 'm'))
    };
    if let Some(m) = pick(f) {
        return Some(m);
    }
    if f.get("operator").and_then(Value::as_str) == Some("AND") {
        return f
            .get("conditions")?
            .as_array()?
            .iter()
            .filter_map(Value::as_object)
            .find_map(pick);
    }
    None
}

fn condition(call: &Call<'_>, c: &Map<String, Value>, m: &ListedMessage) -> MethodResult<bool> {
    let s = &m.summary;
    let flags = &m.meta.flags;
    for (k, v) in c {
        let ok = match k.as_str() {
            "inMailbox" => {
                v.as_str()
                    .and_then(|x| call.resolve(x))
                    .and_then(|x| parse_id(x, 'm'))
                    == Some(m.meta.mailbox_id)
            }
            "inMailboxOtherThan" => {
                let list = v.as_array().ok_or_else(|| {
                    MethodError::new("unsupportedFilter", "inMailboxOtherThan takes a list")
                })?;
                !list.iter().any(|x| {
                    x.as_str()
                        .and_then(|x| call.resolve(x))
                        .and_then(|x| parse_id(x, 'm'))
                        == Some(m.meta.mailbox_id)
                })
            }
            "before" => m.meta.internal_date < date_arg(v)?,
            "after" => m.meta.internal_date >= date_arg(v)?,
            "minSize" => m.meta.size as u64 >= v.as_u64().unwrap_or(0),
            "maxSize" => (m.meta.size as u64) < v.as_u64().unwrap_or(u64::MAX),
            "hasKeyword" | "allInThreadHaveKeyword" | "someInThreadHaveKeyword" => {
                v.as_str().is_some_and(|k| has_keyword(flags, k))
            }
            "notKeyword" | "noneInThreadHaveKeyword" => {
                v.as_str().is_some_and(|k| !has_keyword(flags, k))
            }
            "hasAttachment" => v.as_bool() == Some(s.attachments > 0),
            "text" => {
                let w = words(v)?;
                contains_all(
                    &format!("{} {} {} {}", s.subject, s.from_name, s.from_addr, s.search),
                    &w,
                )
            }
            "from" => contains_all(&format!("{} {}", s.from_name, s.from_addr), &words(v)?),
            "to" | "cc" | "bcc" => {
                contains_all(&format!("{} {}", s.recipients, s.search), &words(v)?)
            }
            "subject" => contains_all(&s.subject, &words(v)?),
            "body" => contains_all(&s.search, &words(v)?),
            other => {
                return Err(MethodError::new(
                    "unsupportedFilter",
                    format!("can't filter messages by {other}"),
                ));
            }
        };
        if !ok {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(crate) fn query(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let filter = args.get("filter").filter(|v| !v.is_null());
    let only = only_mailbox(call, filter);
    let st = call.st();
    match only {
        Some(m) => {
            if !st
                .mailbox_by_id(m)?
                .is_some_and(|b| b.account_id == call.account() && call.may(b.id, 'r'))
            {
                // A folder that isn't there matches nothing.
                return finish_query(call, args, Vec::new());
            }
            fill_summaries(st, m).map_err(|e| MethodError::server(e.message))?;
        }
        None => {
            for b in st.mailboxes(call.account())? {
                if !call.may(b.id, 'r') {
                    continue;
                }
                fill_summaries(st, b.id).map_err(|e| MethodError::server(e.message))?;
            }
        }
    }
    let search = filter.is_some_and(needs_search);
    let all = st.account_messages(call.account(), only, search)?;
    let mut kept = Vec::with_capacity(all.len());
    for m in all {
        if !call.may(m.meta.mailbox_id, 'r') {
            continue;
        }
        let ok = match filter {
            Some(f) => matches(f, &m, &|c, m| condition(call, c, m))?,
            None => true,
        };
        if ok {
            kept.push(m);
        }
    }
    let mut sorts: Vec<(String, bool, Option<String>)> = Vec::new();
    if let Some(list) = args.get("sort").filter(|v| !v.is_null()) {
        for s in list
            .as_array()
            .ok_or_else(|| MethodError::invalid("sort must be a list"))?
        {
            let prop = s.get("property").and_then(Value::as_str).unwrap_or("");
            if !SORT_OPTIONS.contains(&prop) {
                return Err(MethodError::new(
                    "unsupportedSort",
                    format!("can't sort by {prop}"),
                ));
            }
            let asc = s
                .get("isAscending")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            let kw = s.get("keyword").and_then(Value::as_str).map(str::to_owned);
            if prop == "hasKeyword" && kw.is_none() {
                return Err(MethodError::invalid("hasKeyword sorting needs a keyword"));
            }
            sorts.push((prop.to_owned(), asc, kw));
        }
    }
    if sorts.is_empty() {
        sorts.push(("receivedAt".into(), false, None));
    }
    kept.sort_by(|a, b| {
        for (p, asc, kw) in &sorts {
            let o = match p.as_str() {
                "receivedAt" => a.meta.internal_date.cmp(&b.meta.internal_date),
                "sentAt" => a
                    .summary
                    .sent_at
                    .unwrap_or(a.meta.internal_date)
                    .cmp(&b.summary.sent_at.unwrap_or(b.meta.internal_date)),
                "size" => a.meta.size.cmp(&b.meta.size),
                "from" => sort_key(&a.summary.from_name, &a.summary.from_addr)
                    .cmp(&sort_key(&b.summary.from_name, &b.summary.from_addr)),
                "to" => a
                    .summary
                    .recipients
                    .to_lowercase()
                    .cmp(&b.summary.recipients.to_lowercase()),
                "subject" => subject_key(&a.summary.subject).cmp(&subject_key(&b.summary.subject)),
                "hasKeyword" => {
                    let k = kw.as_deref().unwrap_or("");
                    has_keyword(&a.meta.flags, k).cmp(&has_keyword(&b.meta.flags, k))
                }
                _ => std::cmp::Ordering::Equal,
            };
            let o = if *asc { o } else { o.reverse() };
            if o.is_ne() {
                return o;
            }
        }
        b.meta.id.cmp(&a.meta.id)
    });
    finish_query(call, args, kept)
}

fn finish_query(
    call: &Call<'_>,
    args: &Map<String, Value>,
    kept: Vec<ListedMessage>,
) -> MethodResult {
    let ids: Vec<String> = kept.iter().map(|m| email_id(m.meta.id)).collect();
    let (position, ids_page) = page(&ids, args)?;
    let mut out = json!({
        "accountId": call.account_id(),
        "queryState": call.state(ChangeKind::Email)?,
        "canCalculateChanges": false,
        "collapseThreads": false,
        "position": position,
        "ids": ids_page,
    });
    if args.get("calculateTotal").and_then(Value::as_bool) == Some(true) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

fn sort_key(name: &str, addr: &str) -> String {
    if name.is_empty() { addr } else { name }.to_lowercase()
}

/// The subject without reply and forward prefixes, for sorting.
fn subject_key(s: &str) -> String {
    let mut s = s.trim();
    loop {
        let lower = s.to_ascii_lowercase();
        let cut = ["re:", "fw:", "fwd:", "aw:", "sv:", "vs:"]
            .iter()
            .find(|p| lower.starts_with(*p))
            .map(|p| p.len());
        match cut {
            Some(n) => s = s[n..].trim_start(),
            None => break,
        }
    }
    s.to_lowercase()
}

// ---------------------------------------------------------------- threads

pub(crate) fn thread_get(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let state = call.state(ChangeKind::Email)?;
    let ids = get_ids(call, args)?.unwrap_or_default();
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let found = match parse_id(&id, 'T') {
            Some(n) => call.message(n)?,
            None => None,
        };
        match found {
            Some(m) => list.push(json!({ "id": id, "emailIds": [email_id(m.id)] })),
            None => not_found.push(id),
        }
    }
    Ok(json!({
        "accountId": call.account_id(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

// ---------------------------------------------------------------- snippets

/// Search words of a filter that show in the text: text, subject, body.
fn snippet_words(v: &Value, out: &mut Vec<String>) {
    match v {
        Value::Object(o) => {
            for (k, v) in o {
                match k.as_str() {
                    "text" | "subject" | "body" => {
                        if let Ok(w) = words(v) {
                            out.extend(w);
                        }
                    }
                    "conditions" => snippet_words(v, out),
                    _ => {}
                }
            }
        }
        Value::Array(a) => a.iter().for_each(|x| snippet_words(x, out)),
        _ => {}
    }
}

fn escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The text with each word marked, or None if no word is in it.
fn mark(text: &str, words: &[String]) -> Option<String> {
    let lower = text.to_lowercase();
    // Lowercasing can change byte lengths; only mark when it didn't.
    if lower.len() != text.len() {
        return words
            .iter()
            .any(|w| lower.contains(w.as_str()))
            .then(|| escape(text));
    }
    let mut hits: Vec<(usize, usize)> = Vec::new();
    for w in words.iter().filter(|w| !w.is_empty()) {
        let mut from = 0;
        while let Some(i) = lower[from..].find(w.as_str()) {
            let s = from + i;
            hits.push((s, s + w.len()));
            from = s + w.len();
        }
    }
    if hits.is_empty() {
        return None;
    }
    hits.sort();
    let mut out = String::new();
    let mut at = 0;
    for (s, e) in hits {
        if s < at || !text.is_char_boundary(s) || !text.is_char_boundary(e) {
            continue;
        }
        out.push_str(&escape(&text[at..s]));
        out.push_str("<mark>");
        out.push_str(&escape(&text[s..e]));
        out.push_str("</mark>");
        at = e;
    }
    out.push_str(&escape(&text[at..]));
    Some(out)
}

/// Up to about 200 characters of text around the first word found.
fn excerpt(text: &str, words: &[String]) -> Option<String> {
    let flat = one_line(text, 20_000);
    let lower = flat.to_lowercase();
    if lower.len() != flat.len() {
        return mark(&one_line(&flat, 200), words);
    }
    let first = words.iter().filter_map(|w| lower.find(w.as_str())).min()?;
    let mut start = first.saturating_sub(60);
    while !flat.is_char_boundary(start) {
        start -= 1;
    }
    let mut end = (start + 200).min(flat.len());
    while !flat.is_char_boundary(end) {
        end -= 1;
    }
    let mut out = mark(&flat[start..end], words)?;
    if start > 0 {
        out.insert_str(0, "… ");
    }
    if end < flat.len() {
        out.push_str(" …");
    }
    Some(out)
}

pub(crate) fn snippets(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let ids: Vec<String> = args
        .get("emailIds")
        .and_then(Value::as_array)
        .ok_or_else(|| MethodError::invalid("emailIds is needed"))?
        .iter()
        .filter_map(|v| v.as_str().map(|s| call.resolve(s).unwrap_or(s).to_owned()))
        .collect();
    if ids.len() > MAX_OBJECTS_GET {
        return Err(MethodError::new("requestTooLarge", "too many ids"));
    }
    let mut w = Vec::new();
    if let Some(f) = args.get("filter") {
        snippet_words(f, &mut w);
    }
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let meta = match parse_id(&id, 'e') {
            Some(n) => call.message(n)?,
            None => None,
        };
        let Some(meta) = meta else {
            not_found.push(id);
            continue;
        };
        let raw = call.st().read_blob(&meta.blob).unwrap_or_default();
        let parsed = MessageParser::default().parse(&raw);
        let (subject, text) = match parsed.as_ref().map(|p| p.root()) {
            Some(m) => (m.subject().unwrap_or_default().to_owned(), plain_text(&m)),
            None => (String::new(), String::new()),
        };
        list.push(json!({
            "emailId": id,
            "subject": mark(&subject, &w),
            "preview": excerpt(&text, &w),
        }));
    }
    Ok(json!({
        "accountId": call.account_id(),
        "list": list,
        "notFound": if not_found.is_empty() { Value::Null } else { json!(not_found) },
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keywords_map_both_ways() {
        let k = keywords(&["\\Seen".into(), "\\Deleted".into(), "$Forwarded".into()]);
        assert_eq!(
            Value::Object(k),
            json!({ "$seen": true, "$forwarded": true })
        );
        assert_eq!(flag_of("$flagged"), "\\Flagged");
        assert!(valid_keyword("$junk"));
        assert!(!valid_keyword("a b"));
        assert!(!valid_keyword("\\Seen"));
    }

    #[test]
    fn snippets_mark_words() {
        let w = vec!["factur".to_owned()];
        assert_eq!(
            mark("Factura <iunie>", &w).as_deref(),
            Some("<mark>Factur</mark>a &lt;iunie&gt;")
        );
        assert_eq!(mark("nimic", &w), None);
        let long = format!("{} factura aici {}", "a ".repeat(100), "b ".repeat(100));
        let e = excerpt(&long, &w).unwrap();
        assert!(e.starts_with("… ") && e.ends_with(" …") && e.contains("<mark>factur</mark>"));
    }

    #[test]
    fn subjects_sort_without_prefixes() {
        assert_eq!(subject_key("Re: Fwd: RE: Hello"), "hello");
    }
}
