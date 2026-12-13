//! Email/set and Email/import: drafts, flags, moves and deletes.

use super::email::{flag_of, read_blob, valid_keyword};
use super::{
    Call, MethodError, MethodResult, SetResult, check_state, email_id, parse_id, set_args,
    set_error, thread_id,
};
use mail_parser::MessageParser;
use rexmail_store::{ChangeKind, MessageMeta, normalize_address, now, time::parse_utc_date};
use serde_json::{Map, Value, json};

/// IMAP flags with no JMAP keyword, kept whatever keywords are set.
fn kept_flags(flags: &[String]) -> Vec<String> {
    flags
        .iter()
        .filter(|f| {
            let l = f.to_ascii_lowercase();
            l == "\\deleted" || l == "\\recent"
        })
        .cloned()
        .collect()
}

/// A keywords object as IMAP flags.
fn flags_of_keywords(v: &Value) -> Result<Vec<String>, Value> {
    let o = v
        .as_object()
        .ok_or_else(|| invalid_props(&["keywords"], "keywords must be an object"))?;
    let mut out = Vec::new();
    for (k, on) in o {
        if on != &Value::Bool(true) || !valid_keyword(k) {
            return Err(invalid_props(&["keywords"], "a keyword is not valid"));
        }
        let f = flag_of(k);
        if !out.iter().any(|x: &String| x.eq_ignore_ascii_case(&f)) {
            out.push(f);
        }
    }
    Ok(out)
}

fn invalid_props(props: &[&str], description: &str) -> Value {
    json!({
        "type": "invalidProperties",
        "properties": props,
        "description": description,
    })
}

/// A folder id the client gave, resolved and checked against the account:
/// in a folder someone shares, mail can only be added with the `i` right.
fn own_mailbox(call: &Call<'_>, id: &str) -> MethodResult<Option<i64>> {
    let Some(n) = call.resolve(id).and_then(|s| parse_id(s, 'm')) else {
        return Ok(None);
    };
    Ok(call
        .st()
        .mailbox_by_id(n)?
        .filter(|m| m.account_id == call.account() && call.may(m.id, 'l'))
        .map(|m| m.id))
}

fn forbidden() -> Value {
    set_error("forbidden", "the folder's owner doesn't allow that")
}

/// Whether the signed-in account may change `old` flags to `new` in a
/// folder: `s` for the seen flag, `t` for deleted, `w` for the rest.
fn may_set_flags(call: &Call<'_>, mailbox: i64, old: &[String], new: &[String]) -> bool {
    let has = |l: &[String], f: &str| l.iter().any(|x| x.eq_ignore_ascii_case(f));
    let mut changed: Vec<&String> = old.iter().filter(|f| !has(new, f)).collect();
    changed.extend(new.iter().filter(|f| !has(old, f)));
    changed.iter().all(|f| {
        let right = if f.eq_ignore_ascii_case("\\Seen") {
            's'
        } else if f.eq_ignore_ascii_case("\\Deleted") {
            't'
        } else {
            'w'
        };
        call.may(mailbox, right)
    })
}

/// The one folder a `mailboxIds` object names.
fn one_mailbox(call: &Call<'_>, v: &Value) -> MethodResult<Result<i64, Value>> {
    let Some(o) = v.as_object() else {
        return Ok(Err(invalid_props(
            &["mailboxIds"],
            "mailboxIds must be an object",
        )));
    };
    let ids: Vec<&String> = o
        .iter()
        .filter(|(_, on)| **on == Value::Bool(true))
        .map(|(k, _)| k)
        .collect();
    if ids.len() != o.len() || ids.len() != 1 {
        return Ok(Err(invalid_props(
            &["mailboxIds"],
            "a message is in exactly one folder on this server",
        )));
    }
    match own_mailbox(call, ids[0])? {
        Some(m) => Ok(Ok(m)),
        None => Ok(Err(invalid_props(
            &["mailboxIds"],
            "that folder doesn't exist",
        ))),
    }
}

fn email_by_id(call: &Call<'_>, id: &str) -> MethodResult<Option<MessageMeta>> {
    match parse_id(id, 'e') {
        Some(n) => Ok(call.message(n)?),
        None => Ok(None),
    }
}

pub(crate) fn set(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let old = call.state(ChangeKind::Email)?;
    check_state(args, &old)?;
    let sa = set_args(call, args)?;
    let mut res = SetResult::default();
    for (cid, obj) in sa.create {
        // New mail goes in through the owner's own account.
        if call.shared.is_some() {
            res.not_created.insert(cid, forbidden());
            continue;
        }
        match create(call, &obj)? {
            Ok(created) => {
                if let Some(id) = created.get("id").and_then(Value::as_str) {
                    call.created.insert(cid.clone(), id.to_owned());
                }
                res.created.insert(cid, created);
            }
            Err(e) => {
                res.not_created.insert(cid, e);
            }
        }
    }
    for (id, patch) in sa.update {
        match update(call, &id, &patch)? {
            Ok(()) => {
                res.updated.insert(id, Value::Null);
            }
            Err(e) => {
                res.not_updated.insert(id, e);
            }
        }
    }
    for id in sa.destroy {
        match email_by_id(call, &id)? {
            None => {
                res.not_destroyed
                    .insert(id, set_error("notFound", "no such message"));
            }
            Some(m) if !(call.may(m.mailbox_id, 't') && call.may(m.mailbox_id, 'e')) => {
                res.not_destroyed.insert(id, forbidden());
            }
            Some(m) => {
                let mut flags = m.flags.clone();
                if !flags.iter().any(|f| f.eq_ignore_ascii_case("\\Deleted")) {
                    flags.push("\\Deleted".into());
                }
                call.st().set_flags(m.mailbox_id, m.uid, &flags)?;
                call.st().expunge(m.mailbox_id, Some(&[m.uid]))?;
                res.destroyed.push(id);
            }
        }
    }
    let new = call.state(ChangeKind::Email)?;
    Ok(res.into_json(call.account_id(), old, new))
}

fn update(
    call: &Call<'_>,
    id: &str,
    patch: &Map<String, Value>,
) -> MethodResult<Result<(), Value>> {
    let Some(m) = email_by_id(call, id)? else {
        return Ok(Err(set_error("notFound", "no such message")));
    };
    let mut flags = m.flags.clone();
    let mut keywords_changed = false;
    let mut target: Option<i64> = None;
    let mut boxes: Option<Vec<String>> = None;
    for (k, v) in patch {
        if k == "keywords" {
            let set = match flags_of_keywords(v) {
                Ok(f) => f,
                Err(e) => return Ok(Err(e)),
            };
            flags = kept_flags(&flags);
            flags.extend(set);
            keywords_changed = true;
        } else if let Some(kw) = k.strip_prefix("keywords/") {
            if !valid_keyword(kw) {
                return Ok(Err(invalid_props(&[k], "that keyword is not valid")));
            }
            let f = flag_of(kw);
            flags.retain(|x| !x.eq_ignore_ascii_case(&f));
            match v {
                Value::Bool(true) => flags.push(f),
                Value::Null => {}
                _ => return Ok(Err(invalid_props(&[k], "use true or null"))),
            }
            keywords_changed = true;
        } else if k == "mailboxIds" {
            match one_mailbox(call, v)? {
                Ok(mb) => target = Some(mb),
                Err(e) => return Ok(Err(e)),
            }
        } else if let Some(mb) = k.strip_prefix("mailboxIds/") {
            let list = boxes.get_or_insert_with(|| vec![super::mailbox_id(m.mailbox_id)]);
            let mb = call.resolve(mb).unwrap_or(mb).to_owned();
            list.retain(|x| x != &mb);
            match v {
                Value::Bool(true) => list.push(mb),
                Value::Null => {}
                _ => return Ok(Err(invalid_props(&[k], "use true or null"))),
            }
        } else {
            return Ok(Err(invalid_props(
                &[k],
                "only keywords and mailboxIds can change",
            )));
        }
    }
    if let Some(list) = boxes {
        if target.is_some() || list.len() != 1 {
            return Ok(Err(invalid_props(
                &["mailboxIds"],
                "a message is in exactly one folder on this server",
            )));
        }
        match own_mailbox(call, &list[0])? {
            Some(mb) => target = Some(mb),
            None => {
                return Ok(Err(invalid_props(
                    &["mailboxIds"],
                    "that folder doesn't exist",
                )));
            }
        }
    }
    let moving = target.is_some_and(|to| to != m.mailbox_id);
    if keywords_changed && flags != m.flags && !may_set_flags(call, m.mailbox_id, &m.flags, &flags)
    {
        return Ok(Err(forbidden()));
    }
    if let Some(to) = target
        && moving
        && !(call.may(m.mailbox_id, 't') && call.may(m.mailbox_id, 'e') && call.may(to, 'i'))
    {
        return Ok(Err(forbidden()));
    }
    if keywords_changed && flags != m.flags {
        call.st().set_flags(m.mailbox_id, m.uid, &flags)?;
    }
    if let Some(to) = target
        && moving
    {
        call.st().move_messages(m.mailbox_id, &[m.uid], to)?;
    }
    Ok(Ok(()))
}

// ---------------------------------------------------------------- create

/// An address list as mail-builder addresses.
fn addresses(
    v: &Value,
    prop: &str,
) -> Result<Option<mail_builder::headers::address::Address<'static>>, Value> {
    use mail_builder::headers::address::Address;
    let list = match v {
        Value::Null => return Ok(None),
        Value::Array(a) => a,
        _ => return Err(invalid_props(&[prop], "addresses must be a list")),
    };
    let mut out = Vec::with_capacity(list.len());
    for a in list {
        let email = a.get("email").and_then(Value::as_str).unwrap_or("");
        let email = normalize_address(email)
            .map_err(|_| invalid_props(&[prop], "an address is not valid"))?;
        let name: String = a
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .chars()
            .filter(|c| !c.is_control())
            .take(200)
            .collect();
        out.push(if name.is_empty() {
            Address::from(email)
        } else {
            Address::from((name, email))
        });
    }
    if out.is_empty() {
        return Ok(None);
    }
    Ok(Some(Address::new_list(out)))
}

fn id_list(v: &Value, prop: &str) -> Result<Vec<String>, Value> {
    match v {
        Value::Null => Ok(Vec::new()),
        Value::Array(a) => a
            .iter()
            .map(|x| {
                x.as_str()
                    .filter(|s| {
                        !s.is_empty()
                            && s.len() < 250
                            && s.bytes()
                                .all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>')
                    })
                    .map(str::to_owned)
                    .ok_or_else(|| invalid_props(&[prop], "a message id is not valid"))
            })
            .collect(),
        _ => Err(invalid_props(&[prop], "message ids must be a list")),
    }
}

/// The text of a body part from `bodyValues`.
fn body_text(part: &Value, values: &Map<String, Value>, prop: &str) -> Result<String, Value> {
    let pid = part
        .get("partId")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_props(&[prop], "a body part needs a partId"))?;
    values
        .get(pid)
        .and_then(|v| v.get("value"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| invalid_props(&["bodyValues"], "a body part has no value"))
}

fn single_part<'v>(obj: &'v Map<String, Value>, prop: &str) -> Result<Option<&'v Value>, Value> {
    match obj.get(prop) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Array(a)) if a.len() == 1 => Ok(Some(&a[0])),
        Some(Value::Array(a)) if a.is_empty() => Ok(None),
        _ => Err(invalid_props(&[prop], "give one body part")),
    }
}

/// A header value safe to write: one line, printable.
fn header_text(v: &Value, prop: &str) -> Result<String, Value> {
    let s = v
        .as_str()
        .ok_or_else(|| invalid_props(&[prop], "a header value must be text"))?;
    if s.contains(['\r', '\n']) || s.len() > 998 {
        return Err(invalid_props(&[prop], "a header value must be one line"));
    }
    Ok(s.trim().to_owned())
}

fn build(call: &Call<'_>, obj: &Map<String, Value>) -> MethodResult<Result<Vec<u8>, Value>> {
    use mail_builder::{MessageBuilder, headers::text::Text};
    let mut b = MessageBuilder::new();
    let mut has_date = false;
    let mut has_id = false;
    let values = obj
        .get("bodyValues")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    macro_rules! try_v {
        ($e:expr) => {
            match $e {
                Ok(v) => v,
                Err(e) => return Ok(Err(e)),
            }
        };
    }
    for (k, v) in obj {
        match k.as_str() {
            "mailboxIds" | "keywords" | "receivedAt" | "bodyValues" | "textBody" | "htmlBody"
            | "attachments" => {}
            "from" => {
                if let Some(a) = try_v!(addresses(v, k)) {
                    b = b.from(a);
                }
            }
            "sender" => {
                if let Some(a) = try_v!(addresses(v, k)) {
                    b = b.sender(a);
                }
            }
            "to" => {
                if let Some(a) = try_v!(addresses(v, k)) {
                    b = b.to(a);
                }
            }
            "cc" => {
                if let Some(a) = try_v!(addresses(v, k)) {
                    b = b.cc(a);
                }
            }
            "bcc" => {
                if let Some(a) = try_v!(addresses(v, k)) {
                    b = b.bcc(a);
                }
            }
            "replyTo" => {
                if let Some(a) = try_v!(addresses(v, k)) {
                    b = b.reply_to(a);
                }
            }
            "subject" => {
                if !v.is_null() {
                    b = b.subject(try_v!(header_text(v, k)));
                }
            }
            "sentAt" => {
                if !v.is_null() {
                    let ts = try_v!(
                        v.as_str()
                            .and_then(parse_utc_date)
                            .ok_or_else(|| invalid_props(&[k], "sentAt must be a date"))
                    );
                    b = b.date(ts);
                    has_date = true;
                }
            }
            "messageId" => {
                let ids = try_v!(id_list(v, k));
                if let Some(id) = ids.into_iter().next() {
                    b = b.message_id(id);
                    has_id = true;
                }
            }
            "inReplyTo" => {
                let ids = try_v!(id_list(v, k));
                if !ids.is_empty() {
                    b = b.in_reply_to(ids);
                }
            }
            "references" => {
                let ids = try_v!(id_list(v, k));
                if !ids.is_empty() {
                    b = b.references(ids);
                }
            }
            h if h.starts_with("header:") => {
                let rest = &h["header:".len()..];
                let (name, form) = rest.split_once(':').unwrap_or((rest, "asRaw"));
                if !matches!(form, "asRaw" | "asText")
                    || name.is_empty()
                    || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                {
                    return Ok(Err(invalid_props(&[h], "that header can't be set")));
                }
                let lower = name.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "from"
                        | "to"
                        | "cc"
                        | "bcc"
                        | "sender"
                        | "reply-to"
                        | "subject"
                        | "date"
                        | "message-id"
                        | "content-type"
                        | "content-transfer-encoding"
                        | "mime-version"
                ) {
                    return Ok(Err(invalid_props(
                        &[h],
                        "set that header through its own property",
                    )));
                }
                if !v.is_null() {
                    b = b.header(name.to_owned(), Text::new(try_v!(header_text(v, h))));
                }
            }
            "id" | "blobId" | "threadId" | "size" | "preview" | "hasAttachment" | "headers"
            | "bodyStructure" => {
                return Ok(Err(invalid_props(
                    &[k],
                    "that property can't be set on a new message",
                )));
            }
            _ => return Ok(Err(invalid_props(&[k], "unknown property"))),
        }
    }
    if !has_date {
        b = b.date(now());
    }
    if !has_id {
        let id = call.ctx.delivery.message_id(call.user.id as u64);
        b = b.message_id(id.trim_matches(['<', '>']).to_owned());
    }
    let text = try_v!(single_part(obj, "textBody"));
    let html = try_v!(single_part(obj, "htmlBody"));
    if let Some(p) = text {
        let t = try_v!(body_text(p, &values, "textBody"));
        b = b.text_body(t.replace("\r\n", "\n").replace('\n', "\r\n"));
    }
    if let Some(p) = html {
        b = b.html_body(try_v!(body_text(p, &values, "htmlBody")));
    }
    if text.is_none() && html.is_none() {
        b = b.text_body(String::new());
    }
    let mut total = 0usize;
    if let Some(list) = obj.get("attachments").filter(|v| !v.is_null()) {
        let Some(list) = list.as_array() else {
            return Ok(Err(invalid_props(
                &["attachments"],
                "attachments must be a list",
            )));
        };
        for a in list {
            let Some(blob) = a.get("blobId").and_then(Value::as_str) else {
                return Ok(Err(invalid_props(
                    &["attachments"],
                    "an attachment needs a blobId",
                )));
            };
            let blob = call.resolve(blob).unwrap_or(blob);
            let Some((data, info)) = read_blob(call.st(), call.account(), blob)? else {
                return Ok(Err(json!({
                    "type": "blobNotFound",
                    "notFound": [blob],
                    "description": "an attachment's blob doesn't exist",
                })));
            };
            total += data.len();
            if total > call.ctx.max_message_size {
                return Ok(Err(set_error("tooLarge", "the attachments are too big")));
            }
            let ctype = a
                .get("type")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| info.as_ref().map(|(t, _)| t.clone()))
                .filter(|t| {
                    t.contains('/') && t.len() < 128 && t.bytes().all(|c| c.is_ascii_graphic())
                })
                .unwrap_or_else(|| "application/octet-stream".into());
            let name: String = a
                .get("name")
                .and_then(Value::as_str)
                .map(str::to_owned)
                .or_else(|| info.and_then(|(_, n)| n))
                .unwrap_or_else(|| "attachment".into())
                .chars()
                .filter(|c| !c.is_control())
                .take(200)
                .collect();
            let inline = a.get("disposition").and_then(Value::as_str) == Some("inline");
            match a.get("cid").and_then(Value::as_str) {
                Some(cid) if inline => {
                    let cid: String = cid
                        .chars()
                        .filter(|c| c.is_ascii_graphic() && *c != '<' && *c != '>')
                        .take(200)
                        .collect();
                    b = b.inline(ctype, cid, data);
                }
                _ => b = b.attachment(ctype, name, data),
            }
        }
    }
    let raw = b.write_to_vec().map_err(MethodError::server)?;
    if raw.len() > call.ctx.max_message_size {
        return Ok(Err(set_error("tooLarge", "the message is too big")));
    }
    Ok(Ok(raw))
}

/// Stores a new message and gives what `created` needs.
fn store_new(
    call: &Call<'_>,
    raw: &[u8],
    mailbox: i64,
    flags: &[String],
    received: i64,
) -> MethodResult<Result<Value, Value>> {
    if call
        .st()
        .quota_check(call.account(), raw.len() as u64)?
        .is_some()
    {
        return Ok(Err(set_error(
            "overQuota",
            "the mailbox is full; delete some messages first",
        )));
    }
    let blob = call.st().put_blob(raw)?;
    let uid = call
        .st()
        .append(mailbox, &blob, raw.len() as u32, received, flags)?;
    let id = call
        .st()
        .messages(mailbox)?
        .into_iter()
        .find(|m| m.uid == uid)
        .map(|m| m.id)
        .ok_or_else(|| MethodError::server("the new message disappeared"))?;
    Ok(Ok(json!({
        "id": email_id(id),
        "blobId": blob,
        "threadId": thread_id(id),
        "size": raw.len(),
    })))
}

/// Where a new message goes: its folder, flags and received time.
type Placement = (i64, Vec<String>, i64);

fn mailbox_and_flags(
    call: &Call<'_>,
    obj: &Map<String, Value>,
) -> MethodResult<Result<Placement, Value>> {
    let Some(mb) = obj.get("mailboxIds") else {
        return Ok(Err(invalid_props(
            &["mailboxIds"],
            "a message needs a folder",
        )));
    };
    let mb = match one_mailbox(call, mb)? {
        Ok(m) => m,
        Err(e) => return Ok(Err(e)),
    };
    let flags = match obj.get("keywords") {
        None | Some(Value::Null) => Vec::new(),
        Some(v) => match flags_of_keywords(v) {
            Ok(f) => f,
            Err(e) => return Ok(Err(e)),
        },
    };
    let received = match obj.get("receivedAt") {
        None | Some(Value::Null) => now(),
        Some(v) => match v.as_str().and_then(parse_utc_date) {
            Some(t) => t,
            None => {
                return Ok(Err(invalid_props(
                    &["receivedAt"],
                    "receivedAt must be a date",
                )));
            }
        },
    };
    Ok(Ok((mb, flags, received)))
}

fn create(call: &Call<'_>, obj: &Map<String, Value>) -> MethodResult<Result<Value, Value>> {
    let (mb, flags, received) = match mailbox_and_flags(call, obj)? {
        Ok(x) => x,
        Err(e) => return Ok(Err(e)),
    };
    let raw = match build(call, obj)? {
        Ok(r) => r,
        Err(e) => return Ok(Err(e)),
    };
    store_new(call, &raw, mb, &flags, received)
}

pub(crate) fn import(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let old = call.state(ChangeKind::Email)?;
    check_state(args, &old)?;
    let emails = args
        .get("emails")
        .and_then(Value::as_object)
        .ok_or_else(|| MethodError::invalid("emails is needed"))?;
    if emails.len() > super::MAX_OBJECTS_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            "too many messages at once",
        ));
    }
    let mut created = Map::new();
    let mut not_created = Map::new();
    for (cid, e) in emails {
        let Some(obj) = e.as_object() else {
            not_created.insert(cid.clone(), invalid_props(&[], "each import is an object"));
            continue;
        };
        let (mb, flags, received) = match mailbox_and_flags(call, obj)? {
            Ok(x) => x,
            Err(err) => {
                not_created.insert(cid.clone(), err);
                continue;
            }
        };
        let Some(blob) = obj.get("blobId").and_then(Value::as_str) else {
            not_created.insert(cid.clone(), invalid_props(&["blobId"], "blobId is needed"));
            continue;
        };
        let blob = call.resolve(blob).unwrap_or(blob).to_owned();
        let Some((raw, _)) = read_blob(call.st(), call.account(), &blob)? else {
            not_created.insert(
                cid.clone(),
                json!({ "type": "blobNotFound", "notFound": [blob] }),
            );
            continue;
        };
        if raw.len() > call.ctx.max_message_size {
            not_created.insert(cid.clone(), set_error("tooLarge", "the message is too big"));
            continue;
        }
        if MessageParser::default().parse(&raw).is_none() {
            not_created.insert(
                cid.clone(),
                invalid_props(&["blobId"], "that blob is not a message"),
            );
            continue;
        }
        let v = match store_new(call, &raw, mb, &flags, received)? {
            Ok(v) => v,
            Err(err) => {
                not_created.insert(cid.clone(), err);
                continue;
            }
        };
        if let Some(id) = v.get("id").and_then(Value::as_str) {
            call.created.insert(cid.clone(), id.to_owned());
        }
        created.insert(cid.clone(), v);
    }
    let new = call.state(ChangeKind::Email)?;
    let nul = |m: Map<String, Value>| {
        if m.is_empty() {
            Value::Null
        } else {
            Value::Object(m)
        }
    };
    Ok(json!({
        "accountId": call.account_id(),
        "oldState": old,
        "newState": new,
        "created": nul(created),
        "notCreated": nul(not_created),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keyword_objects_become_flags() {
        assert_eq!(
            flags_of_keywords(&json!({"$seen": true, "$Seen": true, "work": true})).unwrap(),
            vec!["\\Seen".to_owned(), "work".to_owned()]
        );
        assert!(flags_of_keywords(&json!({"$seen": false})).is_err());
        assert_eq!(
            kept_flags(&["\\Seen".into(), "\\Deleted".into()]),
            vec!["\\Deleted".to_owned()]
        );
    }

    #[test]
    fn message_ids_are_checked() {
        assert_eq!(id_list(&json!(["a@b"]), "x").unwrap(), vec!["a@b"]);
        assert!(id_list(&json!(["<a@b>"]), "x").is_err());
        assert!(id_list(&json!(["a b"]), "x").is_err());
    }
}
