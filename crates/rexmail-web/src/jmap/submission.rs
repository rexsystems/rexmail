//! Identity and EmailSubmission: who an account sends as, and sending.
//!
//! A submission without `sendAt` is sent at once and not kept, so
//! `EmailSubmission/get` finds nothing later. One with a `sendAt` in the
//! future is held: it shows as pending until it goes, and setting its
//! `undoStatus` to `canceled` calls it off.

use super::{
    Call, MethodError, MethodResult, Responses, check_state, email_set, get_ids, parse_id,
    set_args, set_error,
};
use crate::mail::identities;
use base64::Engine as _;
use mail_parser::MessageParser;
use rexmail_delivery::SubmitError;
use rexmail_store::{
    Scheduled, normalize_address, now,
    time::{parse_utc_date, utc_date},
};
use serde_json::{Map, Value, json};
use std::sync::atomic::{AtomicU64, Ordering};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

fn identity_id(address: &str) -> String {
    format!("I{}", B64.encode(address))
}

fn identity_address(id: &str) -> Option<String> {
    let bytes = B64.decode(id.strip_prefix('I')?).ok()?;
    String::from_utf8(bytes).ok()
}

/// Identities never change through JMAP, so their state is fixed by the
/// list itself.
fn identity_state(list: &[String]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    for a in list {
        h.update(a.as_bytes());
        h.update([0]);
    }
    hex::encode(&h.finalize()[..8])
}

fn own_identities(call: &Call<'_>) -> MethodResult<Vec<String>> {
    identities(call.st(), &call.user.address).map_err(|e| MethodError::server(e.message))
}

pub(crate) fn identity_get(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let all = own_identities(call)?;
    let ids = get_ids(call, args)?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    let wanted: Vec<String> = match ids {
        Some(ids) => ids,
        None => all.iter().map(|a| identity_id(a)).collect(),
    };
    for id in wanted {
        match identity_address(&id).filter(|a| all.contains(a)) {
            Some(a) => list.push(json!({
                "id": id,
                "name": call.user.display_name,
                "email": a,
                "replyTo": null,
                "bcc": null,
                "textSignature": "",
                "htmlSignature": "",
                "mayDelete": false,
            })),
            None => not_found.push(id),
        }
    }
    Ok(json!({
        "accountId": call.account_id(),
        "state": identity_state(&all),
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) fn identity_changes(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let all = own_identities(call)?;
    let now = identity_state(&all);
    let since = args.get("sinceState").and_then(Value::as_str).unwrap_or("");
    if since != now {
        return Err(MethodError::new(
            "cannotCalculateChanges",
            "get the identities again",
        ));
    }
    Ok(json!({
        "accountId": call.account_id(),
        "oldState": since,
        "newState": now,
        "hasMoreChanges": false,
        "created": [],
        "updated": [],
        "destroyed": [],
    }))
}

pub(crate) fn identity_set(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let all = own_identities(call)?;
    let state = identity_state(&all);
    check_state(args, &state)?;
    let sa = set_args(call, args)?;
    let forbidden = || {
        set_error(
            "forbidden",
            "identities come from the account and its aliases",
        )
    };
    let mut res = super::SetResult::default();
    for (cid, _) in sa.create {
        res.not_created.insert(cid, forbidden());
    }
    for (id, _) in sa.update {
        res.not_updated.insert(id, forbidden());
    }
    for id in sa.destroy {
        res.not_destroyed.insert(id, forbidden());
    }
    Ok(res.into_json(call.account_id(), state.clone(), state))
}

// ---------------------------------------------------------------- submissions

/// Sent submissions aren't kept, so their state counts sends, and the
/// held ones add their own fingerprint.
static SENT: AtomicU64 = AtomicU64::new(0);

fn submission_state(call: &Call<'_>) -> MethodResult<String> {
    Ok(format!(
        "{}.{}",
        SENT.load(Ordering::Relaxed),
        call.st().scheduled_state(call.account())?
    ))
}

fn held_id(id: i64) -> String {
    format!("Q{id}")
}

fn parse_held(id: &str) -> Option<i64> {
    id.strip_prefix('Q')?.parse().ok()
}

fn held_json(m: &Scheduled) -> Value {
    json!({
        "id": held_id(m.id),
        "identityId": Value::Null,
        "emailId": Value::Null,
        "threadId": Value::Null,
        "envelope": {
            "mailFrom": Value::Null,
            "rcptTo": m.rcpts.iter().map(|r| json!({ "email": r, "parameters": Value::Null })).collect::<Vec<_>>(),
        },
        "sendAt": utc_date(m.send_at),
        "undoStatus": "pending",
        "deliveryStatus": Value::Null,
        "dsnBlobIds": [],
        "mdnBlobIds": [],
    })
}

pub(crate) fn get(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let held = call.st().scheduled_for(call.account())?;
    let ids = get_ids(call, args)?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match ids {
        None => list.extend(held.iter().map(held_json)),
        Some(ids) => {
            for id in ids {
                match parse_held(&id).and_then(|n| held.iter().find(|m| m.id == n)) {
                    Some(m) => list.push(held_json(m)),
                    None => not_found.push(id),
                }
            }
        }
    }
    Ok(json!({
        "accountId": call.account_id(),
        "state": submission_state(call)?,
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) fn changes(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let since = args.get("sinceState").and_then(Value::as_str).unwrap_or("");
    let now_state = submission_state(call)?;
    if since != now_state {
        return Err(MethodError::new(
            "cannotCalculateChanges",
            "fetch the submissions again",
        ));
    }
    Ok(json!({
        "accountId": call.account_id(),
        "oldState": since,
        "newState": now_state,
        "hasMoreChanges": false,
        "created": [],
        "updated": [],
        "destroyed": [],
    }))
}

pub(crate) fn query(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let ids: Vec<String> = call
        .st()
        .scheduled_for(call.account())?
        .iter()
        .map(|m| held_id(m.id))
        .collect();
    Ok(json!({
        "accountId": call.account_id(),
        "queryState": submission_state(call)?,
        "canCalculateChanges": false,
        "position": 0,
        "total": ids.len(),
        "ids": ids,
    }))
}

/// The message without its Bcc header, so hidden recipients stay hidden.
pub(crate) fn strip_bcc(raw: &[u8]) -> Vec<u8> {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| p + 2)
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|p| p + 1))
        .unwrap_or(raw.len());
    let (head, body) = raw.split_at(end);
    let mut out = Vec::with_capacity(raw.len());
    let mut skipping = false;
    for line in head.split_inclusive(|&b| b == b'\n') {
        let folded = line.first().is_some_and(|b| *b == b' ' || *b == b'\t');
        if !folded {
            skipping = line.len() >= 4 && line[..4].eq_ignore_ascii_case(b"bcc:");
        }
        if !skipping {
            out.extend_from_slice(line);
        }
    }
    out.extend_from_slice(body);
    out
}

/// Every To, Cc and Bcc address of a message.
fn header_recipients(raw: &[u8]) -> Vec<String> {
    let Some(m) = MessageParser::default().parse(raw) else {
        return Vec::new();
    };
    let r = m.root();
    let mut out: Vec<String> = Vec::new();
    for list in [r.to(), r.cc(), r.bcc()].into_iter().flatten() {
        for a in list.mailboxes() {
            if let Some(addr) = a.address().and_then(|x| normalize_address(x).ok())
                && !out.contains(&addr)
            {
                out.push(addr);
            }
        }
    }
    out
}

/// An envelope: the sender, if given, and the recipients.
type Envelope = (Option<String>, Vec<String>);

fn envelope_rcpts(v: &Value) -> Result<Option<Envelope>, Value> {
    if v.is_null() {
        return Ok(None);
    }
    let bad = || set_error("invalidProperties", "the envelope is not valid");
    let from = match v.get("mailFrom") {
        None | Some(Value::Null) => None,
        Some(f) => Some(
            f.get("email")
                .and_then(Value::as_str)
                .ok_or_else(bad)
                .and_then(|e| normalize_address(e).map_err(|_| bad()))?,
        ),
    };
    let to = v
        .get("rcptTo")
        .and_then(Value::as_array)
        .ok_or_else(bad)?
        .iter()
        .map(|r| {
            r.get("email")
                .and_then(Value::as_str)
                .ok_or_else(bad)
                .and_then(|e| normalize_address(e).map_err(|_| bad()))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some((from, to)))
}

fn send_error(e: SubmitError) -> MethodResult<Value> {
    Ok(match e {
        SubmitError::FromNotAllowed => set_error(
            "forbiddenFrom",
            "the From header must show an address you may send as",
        ),
        SubmitError::NoRecipients => set_error("noRecipients", "the message has no recipients"),
        SubmitError::TooManyRecipients => {
            set_error("tooManyRecipients", "the message has too many recipients")
        }
        SubmitError::BadAddress(a) => json!({
            "type": "invalidRecipients",
            "invalidRecipients": [a],
            "description": "an address is not valid",
        }),
        SubmitError::NoSuchUser(a) => json!({
            "type": "invalidRecipients",
            "invalidRecipients": [a],
            "description": "there's no such mailbox on this server",
        }),
        SubmitError::SendLimit(hit) => set_error("forbiddenToSend", hit.to_string()),
        SubmitError::Virus(name) => set_error(
            "forbiddenToSend",
            format!("the message carries a virus ({name})"),
        ),
        SubmitError::ScanFailed => {
            return Err(MethodError::new(
                "serverUnavailable",
                "the message couldn't be scanned for viruses, try again later",
            ));
        }
        SubmitError::Store(e) => return Err(e.into()),
    })
}

/// Sends one submission. Gives the created object or a set error.
fn send(call: &Call<'_>, obj: &Map<String, Value>) -> MethodResult<Result<Value, Value>> {
    let all = own_identities(call)?;
    let Some(identity) = obj
        .get("identityId")
        .and_then(Value::as_str)
        .and_then(identity_address)
        .filter(|a| all.contains(a))
    else {
        return Ok(Err(set_error("invalidProperties", "no such identity")));
    };
    let Some(email) = obj
        .get("emailId")
        .and_then(Value::as_str)
        .map(|s| call.resolve(s).unwrap_or(s).to_owned())
    else {
        return Ok(Err(set_error("invalidProperties", "emailId is needed")));
    };
    let meta = match parse_id(&email, 'e') {
        Some(n) => call.st().message_by_id(call.account(), n)?,
        None => None,
    };
    let Some(meta) = meta else {
        return Ok(Err(set_error("emailNotFound", "no such message")));
    };
    let raw = call.st().read_blob(&meta.blob)?;
    let envelope = match envelope_rcpts(obj.get("envelope").unwrap_or(&Value::Null)) {
        Ok(e) => e,
        Err(e) => return Ok(Err(e)),
    };
    let rcpts = match envelope {
        Some((from, to)) => {
            if from.is_some_and(|f| f != identity) {
                return Ok(Err(set_error(
                    "forbiddenMailFrom",
                    "the envelope sender must be the identity's address",
                )));
            }
            to
        }
        None => header_recipients(&raw),
    };
    // The From header must belong to the identity, so one identity can't
    // send as another of the account's addresses by accident.
    let from_ok = MessageParser::default()
        .parse(&raw)
        .and_then(|m| {
            m.root().from().map(|l| {
                l.mailboxes().all(|a| {
                    a.address()
                        .and_then(|x| normalize_address(x).ok())
                        .is_some_and(|x| all.contains(&x))
                })
            })
        })
        .unwrap_or(false);
    if !from_ok {
        return Ok(Err(set_error(
            "forbiddenFrom",
            "the From header must show an address you may send as",
        )));
    }
    let message = strip_bcc(&raw);
    let ctx = call.ctx.clone();
    let account = call.account();
    let send_at = match obj.get("sendAt") {
        None | Some(Value::Null) => None,
        Some(v) => match v.as_str().and_then(parse_utc_date) {
            Some(t) if t > now() => Some(t),
            Some(_) => None,
            None => {
                return Ok(Err(set_error(
                    "invalidProperties",
                    "sendAt must be a UTC date",
                )));
            }
        },
    };
    if let Some(t) = send_at {
        let held = call.rt.block_on(async move {
            ctx.delivery
                .schedule(account, rcpts, message, "HTTPSA", false, t)
                .await
        });
        return match held {
            Ok(h) => {
                tracing::info!(account, ip = %call.user.ip, "jmap: message held to send later");
                Ok(Ok(json!({
                    "id": held_id(h.id),
                    "identityId": obj.get("identityId"),
                    "emailId": email,
                    "threadId": super::thread_id(meta.id),
                    "sendAt": utc_date(h.send_at),
                    "undoStatus": "pending",
                })))
            }
            Err(SubmitError::Store(rexmail_store::StoreError::Invalid(m))) => {
                Ok(Err(set_error("invalidProperties", m)))
            }
            Err(e) => Ok(Err(send_error(e)?)),
        };
    }
    let sent = call.rt.block_on(async move {
        ctx.delivery
            .submit(account, rcpts, message, "HTTPSA", false)
            .await
    });
    match sent {
        Ok(_) => {
            tracing::info!(account, ip = %call.user.ip, "jmap: message submitted");
            let n = SENT.fetch_add(1, Ordering::Relaxed) + 1;
            Ok(Ok(json!({
                "id": format!("S{n}"),
                "identityId": obj.get("identityId"),
                "emailId": email,
                "threadId": super::thread_id(meta.id),
                "sendAt": utc_date(now()),
                "undoStatus": "final",
            })))
        }
        Err(e) => Ok(Err(send_error(e)?)),
    }
}

pub(crate) fn set(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult<Responses> {
    call.check_account(args)?;
    let old = submission_state(call)?;
    check_state(args, &old)?;
    let sa = set_args(call, args)?;
    let mut res = super::SetResult::default();
    // Which email each created submission sent, for onSuccess*.
    let mut sent: Vec<(String, String, String)> = Vec::new();
    for (cid, obj) in sa.create {
        match send(call, &obj)? {
            Ok(v) => {
                let id = v["id"].as_str().unwrap_or_default().to_owned();
                let email = v["emailId"].as_str().unwrap_or_default().to_owned();
                call.created.insert(cid.clone(), id.clone());
                sent.push((cid.clone(), id.clone(), email));
                res.created.insert(
                    cid,
                    json!({ "id": id, "sendAt": v["sendAt"], "undoStatus": v["undoStatus"] }),
                );
            }
            Err(e) => {
                res.not_created.insert(cid, e);
            }
        }
    }
    for (id, patch) in sa.update {
        let cancel =
            patch.get("undoStatus").and_then(Value::as_str) == Some("canceled") && patch.len() == 1;
        let held = parse_held(&id);
        match (held, cancel) {
            (Some(n), true) => {
                if call.st().cancel_scheduled(call.account(), n)?.is_some() {
                    res.updated.insert(id, Value::Null);
                } else {
                    res.not_updated.insert(
                        id,
                        set_error("cannotUnsend", "it has been sent or is being sent"),
                    );
                }
            }
            (Some(_), false) => {
                res.not_updated.insert(
                    id,
                    set_error(
                        "invalidProperties",
                        "only undoStatus can change, to canceled",
                    ),
                );
            }
            (None, _) => {
                res.not_updated.insert(
                    id,
                    set_error("cannotUnsend", "mail sent at once can't be changed"),
                );
            }
        }
    }
    for id in sa.destroy {
        res.not_destroyed
            .insert(id, set_error("notFound", "no such submission"));
    }
    let new_state = submission_state(call)?;
    let mut out: Responses = vec![(
        "EmailSubmission/set".into(),
        res.into_json(call.account_id(), old, new_state),
    )];
    // onSuccessUpdateEmail / onSuccessDestroyEmail name submissions by id
    // or by "#creation id".
    let email_for = |key: &str| -> Option<String> {
        sent.iter()
            .find(|(cid, id, _)| match key.strip_prefix('#') {
                Some(k) => cid == k,
                None => id == key,
            })
            .map(|(_, _, e)| e.clone())
    };
    let mut update = Map::new();
    if let Some(map) = args.get("onSuccessUpdateEmail").and_then(Value::as_object) {
        for (k, patch) in map {
            if let Some(e) = email_for(k) {
                update.insert(e, patch.clone());
            }
        }
    }
    let mut destroy = Vec::new();
    if let Some(list) = args.get("onSuccessDestroyEmail").and_then(Value::as_array) {
        for k in list.iter().filter_map(Value::as_str) {
            if let Some(e) = email_for(k) {
                destroy.push(Value::String(e));
            }
        }
    }
    if !update.is_empty() || !destroy.is_empty() {
        let mut a = Map::new();
        a.insert("accountId".into(), json!(call.account_id()));
        if !update.is_empty() {
            a.insert("update".into(), Value::Object(update));
        }
        if !destroy.is_empty() {
            a.insert("destroy".into(), Value::Array(destroy));
        }
        out.push(("Email/set".into(), email_set::set(call, &a)?));
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcc_is_removed() {
        let raw = b"From: a@example.com\r\nBcc: x@example.com,\r\n y@example.com\r\nTo: b@example.com\r\n\r\nBcc: stays\r\n";
        assert_eq!(
            strip_bcc(raw),
            b"From: a@example.com\r\nTo: b@example.com\r\n\r\nBcc: stays\r\n".to_vec()
        );
    }

    #[test]
    fn identity_ids_round_trip() {
        let id = identity_id("ana@example.com");
        assert_eq!(identity_address(&id).as_deref(), Some("ana@example.com"));
        assert_eq!(identity_address("nope"), None);
    }
}
