//! Scheduling (RFC 6638, server side): when an organizer saves an event
//! with attendees, they get the invitation; when an attendee answers,
//! the organizer's copy is updated; when either deletes it, the other
//! side hears about it. People on this server get it straight into their
//! scheduling inbox and default calendar; everyone else gets an iMIP
//! email (RFC 6047). The outbox answers free-busy questions about people
//! on this server.

use crate::{
    Dav,
    calendar::{self, CalendarObject},
    db::{self, Collection, Kind, NewObject, Owner},
    methods::{Access, Coll, Ctx, collection_zone, dav_error, default_calendar, xml_response},
    text,
    time::{Zones, format_utc},
    vobject::{self, Component, Property},
    xml::{CALDAV, DAV, Writer},
};
use axum::{http::StatusCode, response::Response};
use base64::Engine as _;
use rexmail_store::{domain_of, normalize_address};
use std::sync::Arc;

/// Most attendees one event may have.
pub const MAX_ATTENDEES: usize = 100;
/// Messages kept in a scheduling inbox; older ones go.
const MAX_INBOX: usize = 200;

fn mailto(v: &str) -> Option<String> {
    let v = v.trim();
    let addr = v
        .get(..7)
        .filter(|p| p.eq_ignore_ascii_case("mailto:"))
        .map(|_| &v[7..])?;
    normalize_address(addr).ok()
}

fn organizer(obj: &CalendarObject) -> Option<String> {
    obj.components()
        .find_map(|c| c.prop("ORGANIZER"))
        .and_then(|p| mailto(&p.value))
}

/// Attendees the server schedules for (not SCHEDULE-AGENT=CLIENT).
fn attendees(obj: &CalendarObject) -> Vec<String> {
    let mut v: Vec<String> = Vec::new();
    for c in obj.components() {
        for p in c.props_named("ATTENDEE") {
            let agent = p.param("SCHEDULE-AGENT").unwrap_or("SERVER");
            if !agent.eq_ignore_ascii_case("SERVER") {
                continue;
            }
            if let Some(a) = mailto(&p.value)
                && !v.contains(&a)
            {
                v.push(a);
            }
        }
    }
    v
}

pub(crate) fn is_scheduling_object(obj: &CalendarObject) -> bool {
    obj.components()
        .any(|c| c.prop("ORGANIZER").is_some() && c.prop("ATTENDEE").is_some())
}

/// What makes an invitation different for its attendees.
fn signature(obj: &CalendarObject) -> String {
    let mut s = String::new();
    for c in obj.components() {
        for name in [
            "RECURRENCE-ID",
            "DTSTART",
            "DTEND",
            "DURATION",
            "DUE",
            "RRULE",
            "RDATE",
            "EXDATE",
            "SUMMARY",
            "LOCATION",
            "DESCRIPTION",
            "STATUS",
            "SEQUENCE",
        ] {
            for p in c.props_named(name) {
                s.push_str(&p.to_line());
                s.push('\n');
            }
        }
        let mut att: Vec<String> = c
            .props_named("ATTENDEE")
            .filter_map(|p| mailto(&p.value))
            .collect();
        att.sort();
        s.push_str(&att.join(","));
        s.push('\n');
    }
    s
}

/// The participation status of `who` in each component, in order.
fn partstats(obj: &CalendarObject, who: &[String]) -> Vec<(Option<String>, String)> {
    obj.components()
        .map(|c| {
            let rid = c.value("RECURRENCE-ID").map(str::to_owned);
            let ps = c
                .props_named("ATTENDEE")
                .find(|p| mailto(&p.value).is_some_and(|a| who.contains(&a)))
                .and_then(|p| p.param("PARTSTAT"))
                .unwrap_or("NEEDS-ACTION")
                .to_ascii_uppercase();
            (rid, ps)
        })
        .collect()
}

/// An iTIP message: the object's components under METHOD.
fn itip(obj: &CalendarObject, method: &str) -> Component {
    let mut cal = obj.cal.clone();
    cal.remove("METHOD");
    cal.props.insert(0, Property::new("METHOD", method));
    if cal.prop("PRODID").is_none() {
        cal.set("PRODID", crate::PRODID);
    }
    for c in &mut cal.comps {
        for p in &mut c.props {
            if p.name == "ATTENDEE" || p.name == "ORGANIZER" {
                p.remove_param("SCHEDULE-STATUS");
                p.remove_param("SCHEDULE-FORCE-SEND");
            }
        }
    }
    cal
}

/// A REPLY from `me` with `me`'s answers only.
fn reply(obj: &CalendarObject, me: &[String], decline: bool) -> Component {
    let mut cal = Component::new("VCALENDAR");
    cal.set("VERSION", "2.0");
    cal.set("PRODID", crate::PRODID);
    cal.set("METHOD", "REPLY");
    let now = format_utc(db::now());
    for c in obj.components() {
        let mut r = Component::new(&c.name);
        for name in [
            "UID",
            "RECURRENCE-ID",
            "SEQUENCE",
            "DTSTART",
            "ORGANIZER",
            "SUMMARY",
        ] {
            if let Some(p) = c.prop(name) {
                r.props.push(p.clone());
            }
        }
        r.set("DTSTAMP", now.clone());
        if let Some(a) = c
            .props_named("ATTENDEE")
            .find(|p| mailto(&p.value).is_some_and(|a| me.contains(&a)))
        {
            let mut a = a.clone();
            a.remove_param("SCHEDULE-STATUS");
            a.remove_param("RSVP");
            if decline {
                a.set_param("PARTSTAT", "DECLINED");
            }
            r.props.push(a);
        }
        cal.comps.push(r);
    }
    cal
}

fn set_schedule_status(obj: &mut CalendarObject, who: &str, status: &str) -> bool {
    let mut changed = false;
    for c in &mut obj.cal.comps {
        for p in &mut c.props {
            if p.name == "ATTENDEE"
                && mailto(&p.value).as_deref() == Some(who)
                && p.param("SCHEDULE-STATUS") != Some(status)
            {
                p.set_param("SCHEDULE-STATUS", status);
                changed = true;
            }
        }
    }
    changed
}

/// Where a scheduling message goes.
enum Recipient {
    Local(Owner),
    Remote(String),
    /// Our domain, nobody there.
    Unknown,
}

fn recipient(dav: &Dav, addr: &str) -> Recipient {
    match rexmail_delivery::route(&dav.store, addr) {
        Ok(rexmail_delivery::Route::Local(id)) => match dav.store.account_info(id) {
            Ok(Some(i)) if !i.disabled => Recipient::Local(Owner {
                id: i.id,
                address: i.address,
            }),
            _ => Recipient::Unknown,
        },
        Ok(rexmail_delivery::Route::Remote) => Recipient::Remote(addr.to_owned()),
        _ => Recipient::Unknown,
    }
}

fn random_name() -> String {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the system has no randomness");
    format!("{}.ics", hex::encode(b))
}

fn new_object(
    coll: &Collection,
    name: &str,
    obj: &CalendarObject,
    data: String,
    tag: &str,
) -> NewObject {
    let tz = collection_zone(coll);
    let mut zones = Zones::new(Some(&obj.cal), tz.as_ref());
    let (lo, hi) = obj.bounds(&mut zones);
    NewObject {
        name: name.to_owned(),
        uid: obj.uid.clone(),
        component: obj.kind.clone(),
        data,
        first_start: Some(lo),
        last_end: hi,
        schedule_tag: tag.to_owned(),
    }
}

/// Finds an account's copy of an event by UID, in any of its calendars.
fn find_copy(dav: &Dav, owner: &Owner, uid: &str) -> Option<(Collection, db::Object)> {
    for c in dav.db.collections(owner, Kind::Calendar).ok()? {
        if let Ok(Some(o)) = dav.db.object_by_uid(c.id, uid) {
            return Some((c, o));
        }
    }
    None
}

/// Drops a message into an account's scheduling inbox.
fn to_inbox(dav: &Dav, owner: &Owner, msg: &Component) {
    let Ok(Some(inbox)) = dav.db.collection(owner, Kind::Inbox, "inbox") else {
        return;
    };
    let uid = msg
        .comps
        .iter()
        .find_map(|c| c.value("UID"))
        .unwrap_or("")
        .to_owned();
    let new = NewObject {
        name: random_name(),
        uid,
        component: msg
            .comps
            .first()
            .map(|c| c.name.clone())
            .unwrap_or_default(),
        data: msg.serialize(),
        first_start: None,
        last_end: None,
        schedule_tag: String::new(),
    };
    if let Err(e) = dav.db.put_object(inbox.id, owner.id, &new, Some("")) {
        tracing::warn!("dav: can't deliver to {}'s inbox: {e}", owner.address);
        return;
    }
    if let Ok(mut items) = dav.db.objects_meta(inbox.id)
        && items.len() > MAX_INBOX
    {
        items.sort_by_key(|o| o.modified_at);
        for o in &items[..items.len() - MAX_INBOX] {
            let _ = dav.db.delete_object(inbox.id, &o.name, None);
        }
    }
}

/// Puts an organizer's REQUEST or CANCEL into a local attendee's
/// calendar, keeping the attendee's own answer when only details changed.
fn apply_to_attendee(dav: &Dav, attendee: &Owner, obj: &CalendarObject, cancel: bool) -> bool {
    let me = vec![attendee.address.clone()];
    if let Err(e) = dav.provision(attendee) {
        tracing::warn!("dav: can't set up {}'s calendars: {e}", attendee.address);
        return false;
    }
    let msg = itip(obj, if cancel { "CANCEL" } else { "REQUEST" });
    to_inbox(dav, attendee, &msg);
    let existing = find_copy(dav, attendee, &obj.uid);
    let mut copy = obj.clone();
    for c in &mut copy.cal.comps {
        for p in &mut c.props {
            if p.name == "ATTENDEE" || p.name == "ORGANIZER" {
                p.remove_param("SCHEDULE-STATUS");
            }
        }
    }
    if cancel {
        let Some((coll, o)) = existing else {
            return true;
        };
        let Ok(mut old) = CalendarObject::parse(&o.data) else {
            return true;
        };
        for c in &mut old.cal.comps {
            if c.name == old.kind {
                c.set("STATUS", "CANCELLED");
            }
        }
        let new = new_object(&coll, &o.name, &old, old.cal.serialize(), &o.schedule_tag);
        return dav
            .db
            .put_object(coll.id, coll.owner.id, &new, None)
            .is_ok();
    }
    let (coll, name) = match existing {
        Some((coll, o)) => {
            // Keep the attendee's answer when the time didn't move.
            if let Ok(old) = CalendarObject::parse(&o.data) {
                let old_ps = partstats(&old, &me);
                let same_time = old.master().and_then(|m| m.value("DTSTART"))
                    == copy.master().and_then(|m| m.value("DTSTART"));
                if same_time {
                    for c in &mut copy.cal.comps {
                        let rid = c.value("RECURRENCE-ID").map(str::to_owned);
                        let keep = old_ps
                            .iter()
                            .find(|(r, _)| *r == rid)
                            .map(|(_, p)| p.clone());
                        for p in &mut c.props {
                            if p.name == "ATTENDEE"
                                && mailto(&p.value).is_some_and(|a| me.contains(&a))
                                && let Some(ps) = &keep
                                && p.param("PARTSTAT")
                                    .is_none_or(|x| x.eq_ignore_ascii_case("NEEDS-ACTION"))
                            {
                                p.set_param("PARTSTAT", ps);
                            }
                        }
                    }
                }
            }
            (coll, o.name)
        }
        None => match default_calendar(dav, attendee) {
            Some(c) => (c, random_name()),
            None => return false,
        },
    };
    let tag = db::etag_of(&format!("{}{}", copy.uid, db::now()));
    let new = new_object(&coll, &name, &copy, copy.cal.serialize(), &tag);
    match dav.db.put_object(coll.id, coll.owner.id, &new, None) {
        Ok(_) => true,
        Err(e) => {
            tracing::warn!(
                "dav: can't put an invitation in {}'s calendar: {e}",
                attendee.address
            );
            false
        }
    }
}

/// Updates a local organizer's copy with an attendee's answers.
fn apply_reply(dav: &Dav, organizer: &Owner, reply_msg: &Component, from: &str) {
    to_inbox(dav, organizer, reply_msg);
    let Some(uid) = reply_msg.comps.iter().find_map(|c| c.value("UID")) else {
        return;
    };
    let Some((coll, o)) = find_copy(dav, organizer, uid) else {
        return;
    };
    let Ok(mut obj) = CalendarObject::parse(&o.data) else {
        return;
    };
    let mut changed = false;
    for r in &reply_msg.comps {
        let rid = r.value("RECURRENCE-ID");
        let Some(answer) = r
            .props_named("ATTENDEE")
            .find(|p| mailto(&p.value).as_deref() == Some(from))
        else {
            continue;
        };
        let ps = answer
            .param("PARTSTAT")
            .unwrap_or("NEEDS-ACTION")
            .to_owned();
        let kind = obj.kind.clone();
        for c in obj.cal.comps.iter_mut().filter(|c| c.name == kind) {
            if c.value("RECURRENCE-ID") != rid && rid.is_some() {
                continue;
            }
            for p in &mut c.props {
                if p.name == "ATTENDEE" && mailto(&p.value).as_deref() == Some(from) {
                    p.set_param("PARTSTAT", &ps);
                    p.set_param("SCHEDULE-STATUS", "2.0");
                    p.remove_param("RSVP");
                    changed = true;
                }
            }
        }
    }
    if changed {
        // The organizer's schedule tag stays: only an attendee answered.
        let new = new_object(&coll, &o.name, &obj, obj.cal.serialize(), &o.schedule_tag);
        if let Err(e) = dav
            .db
            .put_object(coll.id, coll.owner.id, &new, Some(&o.etag))
        {
            tracing::warn!("dav: can't record a reply for {}: {e}", organizer.address);
        }
    }
}

// ------------------------------------------------------------ iMIP

/// Encodes a header value with RFC 2047 when it isn't plain ASCII.
fn header_text(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).collect();
    if s.is_ascii() {
        s
    } else {
        format!(
            "=?UTF-8?B?{}?=",
            base64::engine::general_purpose::STANDARD.encode(s.as_bytes())
        )
    }
}

fn wrap76(b64: &str) -> String {
    let mut out = String::with_capacity(b64.len() + b64.len() / 76 * 2);
    for chunk in b64.as_bytes().chunks(76) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or(""));
        out.push_str("\r\n");
    }
    out
}

/// A text summary of an event for the plain part of an email.
fn describe(obj: &CalendarObject) -> (String, String) {
    let m = obj.master().or_else(|| obj.components().next());
    let summary = m
        .and_then(|c| c.prop("SUMMARY"))
        .map(|p| p.text())
        .unwrap_or_else(|| "(no title)".into());
    let mut body = format!("{summary}\r\n");
    if let Some(c) = m {
        let mut zones = Zones::new(Some(&obj.cal), None);
        if let Some(i) =
            calendar::instances(c, &mut zones, calendar::MIN_TIME, calendar::MAX_TIME, 1).first()
        {
            body.push_str(&format!(
                "When: {} (UTC)\r\n",
                crate::props::http_date(i.start)
            ));
        }
        if let Some(l) = c.prop("LOCATION") {
            body.push_str(&format!("Where: {}\r\n", l.text()));
        }
    }
    (summary, body)
}

/// Builds and sends an iMIP message from `from` to `to`.
fn send_imip(
    dav: &Dav,
    sender: i64,
    from: &str,
    to: &str,
    msg: &Component,
    subject: &str,
    body: &str,
) -> bool {
    let Some(delivery) = dav.delivery.clone() else {
        return false;
    };
    if !dav.may_send_imip(sender) {
        tracing::warn!("dav: account {sender} sent too many invitations this hour");
        return false;
    }
    let method = msg.value("METHOD").unwrap_or("REQUEST").to_owned();
    let mut boundary = [0u8; 12];
    getrandom::fill(&mut boundary).expect("the system has no randomness");
    let boundary = format!("=_rexmail_{}", hex::encode(boundary));
    let b64 = |s: &str| wrap76(&base64::engine::general_purpose::STANDARD.encode(s.as_bytes()));
    let mime = format!(
        "From: {from}\r\nTo: {to}\r\nSubject: {}\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\
         --{boundary}\r\nContent-Type: text/calendar; charset=utf-8; method={method}\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}--{boundary}--\r\n",
        header_text(subject),
        b64(body),
        b64(&msg.serialize()),
    );
    let Ok(handle) = tokio::runtime::Handle::try_current() else {
        return false;
    };
    let to = to.to_owned();
    handle.spawn(async move {
        if let Err(e) = delivery
            .submit(sender, vec![to.clone()], mime.into_bytes(), "CalDAV", false)
            .await
        {
            tracing::warn!("dav: can't send an invitation to {to}: {e}");
        }
    });
    true
}

// ------------------------------------------------------------ hooks

/// Called before a calendar object is saved. Sends invitations or
/// replies, and notes on each attendee how it went. True when `obj` was
/// changed and must be stored as changed.
pub(crate) fn on_put(
    ctx: &Ctx,
    coll: &Coll,
    old: Option<&CalendarObject>,
    obj: &mut CalendarObject,
) -> Result<bool, Response> {
    if coll.access != Access::Owner || coll.c.kind != Kind::Calendar || !is_scheduling_object(obj) {
        return Ok(false);
    }
    let mine = ctx.addresses();
    let Some(org) = organizer(obj) else {
        return Ok(false);
    };
    let dav = &ctx.dav;
    let me = &ctx.user.owner;
    if mine.contains(&org) {
        let now = attendees(obj);
        if now.len() > MAX_ATTENDEES {
            return Err(dav_error(
                StatusCode::FORBIDDEN,
                CALDAV,
                "max-attendees-per-instance",
            ));
        }
        let before = old.filter(|o| organizer(o).as_deref() == Some(org.as_str()));
        let changed = before.is_none_or(|b| signature(b) != signature(obj));
        let forced = obj
            .components()
            .flat_map(|c| c.props_named("ATTENDEE"))
            .any(|p| p.has_param("SCHEDULE-FORCE-SEND"));
        let mut modified = false;
        if let Some(b) = before {
            for gone in attendees(b)
                .into_iter()
                .filter(|a| !now.contains(a) && *a != org)
            {
                deliver(ctx, me, &org, &gone, b, true);
            }
        }
        if changed || forced {
            for a in now.iter().filter(|a| **a != org) {
                let st = deliver(ctx, me, &org, a, obj, false);
                modified |= set_schedule_status(obj, a, st);
            }
        }
        if forced {
            for c in &mut obj.cal.comps {
                for p in &mut c.props {
                    if p.has_param("SCHEDULE-FORCE-SEND") {
                        p.remove_param("SCHEDULE-FORCE-SEND");
                        modified = true;
                    }
                }
            }
        }
        return Ok(modified);
    }
    let me_in: Vec<String> = attendees(obj)
        .into_iter()
        .filter(|a| mine.contains(a))
        .collect();
    if me_in.is_empty() {
        return Ok(false);
    }
    let now_ps = partstats(obj, &me_in);
    let before_ps = old.map(|o| partstats(o, &me_in));
    let answered = match &before_ps {
        Some(b) => *b != now_ps,
        None => now_ps.iter().any(|(_, p)| p != "NEEDS-ACTION"),
    };
    if answered && ctx.header("schedule-reply").map(str::trim) != Some("F") {
        let msg = reply(obj, &me_in, false);
        send_reply(dav, me, &me_in[0], &org, obj, &msg);
    }
    Ok(false)
}

fn send_reply(
    dav: &Arc<Dav>,
    me: &Owner,
    from: &str,
    org: &str,
    obj: &CalendarObject,
    msg: &Component,
) {
    match recipient(dav, org) {
        Recipient::Local(o) => apply_reply(dav, &o, msg, from),
        Recipient::Remote(addr) => {
            let (summary, body) = describe(obj);
            let ps = msg
                .comps
                .iter()
                .find_map(|c| c.props_named("ATTENDEE").next())
                .and_then(|p| p.param("PARTSTAT"))
                .unwrap_or("NEEDS-ACTION")
                .to_ascii_uppercase();
            let word = match ps.as_str() {
                "ACCEPTED" => "Accepted",
                "DECLINED" => "Declined",
                "TENTATIVE" => "Tentative",
                _ => "Reply",
            };
            send_imip(
                dav,
                me.id,
                from,
                &addr,
                msg,
                &format!("{word}: {summary}"),
                &body,
            );
        }
        Recipient::Unknown => {}
    }
}

/// Sends a REQUEST or CANCEL to one attendee; the SCHEDULE-STATUS to note.
fn deliver(
    ctx: &Ctx,
    me: &Owner,
    org: &str,
    to: &str,
    obj: &CalendarObject,
    cancel: bool,
) -> &'static str {
    let dav = &ctx.dav;
    match recipient(dav, to) {
        Recipient::Local(o) if o.id == me.id => "1.2",
        Recipient::Local(o) => {
            if apply_to_attendee(dav, &o, obj, cancel) {
                "1.2"
            } else {
                "5.1"
            }
        }
        Recipient::Remote(addr) => {
            let msg = itip(obj, if cancel { "CANCEL" } else { "REQUEST" });
            let (summary, body) = describe(obj);
            let subject = if cancel {
                format!("Cancelled: {summary}")
            } else {
                format!("Invitation: {summary}")
            };
            if send_imip(dav, me.id, org, &addr, &msg, &subject, &body) {
                "1.1"
            } else {
                "5.1"
            }
        }
        Recipient::Unknown => "3.7",
    }
}

/// Called before a calendar object is deleted: the organizer cancels, an
/// attendee declines.
pub(crate) fn on_delete(ctx: &Ctx, coll: &Coll, obj: &CalendarObject) {
    if coll.access != Access::Owner || !is_scheduling_object(obj) {
        return;
    }
    if ctx.header("schedule-reply").map(str::trim) == Some("F") {
        return;
    }
    let mine = ctx.addresses();
    let Some(org) = organizer(obj) else {
        return;
    };
    let me = &ctx.user.owner;
    if mine.contains(&org) {
        for a in attendees(obj).iter().filter(|a| **a != org) {
            deliver(ctx, me, &org, a, obj, true);
        }
        return;
    }
    let cancelled = obj.components().all(|c| {
        c.value("STATUS")
            .is_some_and(|s| s.eq_ignore_ascii_case("CANCELLED"))
    });
    let me_in: Vec<String> = attendees(obj)
        .into_iter()
        .filter(|a| mine.contains(a))
        .collect();
    if me_in.is_empty() || cancelled {
        return;
    }
    let msg = reply(obj, &me_in, true);
    send_reply(&ctx.dav, me, &me_in[0], &org, obj, &msg);
}

/// POST to the outbox: a VFREEBUSY request about people on this server
/// in the user's own domain.
pub(crate) fn outbox_post(ctx: &Ctx, body: &[u8]) -> Response {
    let ct = ctx.header("content-type").unwrap_or("");
    if !ct.to_ascii_lowercase().starts_with("text/calendar") {
        return dav_error(StatusCode::FORBIDDEN, CALDAV, "supported-calendar-data");
    }
    let Some(cal) = std::str::from_utf8(body)
        .ok()
        .and_then(|s| vobject::parse(s).ok())
        .and_then(|mut v| {
            if v.len() == 1 {
                Some(v.remove(0))
            } else {
                None
            }
        })
    else {
        return dav_error(StatusCode::FORBIDDEN, CALDAV, "valid-calendar-data");
    };
    if !cal
        .value("METHOD")
        .is_some_and(|m| m.eq_ignore_ascii_case("REQUEST"))
    {
        return text(
            StatusCode::FORBIDDEN,
            "the outbox takes only free-busy requests",
        );
    }
    let Some(fb) = cal.comps_named("VFREEBUSY").next() else {
        return text(
            StatusCode::FORBIDDEN,
            "the outbox takes only free-busy requests",
        );
    };
    let mine = ctx.addresses();
    if !fb
        .prop("ORGANIZER")
        .and_then(|p| mailto(&p.value))
        .is_some_and(|o| mine.contains(&o))
    {
        return dav_error(StatusCode::FORBIDDEN, CALDAV, "organizer-allowed");
    }
    let range = (
        fb.prop("DTSTART")
            .and_then(crate::time::DateTime::from_prop),
        fb.prop("DTEND").and_then(crate::time::DateTime::from_prop),
    );
    let (Some(start), Some(end)) = range else {
        return dav_error(StatusCode::FORBIDDEN, CALDAV, "valid-calendar-data");
    };
    let mut zones = Zones::new(Some(&cal), None);
    let (start, end) = (zones.to_utc(&start), zones.to_utc(&end));
    if end <= start || end - start > 400 * crate::time::DAY {
        return dav_error(StatusCode::FORBIDDEN, CALDAV, "valid-calendar-data");
    }
    let my_domain = domain_of(&ctx.user.owner.address).to_owned();
    let mut w = Writer::new();
    w.open(CALDAV, "schedule-response");
    let wanted: Vec<&Property> = fb.props_named("ATTENDEE").take(MAX_ATTENDEES).collect();
    for att in wanted {
        w.open(CALDAV, "response")
            .open(CALDAV, "recipient")
            .href(&att.value)
            .close();
        let local = mailto(&att.value)
            .filter(|a| domain_of(a) == my_domain)
            .and_then(|a| match recipient(&ctx.dav, &a) {
                Recipient::Local(o) => Some(o),
                _ => None,
            });
        match local {
            Some(owner) => {
                let busy = busy_of(&ctx.dav, &owner, start, end);
                let extra = vec![
                    fb.prop("ORGANIZER").cloned().unwrap_or_default(),
                    att.clone(),
                    fb.prop("UID")
                        .cloned()
                        .unwrap_or_else(|| Property::new("UID", "freebusy")),
                ];
                let reply = calendar::freebusy_calendar(
                    &busy,
                    start,
                    end,
                    db::now(),
                    &extra,
                    Some("REPLY"),
                );
                w.text_el(CALDAV, "request-status", "2.0;Success").text_el(
                    CALDAV,
                    "calendar-data",
                    &reply.serialize(),
                );
            }
            None => {
                w.text_el(CALDAV, "request-status", "3.7;Invalid calendar user");
            }
        }
        w.close();
    }
    let _ = DAV;
    xml_response(StatusCode::OK, w.finish())
}

/// An account's busy time over its opaque calendars.
fn busy_of(dav: &Dav, owner: &Owner, start: i64, end: i64) -> Vec<calendar::Busy> {
    let mut busy = Vec::new();
    for c in dav
        .db
        .collections(owner, Kind::Calendar)
        .unwrap_or_default()
    {
        if c.transparent {
            continue;
        }
        let tz = collection_zone(&c);
        for o in dav
            .db
            .objects_in_range(c.id, start, end)
            .unwrap_or_default()
        {
            let Ok(obj) = CalendarObject::parse(&o.data) else {
                continue;
            };
            let mut zones = Zones::new(Some(&obj.cal), tz.as_ref());
            busy.extend(calendar::busy_periods(&obj, &mut zones, start, end));
        }
    }
    calendar::merge_busy(busy)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(body: &str) -> CalendarObject {
        CalendarObject::parse(&format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:x\r\n{body}END:VCALENDAR\r\n"
        ))
        .unwrap()
    }

    #[test]
    fn people_and_answers() {
        let o = obj(
            "BEGIN:VEVENT\r\nUID:1\r\nDTSTART:20261201T100000Z\r\nORGANIZER:mailto:Ana@Example.com\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:ana@example.com\r\nATTENDEE;PARTSTAT=TENTATIVE:MAILTO:bob@example.net\r\nATTENDEE;SCHEDULE-AGENT=CLIENT:mailto:c@example.net\r\nEND:VEVENT\r\n",
        );
        assert_eq!(organizer(&o).as_deref(), Some("ana@example.com"));
        assert_eq!(attendees(&o), ["ana@example.com", "bob@example.net"]);
        assert!(is_scheduling_object(&o));
        assert_eq!(
            partstats(&o, &["bob@example.net".into()]),
            [(None, "TENTATIVE".into())]
        );
        let r = reply(&o, &["bob@example.net".into()], true);
        assert_eq!(r.value("METHOD"), Some("REPLY"));
        let att: Vec<&Property> = r.comps[0].props_named("ATTENDEE").collect();
        assert_eq!(att.len(), 1);
        assert_eq!(att[0].param("PARTSTAT"), Some("DECLINED"));
        let mut o2 = o.clone();
        assert!(set_schedule_status(&mut o2, "bob@example.net", "1.1"));
        assert!(!set_schedule_status(&mut o2, "bob@example.net", "1.1"));
        // Answers and delivery notes don't count as changes to send.
        assert_eq!(signature(&o), signature(&o2));
        let i = itip(&o2, "REQUEST");
        assert!(!i.serialize().contains("SCHEDULE-STATUS"));
    }

    #[test]
    fn mail_bits() {
        assert_eq!(header_text("Hello"), "Hello");
        assert_eq!(header_text("Café"), "=?UTF-8?B?Q2Fmw6k=?=");
        assert_eq!(header_text("a\r\nBcc: x"), "aBcc: x");
        assert!(wrap76(&"a".repeat(100)).starts_with(&format!("{}\r\n", "a".repeat(76))));
        assert_eq!(
            mailto("mailto:A@Example.COM").as_deref(),
            Some("a@example.com")
        );
        assert_eq!(mailto("http://x"), None);
    }
}
