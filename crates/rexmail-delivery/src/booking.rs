//! Resource accounts (rooms, equipment) answering meeting invitations by
//! themselves.
//!
//! Only invitations from people on this server are answered, and only
//! when the organizer named in the invitation is the account that signed
//! in to send it. An outside sender could otherwise book rooms, or make
//! the server send replies to any address written into an invitation.
//! Everything else, recurring meetings included, waits in the resource's
//! inbox for whoever looks after it.

use jiff::{civil, tz::TimeZone};
use mail_parser::MessageParser;
use rexmail_store::{Booking, BookingOutcome, Resource, ResourceBooking, Store, now, time};
use tracing::info;

/// The parts of one invitation a resource needs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Invitation {
    pub method: String,
    pub uid: String,
    pub sequence: i64,
    pub starts: i64,
    pub ends: i64,
    pub summary: String,
    pub organizer: String,
    pub attendees: Vec<String>,
    pub recurring: bool,
    /// The lines copied into the reply as they came.
    dtstart_line: String,
    dtend_line: Option<String>,
    organizer_line: String,
}

/// The calendar part of a message, if it has one.
fn calendar_text(message: &[u8]) -> Option<String> {
    let parsed = MessageParser::default().parse(message)?;
    let part = parsed
        .parts()
        .find(|p| p.is_content_type("text", "calendar"))?;
    if part.decoded_len() > 256 * 1024 {
        return None;
    }
    Some(part.text()?.into_owned())
}

/// Joins folded lines back together (RFC 5545, 3.1).
fn unfold(text: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in text.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = raw.strip_prefix([' ', '\t'])
            && let Some(last) = lines.last_mut()
        {
            last.push_str(rest);
        } else if !raw.is_empty() {
            lines.push(raw.to_owned());
        }
    }
    lines
}

/// A content line split into its name, its parameters and its value.
type Line<'a> = (String, Vec<(String, String)>, &'a str);

/// Splits `NAME;PARAM=x:value` into the name, its parameters and the value.
fn split_line(line: &str) -> Option<Line<'_>> {
    // The value starts at the first colon outside a quoted parameter.
    let mut quoted = false;
    let mut colon = None;
    for (i, c) in line.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ':' if !quoted => {
                colon = Some(i);
                break;
            }
            _ => {}
        }
    }
    let colon = colon?;
    let (head, value) = (&line[..colon], &line[colon + 1..]);
    let mut parts = head.split(';');
    let name = parts.next()?.to_ascii_uppercase();
    let params = parts
        .filter_map(|p| {
            let (k, v) = p.split_once('=')?;
            Some((k.to_ascii_uppercase(), v.trim_matches('"').to_owned()))
        })
        .collect();
    Some((name, params, value))
}

fn mailto(value: &str) -> Option<String> {
    let v = value.trim();
    let addr = v
        .strip_prefix("mailto:")
        .or_else(|| v.strip_prefix("MAILTO:"))
        .unwrap_or(v);
    (addr.contains('@') && !addr.contains(['\r', '\n', '<', '>', ' ']))
        .then(|| addr.to_ascii_lowercase())
}

/// A DTSTART or DTEND as a Unix time: UTC with a Z, in the named zone
/// with TZID, as a whole day with VALUE=DATE, and as UTC when floating.
fn parse_time(params: &[(String, String)], value: &str) -> Option<i64> {
    let v = value.trim();
    let digits = |s: &str| s.chars().all(|c| c.is_ascii_digit());
    let date = |s: &str| -> Option<civil::Date> {
        if s.len() != 8 || !digits(s) {
            return None;
        }
        civil::Date::new(
            s[0..4].parse().ok()?,
            s[4..6].parse().ok()?,
            s[6..8].parse().ok()?,
        )
        .ok()
    };
    let (dt, utc) = if v.len() == 8 {
        (date(v)?.at(0, 0, 0, 0), true)
    } else {
        let (d, t) = v.split_once('T')?;
        let (t, utc) = match t.strip_suffix('Z') {
            Some(t) => (t, true),
            None => (t, false),
        };
        if t.len() != 6 || !digits(t) {
            return None;
        }
        let time = civil::Time::new(
            t[0..2].parse().ok()?,
            t[2..4].parse().ok()?,
            t[4..6].parse().ok()?,
            0,
        )
        .ok()?;
        (date(d)?.to_datetime(time), utc)
    };
    let zone = match params.iter().find(|(k, _)| k == "TZID") {
        Some((_, name)) if !utc => TimeZone::get(name).ok()?,
        _ => TimeZone::UTC,
    };
    Some(zone.to_timestamp(dt).ok()?.as_second())
}

/// `PT1H30M`, `P1D` and the like, in seconds.
fn parse_duration(value: &str) -> Option<i64> {
    let v = value.trim().strip_prefix('+').unwrap_or(value.trim());
    let v = v.strip_prefix('P')?;
    let (mut total, mut n, mut in_time) = (0i64, 0i64, false);
    for c in v.chars() {
        match c {
            '0'..='9' => n = n.checked_mul(10)?.checked_add(c as i64 - '0' as i64)?,
            'T' => in_time = true,
            'W' => (total, n) = (total + n * 7 * 86_400, 0),
            'D' => (total, n) = (total + n * 86_400, 0),
            'H' if in_time => (total, n) = (total + n * 3600, 0),
            'M' if in_time => (total, n) = (total + n * 60, 0),
            'S' if in_time => (total, n) = (total + n, 0),
            _ => return None,
        }
    }
    Some(total)
}

/// Reads the first event of a calendar object.
pub(crate) fn parse(text: &str) -> Option<Invitation> {
    let mut method = String::new();
    let mut inv = Invitation {
        method: String::new(),
        uid: String::new(),
        sequence: 0,
        starts: 0,
        ends: 0,
        summary: String::new(),
        organizer: String::new(),
        attendees: Vec::new(),
        recurring: false,
        dtstart_line: String::new(),
        dtend_line: None,
        organizer_line: String::new(),
    };
    let (mut in_event, mut seen_event, mut depth) = (false, false, 0usize);
    let (mut start, mut end, mut duration) = (None, None, None);
    for line in unfold(text) {
        let Some((name, params, value)) = split_line(&line) else {
            continue;
        };
        match name.as_str() {
            "BEGIN" => {
                if value.eq_ignore_ascii_case("VEVENT") && !seen_event && depth == 1 {
                    in_event = true;
                    seen_event = true;
                }
                depth += 1;
                continue;
            }
            "END" => {
                depth = depth.saturating_sub(1);
                if value.eq_ignore_ascii_case("VEVENT") {
                    in_event = false;
                }
                continue;
            }
            "METHOD" if depth == 1 => method = value.trim().to_ascii_uppercase(),
            _ => {}
        }
        // Only the event's own lines, not those of an alarm inside it.
        if !in_event || depth != 2 {
            continue;
        }
        match name.as_str() {
            "UID" => inv.uid = value.trim().to_owned(),
            "SEQUENCE" => inv.sequence = value.trim().parse().unwrap_or(0),
            "SUMMARY" => {
                inv.summary = value
                    .replace("\\n", " ")
                    .replace("\\,", ",")
                    .replace("\\;", ";")
                    .replace("\\\\", "\\")
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(200)
                    .collect()
            }
            "DTSTART" => {
                start = parse_time(&params, value);
                inv.dtstart_line = line.clone();
            }
            "DTEND" => {
                end = parse_time(&params, value);
                inv.dtend_line = Some(line.clone());
            }
            "DURATION" => duration = parse_duration(value),
            "ORGANIZER" => {
                inv.organizer = mailto(value)?;
                inv.organizer_line = line.clone();
            }
            "ATTENDEE" => inv.attendees.extend(mailto(value)),
            "RRULE" | "RDATE" => inv.recurring = true,
            _ => {}
        }
    }
    inv.method = method;
    inv.starts = start?;
    inv.ends = match (end, duration) {
        (Some(e), _) => e,
        (None, Some(d)) => inv.starts + d,
        // A whole day when DTSTART is a date, an instant otherwise.
        (None, None) if inv.dtstart_line.contains("VALUE=DATE") => inv.starts + 86_400,
        (None, None) => inv.starts,
    };
    if inv.uid.is_empty() || inv.uid.len() > 500 || inv.ends < inv.starts {
        return None;
    }
    Some(inv)
}

/// Escapes text for an iCalendar value.
fn ical_text(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace(';', "\\;")
        .replace(',', "\\,")
        .replace('\n', "\\n")
}

/// The reply a resource sends the organizer.
pub(crate) fn reply(
    hostname: &str,
    resource: &str,
    name: &str,
    inv: &Invitation,
    accepted: bool,
) -> Vec<u8> {
    let partstat = if accepted { "ACCEPTED" } else { "DECLINED" };
    let stamp = {
        let t = jiff::Timestamp::from_second(now()).unwrap_or(jiff::Timestamp::UNIX_EPOCH);
        t.strftime("%Y%m%dT%H%M%SZ").to_string()
    };
    let cn = if name.is_empty() {
        String::new()
    } else {
        format!(";CN=\"{}\"", name.replace(['"', '\r', '\n'], ""))
    };
    let mut ics = format!(
        "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//rexmail//resource booking//EN\r\n\
         METHOD:REPLY\r\nBEGIN:VEVENT\r\nUID:{}\r\nSEQUENCE:{}\r\nDTSTAMP:{stamp}\r\n{}\r\n",
        inv.uid, inv.sequence, inv.dtstart_line
    );
    if let Some(l) = &inv.dtend_line {
        ics.push_str(l);
        ics.push_str("\r\n");
    }
    ics.push_str(&format!(
        "{}\r\nATTENDEE;PARTSTAT={partstat}{cn}:mailto:{resource}\r\nSUMMARY:{}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n",
        inv.organizer_line,
        ical_text(&inv.summary)
    ));
    let (verb, text) = if accepted {
        (
            "Accepted",
            format!("{resource} is booked for this meeting."),
        )
    } else {
        (
            "Declined",
            format!(
                "{resource} is already booked at that time. Pick another time or another room."
            ),
        )
    };
    let subject: String = format!("{verb}: {}", inv.summary)
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let boundary = format!("rexmail-booking-{}", now());
    format!(
        "From: {resource}\r\nTo: {}\r\nSubject: =?utf-8?B?{}?=\r\nDate: {}\r\n\
         Message-ID: <booking.{}.{}@{hostname}>\r\nAuto-Submitted: auto-replied\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/alternative; boundary=\"{boundary}\"\r\n\r\n\
         --{boundary}\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n{text}\r\n\
         --{boundary}\r\nContent-Type: text/calendar; charset=utf-8; method=REPLY\r\n\r\n{ics}\
         --{boundary}--\r\n",
        inv.organizer,
        b64(subject.as_bytes()),
        time::rfc5322(now()),
        now(),
        inv.sequence,
    )
    .into_bytes()
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Answers an invitation sent to a resource, when the resource books by
/// itself and the invitation comes from an organizer on this server who
/// sent it while signed in. Returns the reply to deliver and to whom.
pub(crate) fn answer(
    st: &Store,
    hostname: &str,
    resource_id: i64,
    resource: &Resource,
    sender_account: i64,
    message: &[u8],
) -> rexmail_store::Result<Option<(i64, Vec<u8>)>> {
    if resource.booking == Booking::Manual {
        return Ok(None);
    }
    let Some(inv) = calendar_text(message).as_deref().and_then(parse) else {
        return Ok(None);
    };
    // The organizer has to be the signed-in sender.
    if st.resolve_recipient(&inv.organizer)? != Some(sender_account) {
        return Ok(None);
    }
    let Some(info) = st.account_info(resource_id)? else {
        return Ok(None);
    };
    let mine = st.account_addresses(resource_id)?;
    let invited = inv.attendees.iter().any(|a| {
        a.eq_ignore_ascii_case(&info.address) || mine.iter().any(|m| m.eq_ignore_ascii_case(a))
    });
    if !invited {
        return Ok(None);
    }
    match inv.method.as_str() {
        "CANCEL" => {
            if st.cancel_resource_booking(resource_id, &inv.uid, &inv.organizer)? {
                info!(resource = info.address, uid = inv.uid, "booking cancelled");
            }
            Ok(None)
        }
        "REQUEST" if !inv.recurring => {
            let outcome = st.book_resource(
                resource_id,
                &ResourceBooking {
                    uid: inv.uid.clone(),
                    starts: inv.starts,
                    ends: inv.ends,
                    organizer: inv.organizer.clone(),
                    summary: inv.summary.clone(),
                    sequence: inv.sequence,
                },
                resource.booking == Booking::AcceptIfFree,
            )?;
            let accepted = match outcome {
                BookingOutcome::Accepted => true,
                BookingOutcome::Busy => false,
                BookingOutcome::Stale => return Ok(None),
            };
            info!(
                resource = info.address,
                uid = inv.uid,
                accepted,
                "invitation answered"
            );
            Ok(Some((
                sender_account,
                reply(hostname, &info.address, &info.display_name, &inv, accepted),
            )))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INVITE: &str = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Bucharest\r\nBEGIN:STANDARD\r\nDTSTART:19701025T040000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nBEGIN:VEVENT\r\nUID:abc-123\r\nSEQUENCE:2\r\nDTSTART;TZID=Europe/Bucharest:20261215T100000\r\nDURATION:PT1H30M\r\nSUMMARY:Planning\\, Q1\r\nORGANIZER;CN=Ana:mailto:ana@example.com\r\nATTENDEE;CN=\"Room: one\";RSVP=TRUE:mailto:ROOM1@example.com\r\n ATTENDEE-NOT-REALLY\r\nBEGIN:VALARM\r\nDTSTART:20000101T000000Z\r\nEND:VALARM\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";

    #[test]
    fn reads_an_invitation() {
        let inv = parse(INVITE).unwrap();
        assert_eq!(inv.method, "REQUEST");
        assert_eq!(inv.uid, "abc-123");
        assert_eq!(inv.sequence, 2);
        assert_eq!(inv.summary, "Planning, Q1");
        assert_eq!(inv.organizer, "ana@example.com");
        // 10:00 in Bucharest in December is 08:00 UTC.
        assert_eq!(inv.starts, 1_797_321_600);
        assert_eq!(inv.ends - inv.starts, 5400);
        assert!(!inv.recurring);
        // The folded line belongs to the attendee before it.
        assert_eq!(inv.attendees.len(), 1);
    }

    #[test]
    fn times_and_durations() {
        assert_eq!(parse_time(&[], "19700102T000000Z"), Some(86_400));
        assert_eq!(parse_time(&[], "19700102"), Some(86_400));
        assert_eq!(
            parse_time(&[("TZID".into(), "Nowhere/Land".into())], "19700102T000000"),
            None
        );
        assert_eq!(parse_time(&[], "1970-01-02"), None);
        assert_eq!(parse_duration("P1DT2H"), Some(93_600));
        assert_eq!(parse_duration("PT15M"), Some(900));
        assert_eq!(parse_duration("1H"), None);
    }

    #[test]
    fn the_reply_names_the_answer() {
        let inv = parse(INVITE).unwrap();
        let r = String::from_utf8(reply(
            "mail.example.com",
            "room1@example.com",
            "Room \"one\"",
            &inv,
            false,
        ))
        .unwrap();
        assert!(r.contains("METHOD:REPLY"));
        assert!(r.contains("ATTENDEE;PARTSTAT=DECLINED;CN=\"Room one\":mailto:room1@example.com"));
        assert!(r.contains("DTSTART;TZID=Europe/Bucharest:20261215T100000"));
        assert!(r.contains("To: ana@example.com"));
        assert!(r.contains("SUMMARY:Planning\\, Q1"));
        assert_eq!(b64(b"Ma"), "TWE=");
    }
}
