//! Small date helpers, so the protocol crates need no calendar library.

/// (year, month 1-12, day 1-31) for days since 1970-01-01.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    // Howard Hinnant's algorithm.
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let mp = if m > 2 { m - 3 } else { m + 9 } as i64;
    let doy = (153 * mp + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const WEEKDAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];

fn split(ts: i64) -> (i64, u32, u32, i64, i64, i64, usize) {
    let days = ts.div_euclid(86_400);
    let secs = ts.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    (
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        days.rem_euclid(7) as usize,
    )
}

/// RFC 5322 date in UTC, e.g. `Sat, 12 Dec 2026 14:40:00 +0000`.
pub fn rfc5322(ts: i64) -> String {
    let (y, m, d, hh, mm, ss, wd) = split(ts);
    format!(
        "{}, {d} {} {y} {hh:02}:{mm:02}:{ss:02} +0000",
        WEEKDAYS[wd],
        MONTHS[m as usize - 1]
    )
}

/// RFC 3339 date in UTC as JMAP writes it, e.g. `2026-12-12T14:40:00Z`.
pub fn utc_date(ts: i64) -> String {
    let (y, m, d, hh, mm, ss, _) = split(ts);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

/// Parses an RFC 3339 date-time (`2026-12-12T14:40:00Z`, `...+02:00`,
/// fractions of a second allowed) to Unix time.
pub fn parse_utc_date(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() < 20 || b[4] != b'-' || b[7] != b'-' || !matches!(b[10], b'T' | b't') {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let t = s.get(r)?;
        t.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| t.parse().ok())?
    };
    let (y, m, d) = (num(0..4)?, num(5..7)? as u32, num(8..10)? as u32);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if b[13] != b':' || b[16] != b':' || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    if hh > 23 || mm > 59 || ss > 60 {
        return None;
    }
    let mut rest = &s[19..];
    if let Some(r) = rest.strip_prefix('.') {
        let n = r.bytes().take_while(u8::is_ascii_digit).count();
        if n == 0 {
            return None;
        }
        rest = &r[n..];
    }
    let offset = match rest {
        "Z" | "z" => 0,
        _ if rest.len() == 6 && rest.as_bytes()[3] == b':' => {
            let sign = match rest.as_bytes()[0] {
                b'+' => 1,
                b'-' => -1,
                _ => return None,
            };
            let oh: i64 = rest[1..3].parse().ok()?;
            let om: i64 = rest[4..6].parse().ok()?;
            sign * (oh * 3600 + om * 60)
        }
        _ => return None,
    };
    Some(days_from_civil(y, m, d) * 86_400 + hh * 3600 + mm * 60 + ss - offset)
}

/// IMAP date-time, e.g. `12-Dec-2026 14:40:00 +0000`.
pub fn imap_datetime(ts: i64) -> String {
    let (y, m, d, hh, mm, ss, _) = split(ts);
    format!(
        "{d:02}-{}-{y} {hh:02}:{mm:02}:{ss:02} +0000",
        MONTHS[m as usize - 1]
    )
}

/// Parses an IMAP date (`12-Dec-2026`) to the Unix time of its midnight UTC.
pub fn parse_imap_date(s: &str) -> Option<i64> {
    let mut it = s.trim_matches('"').split('-');
    let d: u32 = it.next()?.trim().parse().ok()?;
    let mon = it.next()?;
    let y: i64 = it.next()?.get(..4)?.parse().ok()?;
    let m = MONTHS.iter().position(|x| x.eq_ignore_ascii_case(mon))? as u32 + 1;
    if !(1..=31).contains(&d) {
        return None;
    }
    Some(days_from_civil(y, m, d) * 86_400)
}

/// Parses an IMAP date-time (`12-Dec-2026 14:40:00 +0200`).
pub fn parse_imap_datetime(s: &str) -> Option<i64> {
    let s = s.trim_matches('"').trim();
    let (date, rest) = s.split_once(' ')?;
    let base = parse_imap_date(date)?;
    let (time, zone) = rest.trim().split_once(' ')?;
    let mut t = time.split(':');
    let hh: i64 = t.next()?.parse().ok()?;
    let mm: i64 = t.next()?.parse().ok()?;
    let ss: i64 = t.next()?.parse().ok()?;
    let sign = match zone.as_bytes().first()? {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let zh: i64 = zone.get(1..3)?.parse().ok()?;
    let zm: i64 = zone.get(3..5)?.parse().ok()?;
    Some(base + hh * 3600 + mm * 60 + ss - sign * (zh * 3600 + zm * 60))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats() {
        // 2026-12-12 14:40:00 UTC
        let ts = 1_797_086_400;
        assert_eq!(rfc5322(ts), "Sat, 12 Dec 2026 14:40:00 +0000");
        assert_eq!(imap_datetime(ts), "12-Dec-2026 14:40:00 +0000");
        assert_eq!(rfc5322(0), "Thu, 1 Jan 1970 00:00:00 +0000");
    }

    #[test]
    fn parses() {
        let ts = 1_797_086_400;
        assert_eq!(parse_imap_datetime("12-Dec-2026 16:40:00 +0200"), Some(ts));
        assert_eq!(
            parse_imap_date("12-dec-2026"),
            Some(ts - 14 * 3600 - 40 * 60)
        );
        assert_eq!(parse_imap_date("31-Foo-2026"), None);
    }

    #[test]
    fn utc_dates_round_trip() {
        assert_eq!(utc_date(1_797_086_400), "2026-12-12T14:40:00Z");
        assert_eq!(parse_utc_date("2026-12-12T14:40:00Z"), Some(1_797_086_400));
        assert_eq!(
            parse_utc_date("2026-12-12T16:40:00.123+02:00"),
            Some(1_797_086_400)
        );
        assert_eq!(parse_utc_date("2026-12-12 14:40:00Z"), None);
        assert_eq!(parse_utc_date("2026-13-12T14:40:00Z"), None);
    }
}
