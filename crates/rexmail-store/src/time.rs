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
}
