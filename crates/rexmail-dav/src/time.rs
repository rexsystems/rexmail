//! Dates, times, durations and time zones as iCalendar writes them.
//!
//! Wall-clock arithmetic is done here on plain numbers (days since
//! 1970-01-01 and seconds of the day); only time zone rules come from
//! jiff, with its bundled IANA database. Zones jiff doesn't know are
//! worked out from the VTIMEZONE the calendar data carries.

use crate::{rrule, vobject::Component};
use std::collections::HashMap;

pub const DAY: i64 = 86_400;

/// A calendar date as days since 1970-01-01.
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = m as i64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// The calendar date of a day number.
pub fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

pub fn is_leap(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || y % 400 == 0
}

pub fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap(y) => 29,
        2 => 28,
        _ => 0,
    }
}

pub fn days_in_year(y: i64) -> u32 {
    if is_leap(y) { 366 } else { 365 }
}

/// 0 = Monday … 6 = Sunday.
pub fn weekday(days: i64) -> u32 {
    // 1970-01-01 was a Thursday.
    (days + 3).rem_euclid(7) as u32
}

/// A wall-clock date and time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Civil {
    pub days: i64,
    /// Seconds since midnight.
    pub secs: u32,
}

impl Civil {
    pub fn new(y: i64, m: u32, d: u32, h: u32, mi: u32, s: u32) -> Self {
        Civil {
            days: days_from_civil(y, m, d),
            secs: h * 3600 + mi * 60 + s,
        }
    }

    /// Seconds since the epoch as if this wall time were UTC.
    pub fn as_secs(self) -> i64 {
        self.days * DAY + self.secs as i64
    }

    pub fn from_secs(t: i64) -> Self {
        Civil {
            days: t.div_euclid(DAY),
            secs: t.rem_euclid(DAY) as u32,
        }
    }

    pub fn ymd(self) -> (i64, u32, u32) {
        civil_from_days(self.days)
    }

    pub fn hms(self) -> (u32, u32, u32) {
        (self.secs / 3600, self.secs / 60 % 60, self.secs % 60)
    }

    pub fn add_secs(self, s: i64) -> Self {
        Self::from_secs(self.as_secs() + s)
    }

    pub fn format_date(self) -> String {
        let (y, m, d) = self.ymd();
        format!("{y:04}{m:02}{d:02}")
    }

    pub fn format(self) -> String {
        let (h, mi, s) = self.hms();
        format!("{}T{h:02}{mi:02}{s:02}", self.format_date())
    }
}

/// Where a DATE-TIME's wall clock is.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Zone {
    Utc,
    /// No zone: the same wall time wherever one is.
    Floating,
    /// A TZID parameter.
    Named(String),
}

/// A DATE or DATE-TIME value.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DateTime {
    pub civil: Civil,
    /// A DATE has no time and no zone.
    pub date_only: bool,
    pub zone: Zone,
}

fn digits(s: &str) -> Option<u32> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// Parses `YYYYMMDD`.
pub fn parse_date(s: &str) -> Option<Civil> {
    if s.len() != 8 {
        return None;
    }
    let y = digits(&s[0..4])? as i64;
    let m = digits(&s[4..6])?;
    let d = digits(&s[6..8])?;
    if !(1..=12).contains(&m) || d == 0 || d > days_in_month(y, m) {
        return None;
    }
    Some(Civil::new(y, m, d, 0, 0, 0))
}

/// Parses `YYYYMMDDTHHMMSS` with an optional `Z`.
pub fn parse_date_time(s: &str) -> Option<(Civil, bool)> {
    let (s, utc) = match s.strip_suffix(['Z', 'z']) {
        Some(s) => (s, true),
        None => (s, false),
    };
    let (date, time) = s.split_once(['T', 't'])?;
    let day = parse_date(date)?;
    if time.len() != 6 {
        return None;
    }
    let h = digits(&time[0..2])?;
    let mi = digits(&time[2..4])?;
    // 60 is a leap second; keep it as the next minute's first.
    let sec = digits(&time[4..6])?;
    if h > 23 || mi > 59 || sec > 60 {
        return None;
    }
    Some((
        Civil {
            days: day.days,
            secs: (h * 3600 + mi * 60 + sec.min(59)),
        },
        utc,
    ))
}

impl DateTime {
    /// Reads a property value given its VALUE and TZID parameters.
    pub fn parse(value: &str, value_type: Option<&str>, tzid: Option<&str>) -> Option<Self> {
        let value = value.trim();
        let is_date = value_type.is_some_and(|t| t.eq_ignore_ascii_case("DATE"))
            || (value.len() == 8 && !value.contains('T'));
        if is_date {
            return Some(DateTime {
                civil: parse_date(value)?,
                date_only: true,
                zone: Zone::Floating,
            });
        }
        let (civil, utc) = parse_date_time(value)?;
        let zone = if utc {
            Zone::Utc
        } else {
            match tzid {
                Some(t) if !t.trim().is_empty() => Zone::Named(t.trim().to_owned()),
                _ => Zone::Floating,
            }
        };
        Some(DateTime {
            civil,
            date_only: false,
            zone,
        })
    }

    pub fn from_prop(p: &crate::vobject::Property) -> Option<Self> {
        Self::parse(&p.value, p.param("VALUE"), p.param("TZID"))
    }

    pub fn utc(t: i64) -> Self {
        DateTime {
            civil: Civil::from_secs(t),
            date_only: false,
            zone: Zone::Utc,
        }
    }

    /// The value as written in iCalendar.
    pub fn format(&self) -> String {
        if self.date_only {
            self.civil.format_date()
        } else if self.zone == Zone::Utc {
            format!("{}Z", self.civil.format())
        } else {
            self.civil.format()
        }
    }
}

/// Formats a UTC time as `YYYYMMDDTHHMMSSZ`.
pub fn format_utc(t: i64) -> String {
    format!("{}Z", Civil::from_secs(t).format())
}

/// Parses a UTC `YYYYMMDDTHHMMSSZ`, as time-range attributes carry it.
pub fn parse_utc(s: &str) -> Option<i64> {
    match parse_date_time(s.trim())? {
        (c, true) => Some(c.as_secs()),
        _ => None,
    }
}

/// Parses a DURATION value, like `-P1DT2H` or `P2W`, into seconds.
/// Days count as 24 hours; nominal days are close enough for what a
/// server needs (time ranges and free-busy).
pub fn parse_duration(s: &str) -> Option<i64> {
    let s = s.trim();
    let (neg, s) = match s.as_bytes().first()? {
        b'-' => (true, &s[1..]),
        b'+' => (false, &s[1..]),
        _ => (false, s),
    };
    let s = s.strip_prefix(['P', 'p'])?;
    let mut total: i64 = 0;
    let mut num = String::new();
    let mut in_time = false;
    let mut any = false;
    for c in s.chars() {
        match c.to_ascii_uppercase() {
            '0'..='9' => num.push(c),
            'T' if num.is_empty() => in_time = true,
            unit => {
                let n: i64 = num.parse().ok()?;
                num.clear();
                any = true;
                let mult = match (unit, in_time) {
                    ('W', false) => 7 * DAY,
                    ('D', false) => DAY,
                    ('H', true) => 3600,
                    ('M', true) => 60,
                    ('S', true) => 1,
                    _ => return None,
                };
                total = total.checked_add(n.checked_mul(mult)?)?;
            }
        }
    }
    if !num.is_empty() || !any {
        return None;
    }
    Some(if neg { -total } else { total })
}

pub fn format_duration(secs: i64) -> String {
    let (neg, mut s) = (secs < 0, secs.unsigned_abs());
    let mut out = String::from(if neg { "-P" } else { "P" });
    let days = s / DAY as u64;
    s %= DAY as u64;
    if days > 0 {
        out.push_str(&format!("{days}D"));
    }
    if s > 0 || days == 0 {
        out.push('T');
        let (h, m, sec) = (s / 3600, s / 60 % 60, s % 60);
        if h > 0 {
            out.push_str(&format!("{h}H"));
        }
        if m > 0 {
            out.push_str(&format!("{m}M"));
        }
        if sec > 0 || (h == 0 && m == 0) {
            out.push_str(&format!("{sec}S"));
        }
    }
    out
}

// ------------------------------------------------------------ time zones

/// One observance of a VTIMEZONE, worked out from its rules.
#[derive(Debug, Clone)]
struct Observance {
    start: Civil,
    offset_from: i64,
    offset_to: i64,
    rule: Option<rrule::Rule>,
    rdates: Vec<Civil>,
}

/// A zone built from a VTIMEZONE component.
#[derive(Debug, Clone)]
pub struct VTimezone {
    observances: Vec<Observance>,
}

fn parse_offset(s: &str) -> Option<i64> {
    let s = s.trim();
    let (sign, rest) = match s.as_bytes().first()? {
        b'+' => (1, &s[1..]),
        b'-' => (-1, &s[1..]),
        _ => return None,
    };
    if rest.len() != 4 && rest.len() != 6 {
        return None;
    }
    let h = digits(&rest[0..2])? as i64;
    let m = digits(&rest[2..4])? as i64;
    let sec = if rest.len() == 6 {
        digits(&rest[4..6])? as i64
    } else {
        0
    };
    Some(sign * (h * 3600 + m * 60 + sec))
}

impl VTimezone {
    pub fn from_component(c: &Component) -> Option<Self> {
        let mut observances = Vec::new();
        for o in &c.comps {
            if !matches!(o.name.as_str(), "STANDARD" | "DAYLIGHT") {
                continue;
            }
            let start = DateTime::from_prop(o.prop("DTSTART")?)?.civil;
            let offset_from = parse_offset(o.value("TZOFFSETFROM")?)?;
            let offset_to = parse_offset(o.value("TZOFFSETTO")?)?;
            // Real zone rules change at most monthly; anything finer would
            // only make every time conversion slow.
            let rule = o
                .value("RRULE")
                .and_then(|r| rrule::Rule::parse(r).ok())
                .filter(|r| r.freq >= rrule::Freq::Monthly);
            let mut rdates = Vec::new();
            for p in o.props_named("RDATE") {
                for v in p.value.split(',') {
                    if let Some(d) = DateTime::parse(v, p.param("VALUE"), None) {
                        rdates.push(d.civil);
                    }
                }
            }
            observances.push(Observance {
                start,
                offset_from,
                offset_to,
                rule,
                rdates,
            });
        }
        if observances.is_empty() {
            None
        } else {
            Some(VTimezone { observances })
        }
    }

    /// The UTC offset in force at UTC time `t`.
    pub fn offset_at(&self, t: i64) -> i64 {
        let mut best: Option<(i64, i64)> = None;
        let mut earliest: Option<(i64, i64)> = None;
        for o in &self.observances {
            // Onsets are wall times in the offset before the change.
            let to_utc = |c: Civil| c.as_secs() - o.offset_from;
            let mut consider = |onset: i64| {
                if earliest.is_none_or(|(e, _)| onset < e) {
                    earliest = Some((onset, o.offset_from));
                }
                if onset <= t && best.is_none_or(|(b, _)| onset > b) {
                    best = Some((onset, o.offset_to));
                }
            };
            consider(to_utc(o.start));
            for r in &o.rdates {
                consider(to_utc(*r));
            }
            if let Some(rule) = &o.rule {
                // The last onset at or before t: look a year and a bit back.
                let from = Civil::from_secs(t - 400 * DAY);
                let until = Civil::from_secs(t + 2 * DAY);
                for c in rule.occurrences(o.start, from, until, 64) {
                    consider(to_utc(c));
                }
            }
        }
        match (best, earliest) {
            (Some((_, off)), _) => off,
            (None, Some((_, off))) => off,
            (None, None) => 0,
        }
    }

    /// UTC time of a wall-clock time in this zone.
    pub fn to_utc(&self, c: Civil) -> i64 {
        let local = c.as_secs();
        let guess = local - self.offset_at(local);
        local - self.offset_at(guess)
    }
}

/// Turns wall-clock times into UTC, knowing the VTIMEZONEs of one
/// calendar object and a zone for floating times.
pub struct Zones {
    custom: HashMap<String, VTimezone>,
    known: HashMap<String, Option<jiff::tz::TimeZone>>,
    floating: Option<jiff::tz::TimeZone>,
    floating_custom: Option<VTimezone>,
}

/// Finds an IANA zone for a TZID, also inside prefixed names like
/// `/mozilla.org/20050126_1/Europe/Berlin`.
pub fn iana_zone(tzid: &str) -> Option<jiff::tz::TimeZone> {
    let tzid = tzid.trim().trim_matches('"');
    if tzid.is_empty() || tzid.len() > 128 {
        return None;
    }
    if let Ok(z) = jiff::tz::TimeZone::get(tzid) {
        return Some(z);
    }
    let parts: Vec<&str> = tzid.split('/').filter(|p| !p.is_empty()).collect();
    for take in [3, 2, 1] {
        if parts.len() > take {
            let name = parts[parts.len() - take..].join("/");
            if let Ok(z) = jiff::tz::TimeZone::get(&name) {
                return Some(z);
            }
        }
    }
    None
}

fn jiff_to_utc(z: &jiff::tz::TimeZone, c: Civil) -> Option<i64> {
    let (y, m, d) = c.ymd();
    let (h, mi, s) = c.hms();
    let dt = jiff::civil::DateTime::new(
        i16::try_from(y).ok()?,
        m as i8,
        d as i8,
        h as i8,
        mi as i8,
        s as i8,
        0,
    )
    .ok()?;
    let ts = z.to_ambiguous_timestamp(dt).compatible().ok()?;
    Some(ts.as_second())
}

fn jiff_offset(z: &jiff::tz::TimeZone, t: i64) -> i64 {
    match jiff::Timestamp::from_second(t) {
        Ok(ts) => z.to_offset(ts).seconds() as i64,
        Err(_) => 0,
    }
}

impl Zones {
    /// `cal` is the VCALENDAR holding the object's VTIMEZONEs; `floating`
    /// the zone to read floating times in (a calendar's time zone).
    pub fn new(cal: Option<&Component>, floating: Option<&Component>) -> Self {
        let mut custom = HashMap::new();
        if let Some(cal) = cal {
            for tz in cal.comps_named("VTIMEZONE") {
                if let (Some(id), Some(z)) = (tz.value("TZID"), VTimezone::from_component(tz)) {
                    custom.insert(id.trim().to_owned(), z);
                }
            }
        }
        let mut floating_zone = None;
        let mut floating_custom = None;
        if let Some(f) = floating
            && let Some(tz) = f.comps_named("VTIMEZONE").next()
        {
            floating_zone = tz.value("TZID").and_then(iana_zone);
            if floating_zone.is_none() {
                floating_custom = VTimezone::from_component(tz);
            }
        }
        Zones {
            custom,
            known: HashMap::new(),
            floating: floating_zone,
            floating_custom,
        }
    }

    /// UTC seconds of a DATE or DATE-TIME. Dates are midnight of the
    /// floating zone.
    pub fn to_utc(&mut self, dt: &DateTime) -> i64 {
        self.civil_to_utc(
            dt.civil,
            if dt.date_only {
                &Zone::Floating
            } else {
                &dt.zone
            },
        )
    }

    pub fn civil_to_utc(&mut self, c: Civil, zone: &Zone) -> i64 {
        match zone {
            Zone::Utc => c.as_secs(),
            Zone::Floating => match (&self.floating, &self.floating_custom) {
                (Some(z), _) => jiff_to_utc(z, c).unwrap_or(c.as_secs()),
                (None, Some(v)) => v.to_utc(c),
                (None, None) => c.as_secs(),
            },
            Zone::Named(id) => {
                let known = self
                    .known
                    .entry(id.clone())
                    .or_insert_with(|| iana_zone(id))
                    .clone();
                if let Some(z) = known {
                    return jiff_to_utc(&z, c).unwrap_or(c.as_secs());
                }
                match self.custom.get(id) {
                    Some(v) => v.to_utc(c),
                    None => c.as_secs(),
                }
            }
        }
    }

    /// The wall-clock time in `zone` of UTC time `t`.
    pub fn from_utc(&mut self, t: i64, zone: &Zone) -> Civil {
        let off = match zone {
            Zone::Utc => 0,
            Zone::Floating => match (&self.floating, &self.floating_custom) {
                (Some(z), _) => jiff_offset(z, t),
                (None, Some(v)) => v.offset_at(t),
                (None, None) => 0,
            },
            Zone::Named(id) => {
                let known = self
                    .known
                    .entry(id.clone())
                    .or_insert_with(|| iana_zone(id))
                    .clone();
                match known {
                    Some(z) => jiff_offset(&z, t),
                    None => self.custom.get(id).map(|v| v.offset_at(t)).unwrap_or(0),
                }
            }
        };
        Civil::from_secs(t + off)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn civil_round_trip() {
        for d in [-800_000, -1, 0, 1, 59, 10_957, 20_000, 2_932_896] {
            let (y, m, dd) = civil_from_days(d);
            assert_eq!(days_from_civil(y, m, dd), d);
        }
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(weekday(days_from_civil(2026, 12, 12)), 5, "a Saturday");
    }

    #[test]
    fn parses_values() {
        let d = DateTime::parse("20261212", None, None).unwrap();
        assert!(d.date_only);
        let t = DateTime::parse("20261212T101500Z", None, None).unwrap();
        assert_eq!(t.zone, Zone::Utc);
        assert_eq!(t.format(), "20261212T101500Z");
        let n = DateTime::parse("20261212T101500", None, Some("Europe/Bucharest")).unwrap();
        assert_eq!(n.zone, Zone::Named("Europe/Bucharest".into()));
        assert!(DateTime::parse("20261332", None, None).is_none());
        assert!(DateTime::parse("20260229", None, None).is_none());
        assert!(DateTime::parse("20261212T250000", None, None).is_none());
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("PT1H30M"), Some(5400));
        assert_eq!(parse_duration("-P1D"), Some(-DAY));
        assert_eq!(parse_duration("P2W"), Some(14 * DAY));
        assert_eq!(parse_duration("P1DT1S"), Some(DAY + 1));
        assert_eq!(parse_duration("P"), None);
        assert_eq!(parse_duration("PT1D"), None);
        assert_eq!(parse_duration("1H"), None);
        assert_eq!(format_duration(DAY + 3661), "P1DT1H1M1S");
        assert_eq!(format_duration(0), "PT0S");
    }

    #[test]
    fn iana_and_prefixed_zones() {
        let mut z = Zones::new(None, None);
        let summer = DateTime::parse("20260701T120000", None, Some("Europe/Berlin")).unwrap();
        assert_eq!(
            z.to_utc(&summer),
            Civil::new(2026, 7, 1, 10, 0, 0).as_secs()
        );
        let moz = DateTime::parse(
            "20260101T120000",
            None,
            Some("/mozilla.org/20050126_1/Europe/Berlin"),
        )
        .unwrap();
        assert_eq!(z.to_utc(&moz), Civil::new(2026, 1, 1, 11, 0, 0).as_secs());
    }

    #[test]
    fn custom_vtimezone() {
        let data = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:My Zone\r\n\
BEGIN:STANDARD\r\nDTSTART:19701025T030000\r\nTZOFFSETFROM:+0200\r\nTZOFFSETTO:+0100\r\n\
RRULE:FREQ=YEARLY;BYMONTH=10;BYDAY=-1SU\r\nEND:STANDARD\r\n\
BEGIN:DAYLIGHT\r\nDTSTART:19700329T020000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0200\r\n\
RRULE:FREQ=YEARLY;BYMONTH=3;BYDAY=-1SU\r\nEND:DAYLIGHT\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let cal = &crate::vobject::parse(data).unwrap()[0];
        let mut z = Zones::new(Some(cal), None);
        let summer = DateTime::parse("20260701T120000", None, Some("My Zone")).unwrap();
        assert_eq!(
            z.to_utc(&summer),
            Civil::new(2026, 7, 1, 10, 0, 0).as_secs()
        );
        let winter = DateTime::parse("20261201T120000", None, Some("My Zone")).unwrap();
        assert_eq!(
            z.to_utc(&winter),
            Civil::new(2026, 12, 1, 11, 0, 0).as_secs()
        );
        let back = z.from_utc(
            Civil::new(2026, 7, 1, 10, 0, 0).as_secs(),
            &Zone::Named("My Zone".into()),
        );
        assert_eq!(back, Civil::new(2026, 7, 1, 12, 0, 0));
    }

    #[test]
    fn absurd_zone_rules_are_ignored() {
        let data = "BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Busy\r\n\
BEGIN:STANDARD\r\nDTSTART:19700101T000000\r\nTZOFFSETFROM:+0100\r\nTZOFFSETTO:+0100\r\n\
RRULE:FREQ=SECONDLY;COUNT=100000000\r\nEND:STANDARD\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n";
        let cal = &crate::vobject::parse(data).unwrap()[0];
        let mut z = Zones::new(Some(cal), None);
        let t = DateTime::parse("20260701T120000", None, Some("Busy")).unwrap();
        let started = std::time::Instant::now();
        for _ in 0..1000 {
            assert_eq!(z.to_utc(&t), Civil::new(2026, 7, 1, 11, 0, 0).as_secs());
        }
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }
}
