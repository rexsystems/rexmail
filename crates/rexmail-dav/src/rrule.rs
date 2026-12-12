//! Recurrence rules (RFC 5545 section 3.3.10): every FREQ and BYxxx part,
//! with BYSETPOS, COUNT, UNTIL and WKST.
//!
//! Occurrences are wall-clock times in the zone of DTSTART; callers turn
//! them into UTC one by one, so a daily 09:00 meeting stays at 09:00 across
//! daylight saving changes. Every walk is bounded, so a rule like
//! `FREQ=SECONDLY` can't keep the server busy.

use crate::time::{
    Civil, DAY, civil_from_days, days_from_civil, days_in_month, days_in_year, weekday,
};

/// Most periods one walk looks at.
const MAX_PERIODS: u32 = 500_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Freq {
    Secondly,
    Minutely,
    Hourly,
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Until {
    /// A UTC time.
    Utc(i64),
    /// A wall-clock time in DTSTART's zone (or a DATE, as its last second).
    Local(Civil),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub freq: Freq,
    pub interval: u32,
    pub count: Option<u32>,
    pub until: Option<Until>,
    pub by_second: Vec<u32>,
    pub by_minute: Vec<u32>,
    pub by_hour: Vec<u32>,
    /// (ordinal, weekday 0 = Monday); ordinal 0 means every one.
    pub by_day: Vec<(i32, u32)>,
    pub by_month_day: Vec<i32>,
    pub by_year_day: Vec<i32>,
    pub by_week_no: Vec<i32>,
    pub by_month: Vec<u32>,
    pub by_set_pos: Vec<i32>,
    pub wkst: u32,
}

fn parse_weekday(s: &str) -> Option<u32> {
    Some(match s.to_ascii_uppercase().as_str() {
        "MO" => 0,
        "TU" => 1,
        "WE" => 2,
        "TH" => 3,
        "FR" => 4,
        "SA" => 5,
        "SU" => 6,
        _ => return None,
    })
}

fn list<T>(v: &str, part: &str, f: impl Fn(&str) -> Option<T>) -> Result<Vec<T>, String> {
    let out: Option<Vec<T>> = v.split(',').map(|x| f(x.trim())).collect();
    match out {
        Some(o) if !o.is_empty() && o.len() <= 366 => Ok(o),
        _ => Err(format!("{part}={v} isn't valid")),
    }
}

fn int_in(s: &str, lo: i32, hi: i32, nonzero: bool) -> Option<i32> {
    let n: i32 = s.parse().ok()?;
    if n < lo || n > hi || (nonzero && n == 0) {
        return None;
    }
    Some(n)
}

impl Rule {
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut freq = None;
        let mut r = Rule {
            freq: Freq::Daily,
            interval: 1,
            count: None,
            until: None,
            by_second: vec![],
            by_minute: vec![],
            by_hour: vec![],
            by_day: vec![],
            by_month_day: vec![],
            by_year_day: vec![],
            by_week_no: vec![],
            by_month: vec![],
            by_set_pos: vec![],
            wkst: 0,
        };
        for part in s.trim().split(';').filter(|p| !p.is_empty()) {
            let (k, v) = part
                .split_once('=')
                .ok_or_else(|| format!("{part:?} has no value"))?;
            let k = k.trim().to_ascii_uppercase();
            let v = v.trim();
            match k.as_str() {
                "FREQ" => {
                    freq = Some(match v.to_ascii_uppercase().as_str() {
                        "SECONDLY" => Freq::Secondly,
                        "MINUTELY" => Freq::Minutely,
                        "HOURLY" => Freq::Hourly,
                        "DAILY" => Freq::Daily,
                        "WEEKLY" => Freq::Weekly,
                        "MONTHLY" => Freq::Monthly,
                        "YEARLY" => Freq::Yearly,
                        _ => return Err(format!("FREQ={v} isn't valid")),
                    })
                }
                "INTERVAL" => {
                    r.interval = int_in(v, 1, 1_000_000, true)
                        .ok_or_else(|| format!("INTERVAL={v} isn't valid"))?
                        as u32
                }
                "COUNT" => {
                    r.count = Some(
                        int_in(v, 1, i32::MAX, true)
                            .ok_or_else(|| format!("COUNT={v} isn't valid"))?
                            as u32,
                    )
                }
                "UNTIL" => {
                    let until = if let Some((c, utc)) = crate::time::parse_date_time(v) {
                        if utc {
                            Until::Utc(c.as_secs())
                        } else {
                            Until::Local(c)
                        }
                    } else if let Some(d) = crate::time::parse_date(v) {
                        // A date includes the whole day.
                        Until::Local(d.add_secs(DAY - 1))
                    } else {
                        return Err(format!("UNTIL={v} isn't valid"));
                    };
                    r.until = Some(until);
                }
                "BYSECOND" => {
                    r.by_second = list(v, "BYSECOND", |x| {
                        int_in(x, 0, 60, false).map(|n| n.min(59) as u32)
                    })?
                }
                "BYMINUTE" => {
                    r.by_minute =
                        list(v, "BYMINUTE", |x| int_in(x, 0, 59, false).map(|n| n as u32))?
                }
                "BYHOUR" => {
                    r.by_hour = list(v, "BYHOUR", |x| int_in(x, 0, 23, false).map(|n| n as u32))?
                }
                "BYDAY" => {
                    r.by_day = list(v, "BYDAY", |x| {
                        if x.len() < 2 {
                            return None;
                        }
                        let (n, d) = x.split_at(x.len() - 2);
                        let wd = parse_weekday(d)?;
                        let n = if n.is_empty() {
                            0
                        } else {
                            let n = n.strip_prefix('+').unwrap_or(n);
                            int_in(n, -53, 53, true)?
                        };
                        Some((n, wd))
                    })?
                }
                "BYMONTHDAY" => {
                    r.by_month_day = list(v, "BYMONTHDAY", |x| int_in(x, -31, 31, true))?
                }
                "BYYEARDAY" => {
                    r.by_year_day = list(v, "BYYEARDAY", |x| int_in(x, -366, 366, true))?
                }
                "BYWEEKNO" => r.by_week_no = list(v, "BYWEEKNO", |x| int_in(x, -53, 53, true))?,
                "BYMONTH" => {
                    r.by_month = list(v, "BYMONTH", |x| int_in(x, 1, 12, false).map(|n| n as u32))?
                }
                "BYSETPOS" => r.by_set_pos = list(v, "BYSETPOS", |x| int_in(x, -366, 366, true))?,
                "WKST" => {
                    r.wkst = parse_weekday(v).ok_or_else(|| format!("WKST={v} isn't valid"))?
                }
                // Unknown parts (RSCALE, SKIP) are ignored, as the RFC
                // asks for extensions we don't know.
                _ => {}
            }
        }
        r.freq = freq.ok_or("the rule has no FREQ")?;
        if r.count.is_some() && r.until.is_some() {
            return Err("COUNT and UNTIL can't both be set".into());
        }
        Ok(r)
    }

    /// Whether the rule never ends.
    pub fn is_infinite(&self) -> bool {
        self.count.is_none() && self.until.is_none()
    }

    /// Occurrences (DTSTART itself included when it matches) from `from`
    /// on and before `to`, at most `max` of them. `until` is the rule's
    /// UNTIL as a wall-clock time, which callers work out when it is UTC.
    pub fn occurrences(&self, dtstart: Civil, from: Civil, to: Civil, max: usize) -> Vec<Civil> {
        let until = match &self.until {
            Some(Until::Local(c)) => Some(*c),
            Some(Until::Utc(t)) => Some(Civil::from_secs(*t)),
            None => None,
        };
        self.iter(dtstart, until, Some(from))
            .skip_while(|c| *c < from)
            .take_while(|c| *c < to)
            .take(max)
            .collect()
    }

    /// Every occurrence in order, starting with DTSTART. With `from`, a
    /// rule without COUNT may skip whole periods that end before it.
    pub fn iter(&self, dtstart: Civil, until: Option<Civil>, from: Option<Civil>) -> Iter<'_> {
        let mut it = Iter {
            rule: self,
            dtstart,
            until,
            period: 0,
            buf: Vec::new(),
            pos: 0,
            emitted: 0,
            periods_seen: 0,
            done: false,
            first: true,
        };
        if self.count.is_none()
            && let Some(from) = from
            && from > dtstart
        {
            it.period = self.period_before(dtstart, from);
            it.first = it.period == 0;
        }
        it
    }

    /// A period index safely before the one holding `from`.
    fn period_before(&self, dtstart: Civil, from: Civil) -> i64 {
        let iv = self.interval as i64;
        let units = match self.freq {
            Freq::Yearly => from.ymd().0 - dtstart.ymd().0,
            Freq::Monthly => {
                let (y0, m0, _) = dtstart.ymd();
                let (y1, m1, _) = from.ymd();
                (y1 - y0) * 12 + m1 as i64 - m0 as i64
            }
            Freq::Weekly => (from.days - dtstart.days) / 7,
            Freq::Daily => from.days - dtstart.days,
            Freq::Hourly => (from.as_secs() - dtstart.as_secs()) / 3600,
            Freq::Minutely => (from.as_secs() - dtstart.as_secs()) / 60,
            Freq::Secondly => from.as_secs() - dtstart.as_secs(),
        };
        (units / iv - 1).max(0)
    }

    fn week_start(&self, days: i64) -> i64 {
        days - ((weekday(days) + 7 - self.wkst) % 7) as i64
    }

    /// The occurrences of one period, sorted, with BYSETPOS applied.
    fn period(&self, dtstart: Civil, k: i64) -> Vec<Civil> {
        let iv = self.interval as i64;
        let (y0, m0, d0) = dtstart.ymd();
        let (h0, mi0, s0) = dtstart.hms();
        let mut set: Vec<Civil> = match self.freq {
            Freq::Yearly => {
                let y = y0 + k * iv;
                self.times(&self.year_dates(y, m0, d0, dtstart.days), h0, mi0, s0)
            }
            Freq::Monthly => {
                let idx = y0 * 12 + (m0 as i64 - 1) + k * iv;
                let (y, m) = (idx.div_euclid(12), idx.rem_euclid(12) as u32 + 1);
                if !self.by_month.is_empty() && !self.by_month.contains(&m) {
                    return Vec::new();
                }
                self.times(&self.month_dates(y, m, d0), h0, mi0, s0)
            }
            Freq::Weekly => {
                let start = self.week_start(dtstart.days) + k * iv * 7;
                let wanted: Vec<u32> = if self.by_day.is_empty() {
                    vec![weekday(dtstart.days)]
                } else {
                    self.by_day.iter().map(|(_, d)| *d).collect()
                };
                let dates: Vec<i64> = (start..start + 7)
                    .filter(|d| wanted.contains(&weekday(*d)))
                    .filter(|d| self.month_ok(*d))
                    .collect();
                self.times(&dates, h0, mi0, s0)
            }
            Freq::Daily => {
                let d = dtstart.days + k * iv;
                if !self.day_ok(d) {
                    return Vec::new();
                }
                self.times(&[d], h0, mi0, s0)
            }
            Freq::Hourly | Freq::Minutely | Freq::Secondly => {
                let step = match self.freq {
                    Freq::Hourly => 3600,
                    Freq::Minutely => 60,
                    _ => 1,
                };
                let t = Civil::from_secs(dtstart.as_secs() + k * iv * step);
                if !self.day_ok(t.days) {
                    return Vec::new();
                }
                let (h, mi, s) = t.hms();
                if !self.by_hour.is_empty() && !self.by_hour.contains(&h) {
                    return Vec::new();
                }
                if self.freq <= Freq::Minutely
                    && !self.by_minute.is_empty()
                    && !self.by_minute.contains(&mi)
                {
                    return Vec::new();
                }
                if self.freq == Freq::Secondly
                    && !self.by_second.is_empty()
                    && !self.by_second.contains(&s)
                {
                    return Vec::new();
                }
                let minutes = if self.freq == Freq::Hourly && !self.by_minute.is_empty() {
                    self.by_minute.clone()
                } else {
                    vec![mi]
                };
                let seconds = if self.freq > Freq::Secondly && !self.by_second.is_empty() {
                    self.by_second.clone()
                } else {
                    vec![s]
                };
                let mut out = Vec::new();
                for m in &minutes {
                    for s in &seconds {
                        out.push(Civil {
                            days: t.days,
                            secs: h * 3600 + m * 60 + s,
                        });
                    }
                }
                out
            }
        };
        set.sort_unstable();
        set.dedup();
        if self.by_set_pos.is_empty() {
            return set;
        }
        let n = set.len() as i32;
        let mut picked: Vec<Civil> = self
            .by_set_pos
            .iter()
            .filter_map(|p| {
                let i = if *p > 0 { p - 1 } else { n + p };
                (0..n).contains(&i).then(|| set[i as usize])
            })
            .collect();
        picked.sort_unstable();
        picked.dedup();
        picked
    }

    /// Dates of one year of a YEARLY rule.
    fn year_dates(&self, y: i64, m0: u32, d0: u32, dtstart_days: i64) -> Vec<i64> {
        let mut out: Vec<i64> = Vec::new();
        if !self.by_week_no.is_empty() {
            let wanted: Vec<u32> = if self.by_day.is_empty() {
                vec![weekday(dtstart_days)]
            } else {
                self.by_day.iter().map(|(_, d)| *d).collect()
            };
            let (week1, weeks) = self.weeks_of_year(y);
            for n in &self.by_week_no {
                let n = if *n > 0 { *n } else { weeks + n + 1 };
                if n < 1 || n > weeks {
                    continue;
                }
                let start = week1 + (n as i64 - 1) * 7;
                out.extend((start..start + 7).filter(|d| wanted.contains(&weekday(*d))));
            }
            out.retain(|d| self.month_ok(*d) && self.year_day_ok(*d) && self.month_day_ok(*d));
            return out;
        }
        if !self.by_year_day.is_empty() {
            let len = days_in_year(y) as i32;
            let jan1 = days_from_civil(y, 1, 1);
            for n in &self.by_year_day {
                let n = if *n > 0 { *n } else { len + n + 1 };
                if (1..=len).contains(&n) {
                    out.push(jan1 + n as i64 - 1);
                }
            }
            out.retain(|d| self.month_ok(*d) && self.month_day_ok(*d) && self.weekday_ok(*d));
            return out;
        }
        let months: Vec<u32> = if self.by_month.is_empty() {
            if self.by_month_day.is_empty() && self.by_day.is_empty() {
                vec![m0]
            } else if self.by_month_day.is_empty() {
                // BYDAY alone in a YEARLY rule counts within the year.
                let start = days_from_civil(y, 1, 1);
                let end = start + days_in_year(y) as i64;
                return self.weekdays_in(start, end);
            } else {
                (1..=12).collect()
            }
        } else {
            self.by_month.clone()
        };
        for m in months {
            if !self.by_month_day.is_empty() {
                out.extend(
                    self.month_day_list(y, m)
                        .into_iter()
                        .filter(|d| self.weekday_ok(*d)),
                );
            } else if !self.by_day.is_empty() {
                let start = days_from_civil(y, m, 1);
                out.extend(self.weekdays_in(start, start + days_in_month(y, m) as i64));
            } else if d0 <= days_in_month(y, m) {
                out.push(days_from_civil(y, m, d0));
            }
        }
        out
    }

    /// Dates of one month of a MONTHLY rule.
    fn month_dates(&self, y: i64, m: u32, d0: u32) -> Vec<i64> {
        if !self.by_month_day.is_empty() {
            return self
                .month_day_list(y, m)
                .into_iter()
                .filter(|d| self.weekday_ok_in_month(*d))
                .collect();
        }
        if !self.by_day.is_empty() {
            let start = days_from_civil(y, m, 1);
            return self.weekdays_in(start, start + days_in_month(y, m) as i64);
        }
        if d0 <= days_in_month(y, m) {
            vec![days_from_civil(y, m, d0)]
        } else {
            // The 31st doesn't happen in a 30-day month.
            Vec::new()
        }
    }

    fn month_day_list(&self, y: i64, m: u32) -> Vec<i64> {
        let len = days_in_month(y, m) as i32;
        self.by_month_day
            .iter()
            .filter_map(|n| {
                let d = if *n > 0 { *n } else { len + n + 1 };
                (1..=len)
                    .contains(&d)
                    .then(|| days_from_civil(y, m, d as u32))
            })
            .collect()
    }

    /// The BYDAY days in [start, end), ordinals counted within the range.
    fn weekdays_in(&self, start: i64, end: i64) -> Vec<i64> {
        let mut out = Vec::new();
        for (n, wd) in &self.by_day {
            let all: Vec<i64> = (start..end).filter(|d| weekday(*d) == *wd).collect();
            if *n == 0 {
                out.extend(all);
            } else {
                let i = if *n > 0 { n - 1 } else { all.len() as i32 + n };
                if i >= 0
                    && let Some(d) = all.get(i as usize)
                {
                    out.push(*d);
                }
            }
        }
        out
    }

    /// Where week 1 of year `y` starts (weeks begin on WKST; week 1 is the
    /// first with at least four days in the year) and how many weeks the
    /// year has.
    fn weeks_of_year(&self, y: i64) -> (i64, i32) {
        let week1 = |y: i64| {
            let jan1 = days_from_civil(y, 1, 1);
            let delta = ((weekday(jan1) + 7 - self.wkst) % 7) as i64;
            if delta <= 3 {
                jan1 - delta
            } else {
                jan1 - delta + 7
            }
        };
        let w = week1(y);
        (w, ((week1(y + 1) - w) / 7) as i32)
    }

    fn month_ok(&self, d: i64) -> bool {
        self.by_month.is_empty() || self.by_month.contains(&civil_from_days(d).1)
    }

    fn month_day_ok(&self, d: i64) -> bool {
        if self.by_month_day.is_empty() {
            return true;
        }
        let (y, m, day) = civil_from_days(d);
        let len = days_in_month(y, m) as i32;
        self.by_month_day.iter().any(|n| {
            if *n > 0 {
                *n == day as i32
            } else {
                len + n + 1 == day as i32
            }
        })
    }

    fn year_day_ok(&self, d: i64) -> bool {
        if self.by_year_day.is_empty() {
            return true;
        }
        let (y, _, _) = civil_from_days(d);
        let n = (d - days_from_civil(y, 1, 1)) as i32 + 1;
        let len = days_in_year(y) as i32;
        self.by_year_day
            .iter()
            .any(|x| if *x > 0 { *x == n } else { len + x + 1 == n })
    }

    fn weekday_ok(&self, d: i64) -> bool {
        self.by_day.is_empty() || self.by_day.iter().any(|(_, wd)| *wd == weekday(d))
    }

    /// BYDAY limiting BYMONTHDAY in a month: ordinals count in the month.
    fn weekday_ok_in_month(&self, d: i64) -> bool {
        if self.by_day.is_empty() {
            return true;
        }
        let (y, m, _) = civil_from_days(d);
        let start = days_from_civil(y, m, 1);
        let end = start + days_in_month(y, m) as i64;
        self.weekdays_in(start, end).contains(&d)
    }

    /// The day-level limits of DAILY and shorter rules.
    fn day_ok(&self, d: i64) -> bool {
        self.month_ok(d) && self.year_day_ok(d) && self.month_day_ok(d) && self.weekday_ok(d)
    }

    /// Dates times the BYHOUR, BYMINUTE and BYSECOND lists.
    fn times(&self, dates: &[i64], h0: u32, mi0: u32, s0: u32) -> Vec<Civil> {
        let hours = if self.by_hour.is_empty() {
            vec![h0]
        } else {
            self.by_hour.clone()
        };
        let minutes = if self.by_minute.is_empty() {
            vec![mi0]
        } else {
            self.by_minute.clone()
        };
        let seconds = if self.by_second.is_empty() {
            vec![s0]
        } else {
            self.by_second.clone()
        };
        let mut out = Vec::with_capacity(dates.len() * hours.len() * minutes.len() * seconds.len());
        for d in dates {
            for h in &hours {
                for m in &minutes {
                    for s in &seconds {
                        out.push(Civil {
                            days: *d,
                            secs: h * 3600 + m * 60 + s,
                        });
                    }
                }
            }
        }
        out
    }
}

/// Walks the occurrences of a rule in order.
pub struct Iter<'a> {
    rule: &'a Rule,
    dtstart: Civil,
    until: Option<Civil>,
    period: i64,
    buf: Vec<Civil>,
    pos: usize,
    emitted: u32,
    periods_seen: u32,
    done: bool,
    /// DTSTART is always the first occurrence, even when the rule
    /// wouldn't produce it.
    first: bool,
}

impl Iterator for Iter<'_> {
    type Item = Civil;

    fn next(&mut self) -> Option<Civil> {
        if self.done {
            return None;
        }
        if self.first {
            self.first = false;
            self.emitted = 1;
            return Some(self.dtstart);
        }
        loop {
            if self.pos < self.buf.len() {
                let c = self.buf[self.pos];
                self.pos += 1;
                if c <= self.dtstart {
                    continue;
                }
                if self.until.is_some_and(|u| c > u) {
                    self.done = true;
                    return None;
                }
                if let Some(count) = self.rule.count
                    && self.emitted >= count
                {
                    self.done = true;
                    return None;
                }
                self.emitted += 1;
                return Some(c);
            }
            self.periods_seen += 1;
            if self.periods_seen > MAX_PERIODS {
                self.done = true;
                return None;
            }
            self.buf = self.rule.period(self.dtstart, self.period);
            self.pos = 0;
            self.period += 1;
            // Stop when even the start of the period is past UNTIL.
            if let (Some(u), Some(first)) = (self.until, self.buf.first())
                && *first > u
            {
                self.done = true;
                return None;
            }
            if self.buf.first().is_some_and(|c| c.days > 3_000_000) {
                self.done = true;
                return None;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dt(s: &str) -> Civil {
        crate::time::parse_date_time(s).unwrap().0
    }

    fn all(rule: &str, start: &str, n: usize) -> Vec<String> {
        let r = Rule::parse(rule).unwrap();
        let until = match &r.until {
            Some(Until::Local(c)) => Some(*c),
            Some(Until::Utc(t)) => Some(Civil::from_secs(*t)),
            None => None,
        };
        r.iter(dt(start), until, None)
            .take(n)
            .map(|c| c.format())
            .collect()
    }

    #[test]
    fn daily_count() {
        assert_eq!(
            all("FREQ=DAILY;COUNT=3", "19970902T090000", 10),
            ["19970902T090000", "19970903T090000", "19970904T090000"]
        );
    }

    #[test]
    fn weekly_byday_until() {
        // RFC 5545: weekly on Tuesday and Thursday for five weeks.
        let v = all(
            "FREQ=WEEKLY;UNTIL=19971007T000000Z;WKST=SU;BYDAY=TU,TH",
            "19970902T090000",
            100,
        );
        assert_eq!(v.len(), 10);
        assert_eq!(v[1], "19970904T090000");
        assert_eq!(v[9], "19971002T090000");
    }

    #[test]
    fn monthly_last_friday_and_31st() {
        let v = all("FREQ=MONTHLY;COUNT=4;BYDAY=-1FR", "19970926T090000", 10);
        assert_eq!(
            v,
            [
                "19970926T090000",
                "19971031T090000",
                "19971128T090000",
                "19971226T090000"
            ]
        );
        // The 31st is skipped in shorter months.
        let v = all("FREQ=MONTHLY;COUNT=3", "20260131T100000", 10);
        assert_eq!(v, ["20260131T100000", "20260331T100000", "20260531T100000"]);
    }

    #[test]
    fn monthly_second_to_last_weekday_with_setpos() {
        // RFC 5545: the second-to-last weekday of the month.
        let v = all(
            "FREQ=MONTHLY;BYDAY=MO,TU,WE,TH,FR;BYSETPOS=-2;COUNT=3",
            "19970929T090000",
            10,
        );
        assert_eq!(v, ["19970929T090000", "19971030T090000", "19971127T090000"]);
    }

    #[test]
    fn yearly_variants() {
        // Every Thanksgiving (4th Thursday of November).
        let v = all(
            "FREQ=YEARLY;BYMONTH=11;BYDAY=4TH;COUNT=3",
            "19971127T090000",
            10,
        );
        assert_eq!(v, ["19971127T090000", "19981126T090000", "19991125T090000"]);
        // Feb 29 only in leap years.
        let v = all("FREQ=YEARLY;COUNT=3", "20240229T080000", 10);
        assert_eq!(v, ["20240229T080000", "20280229T080000", "20320229T080000"]);
        // Monday of week 20.
        let v = all(
            "FREQ=YEARLY;BYWEEKNO=20;BYDAY=MO;COUNT=3",
            "19970512T090000",
            10,
        );
        assert_eq!(v, ["19970512T090000", "19980511T090000", "19990517T090000"]);
        // Every 100th day.
        let v = all("FREQ=YEARLY;BYYEARDAY=1,100;COUNT=4", "19970101T090000", 10);
        assert_eq!(
            v,
            [
                "19970101T090000",
                "19970410T090000",
                "19980101T090000",
                "19980410T090000"
            ]
        );
        // Friday the 13th.
        let v = all(
            "FREQ=MONTHLY;BYDAY=FR;BYMONTHDAY=13;COUNT=3",
            "19970902T090000",
            10,
        );
        assert_eq!(v, ["19970902T090000", "19980213T090000", "19980313T090000"]);
    }

    #[test]
    fn hourly_and_minutely() {
        let v = all(
            "FREQ=HOURLY;INTERVAL=3;UNTIL=19970902T170000Z",
            "19970902T090000",
            10,
        );
        assert_eq!(v, ["19970902T090000", "19970902T120000", "19970902T150000"]);
        let v = all(
            "FREQ=DAILY;BYHOUR=9,10;BYMINUTE=0,30;COUNT=5",
            "19970902T090000",
            10,
        );
        assert_eq!(v[1], "19970902T093000");
        assert_eq!(v[4], "19970903T090000");
    }

    #[test]
    fn skipping_ahead_matches_walking() {
        let r = Rule::parse("FREQ=WEEKLY;INTERVAL=2;BYDAY=MO,WE").unwrap();
        let start = dt("20200106T100000");
        let from = dt("20260101T000000");
        let to = dt("20260301T000000");
        let fast = r.occurrences(start, from, to, 100);
        let slow: Vec<Civil> = r
            .iter(start, None, None)
            .skip_while(|c| *c < from)
            .take_while(|c| *c < to)
            .collect();
        assert_eq!(fast, slow);
        assert!(!fast.is_empty());
    }

    #[test]
    fn bounded() {
        let r = Rule::parse("FREQ=SECONDLY;BYMONTH=2;BYMONTHDAY=30").unwrap();
        assert_eq!(r.iter(dt("20260101T000000"), None, None).count(), 1);
    }

    #[test]
    fn rejects_bad_rules() {
        for bad in [
            "",
            "FREQ=SOMETIMES",
            "FREQ=DAILY;COUNT=0",
            "FREQ=DAILY;COUNT=2;UNTIL=20260101",
            "FREQ=DAILY;BYDAY=XX",
            "FREQ=DAILY;BYMONTH=13",
            "FREQ=DAILY;INTERVAL=0",
        ] {
            assert!(Rule::parse(bad).is_err(), "{bad}");
        }
    }
}
