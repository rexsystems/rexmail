//! Calendar objects: the checks a calendar resource must pass (RFC 4791
//! section 4.1), their instances in time, and what CalDAV asks of them:
//! time ranges, free-busy and expansion.

use crate::{
    rrule::{Rule, Until},
    time::{Civil, DAY, DateTime, Zone, Zones, format_utc, parse_duration},
    vobject::{self, Component, Property},
};

/// Most instances worked out for one object in one request.
pub const MAX_INSTANCES: usize = 5_000;
/// Times before this and after `MAX_TIME` are outside what we index.
pub const MIN_TIME: i64 = -2_208_988_800; // 1900-01-01
pub const MAX_TIME: i64 = 7_258_118_400; // 2200-01-01

/// A checked calendar object resource.
#[derive(Debug, Clone)]
pub struct CalendarObject {
    pub cal: Component,
    pub uid: String,
    /// VEVENT, VTODO, VJOURNAL or VFREEBUSY.
    pub kind: String,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Invalid {
    #[error("{0}")]
    Data(String),
    #[error("this calendar doesn't take {0} components")]
    Component(String),
    #[error("every component of one resource must have the same UID")]
    Uid,
}

const KINDS: &[&str] = &["VEVENT", "VTODO", "VJOURNAL", "VFREEBUSY"];

impl CalendarObject {
    /// Parses and checks one calendar object resource.
    pub fn parse(text: &str) -> Result<Self, Invalid> {
        Self::parse_inner(text, false)
    }

    /// Parses a scheduling message (as kept in an inbox), which carries
    /// METHOD.
    pub fn parse_message(text: &str) -> Result<Self, Invalid> {
        Self::parse_inner(text, true)
    }

    fn parse_inner(text: &str, message: bool) -> Result<Self, Invalid> {
        let mut comps = vobject::parse(text).map_err(|e| Invalid::Data(e.to_string()))?;
        if comps.len() != 1 || comps[0].name != "VCALENDAR" {
            return Err(Invalid::Data("expected exactly one VCALENDAR".into()));
        }
        let cal = comps.remove(0);
        if cal.value("VERSION").map(str::trim) != Some("2.0") {
            return Err(Invalid::Data("VCALENDAR needs VERSION:2.0".into()));
        }
        if cal.prop("METHOD").is_some() && !message {
            return Err(Invalid::Data(
                "a stored calendar object may not have METHOD".into(),
            ));
        }
        let mut kind: Option<String> = None;
        let mut uid: Option<String> = None;
        let mut masters = 0;
        let mut rids = std::collections::HashSet::new();
        for c in &cal.comps {
            if c.name == "VTIMEZONE" {
                if c.value("TZID").is_none_or(|t| t.trim().is_empty()) {
                    return Err(Invalid::Data("VTIMEZONE without TZID".into()));
                }
                continue;
            }
            if !KINDS.contains(&c.name.as_str()) {
                // X- components and others are kept but don't count.
                continue;
            }
            match &kind {
                Some(k) if k != &c.name => {
                    return Err(Invalid::Data(
                        "one resource may hold only one kind of component".into(),
                    ));
                }
                _ => kind = Some(c.name.clone()),
            }
            let u = c
                .value("UID")
                .map(str::trim)
                .filter(|u| !u.is_empty())
                .ok_or_else(|| Invalid::Data(format!("{} without UID", c.name)))?;
            match &uid {
                Some(x) if x != u => return Err(Invalid::Uid),
                _ => uid = Some(u.to_owned()),
            }
            check_component(c)?;
            match c.prop("RECURRENCE-ID") {
                Some(r) => {
                    if !rids.insert(r.value.trim().to_owned()) {
                        return Err(Invalid::Data("RECURRENCE-ID appears twice".into()));
                    }
                }
                None => masters += 1,
            }
        }
        let kind = kind.ok_or_else(|| Invalid::Data("no VEVENT, VTODO or VJOURNAL".into()))?;
        if masters > 1 {
            return Err(Invalid::Data(
                "more than one component without RECURRENCE-ID".into(),
            ));
        }
        let uid = uid.unwrap_or_default();
        if uid.len() > 1024 {
            return Err(Invalid::Data("UID is too long".into()));
        }
        Ok(CalendarObject { cal, uid, kind })
    }

    /// The main components (VEVENT…), not VTIMEZONEs.
    pub fn components(&self) -> impl Iterator<Item = &Component> {
        self.cal.comps.iter().filter(|c| c.name == self.kind)
    }

    pub fn master(&self) -> Option<&Component> {
        self.components()
            .find(|c| c.prop("RECURRENCE-ID").is_none())
    }

    /// The earliest start and latest end over every instance, in UTC, to
    /// index; `None` for the end when the object repeats forever.
    pub fn bounds(&self, zones: &mut Zones) -> (i64, Option<i64>) {
        let mut lo = i64::MAX;
        let mut hi = i64::MIN;
        let mut forever = false;
        for c in self.components() {
            let Some(span) = Span::of(c, zones) else {
                // Nothing to place in time: always matches time ranges.
                return (MIN_TIME, None);
            };
            if let Some(rule) = c.value("RRULE").and_then(|r| Rule::parse(r).ok())
                && rule.is_infinite()
            {
                forever = true;
            }
            let inst = instances(c, zones, MIN_TIME, MAX_TIME, MAX_INSTANCES);
            if let Some(first) = inst.first() {
                lo = lo.min(first.start.min(span.start));
            } else {
                lo = lo.min(span.start);
            }
            for i in &inst {
                hi = hi.max(i.end_or_start());
            }
            hi = hi.max(span.end_or_start());
            if inst.len() >= MAX_INSTANCES {
                forever = true;
            }
        }
        if lo == i64::MAX {
            return (MIN_TIME, None);
        }
        (lo, if forever { None } else { Some(hi.max(lo)) })
    }
}

fn check_component(c: &Component) -> Result<(), Invalid> {
    let bad = |m: &str| Invalid::Data(format!("{}: {m}", c.name));
    for name in ["DTSTART", "DTEND", "DUE", "RECURRENCE-ID"] {
        if let Some(p) = c.prop(name)
            && DateTime::from_prop(p).is_none()
        {
            return Err(bad(&format!("{name} isn't a valid date or time")));
        }
    }
    if c.prop("DTEND").is_some() && c.prop("DURATION").is_some() {
        return Err(bad("DTEND and DURATION can't both be set"));
    }
    if let Some(d) = c.value("DURATION")
        && parse_duration(d).is_none()
    {
        return Err(bad("DURATION isn't valid"));
    }
    if let (Some(s), Some(e)) = (
        c.prop("DTSTART").and_then(DateTime::from_prop),
        c.prop("DTEND").and_then(DateTime::from_prop),
    ) && s.date_only != e.date_only
    {
        return Err(bad("DTSTART and DTEND must both be dates or both times"));
    }
    if let Some(r) = c.value("RRULE") {
        Rule::parse(r).map_err(|e| bad(&format!("RRULE: {e}")))?;
        if c.prop("DTSTART").is_none() {
            return Err(bad("RRULE needs DTSTART"));
        }
    }
    if c.props_named("RRULE").count() > 1 {
        return Err(bad("only one RRULE is allowed"));
    }
    Ok(())
}

/// When one instance happens, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instance {
    pub start: i64,
    /// `None` when the component has no length at all (a task with only
    /// a due date, say).
    pub end: Option<i64>,
    /// The instance's RECURRENCE-ID as UTC.
    pub rid: i64,
}

impl Instance {
    fn end_or_start(&self) -> i64 {
        self.end.unwrap_or(self.start)
    }
}

/// A component's own start and end.
#[derive(Debug, Clone, Copy)]
struct Span {
    start: i64,
    end: Option<i64>,
}

impl Span {
    fn end_or_start(&self) -> i64 {
        self.end.unwrap_or(self.start)
    }

    fn of(c: &Component, zones: &mut Zones) -> Option<Span> {
        let start = c.prop("DTSTART").and_then(DateTime::from_prop);
        let Some(start) = start else {
            // Tasks may have only a DUE.
            let due = c.prop("DUE").and_then(DateTime::from_prop)?;
            let t = zones.to_utc(&due);
            return Some(Span {
                start: t,
                end: Some(t),
            });
        };
        let s = zones.to_utc(&start);
        let len = length(c, &start, zones);
        Some(Span {
            start: s,
            end: len.map(|l| s + l),
        })
    }
}

/// How long each instance lasts: DTEND (or DUE) minus DTSTART, DURATION,
/// a day for all-day events, nothing otherwise.
fn length(c: &Component, start: &DateTime, zones: &mut Zones) -> Option<i64> {
    let s = zones.to_utc(start);
    for end_name in ["DTEND", "DUE"] {
        if let Some(e) = c.prop(end_name).and_then(DateTime::from_prop) {
            return Some((zones.to_utc(&e) - s).max(0));
        }
    }
    if let Some(d) = c.value("DURATION").and_then(parse_duration) {
        return Some(d.max(0));
    }
    if start.date_only && c.name == "VEVENT" {
        return Some(DAY);
    }
    if c.name == "VEVENT" {
        return Some(0);
    }
    None
}

/// The dates listed in RDATE or EXDATE properties, as wall-clock times
/// with their zones.
fn date_list(c: &Component, name: &str) -> Vec<DateTime> {
    let mut out = Vec::new();
    for p in c.props_named(name) {
        if p.param("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("PERIOD"))
        {
            for v in p.value.split(',') {
                if let Some((s, _)) = v.split_once('/')
                    && let Some(d) = DateTime::parse(s, None, p.param("TZID"))
                {
                    out.push(d);
                }
            }
            continue;
        }
        for v in p.value.split(',') {
            if let Some(d) = DateTime::parse(v, p.param("VALUE"), p.param("TZID")) {
                out.push(d);
            }
        }
    }
    out
}

/// The instances of one component (a master with its RRULE and RDATEs,
/// minus EXDATEs, or an override alone) starting before `to` and ending
/// after `from`, sorted by start.
pub fn instances(
    c: &Component,
    zones: &mut Zones,
    from: i64,
    to: i64,
    max: usize,
) -> Vec<Instance> {
    let Some(start_dt) = c.prop("DTSTART").and_then(DateTime::from_prop) else {
        return match Span::of(c, zones) {
            Some(s) => vec![Instance {
                start: s.start,
                end: s.end,
                rid: s.start,
            }],
            None => Vec::new(),
        };
    };
    let len = length(c, &start_dt, zones);
    let zone = if start_dt.date_only {
        Zone::Floating
    } else {
        start_dt.zone.clone()
    };
    let mut out: Vec<Instance> = Vec::new();
    let push = |t: i64, out: &mut Vec<Instance>| {
        let end = len.map(|l| t + l);
        let ends_after = end.map_or(t >= from, |e| e > from || (e == t && t >= from));
        if t < to && ends_after {
            out.push(Instance {
                start: t,
                end,
                rid: t,
            });
        }
    };
    let recurring = c.prop("RECURRENCE-ID").is_none()
        && (c.prop("RRULE").is_some() || c.prop("RDATE").is_some());
    if !recurring {
        push(zones.to_utc(&start_dt), &mut out);
        return out;
    }
    let exdates: Vec<i64> = date_list(c, "EXDATE")
        .iter()
        .map(|d| {
            if d.date_only && !start_dt.date_only {
                // An all-day EXDATE on a timed event removes that day's
                // instance.
                zones.civil_to_utc(
                    Civil {
                        days: d.civil.days,
                        secs: start_dt.civil.secs,
                    },
                    &zone,
                )
            } else {
                zones.to_utc(d)
            }
        })
        .collect();
    let mut starts: Vec<i64> = Vec::new();
    if let Some(rule) = c.value("RRULE").and_then(|r| Rule::parse(r).ok()) {
        let until = match &rule.until {
            Some(Until::Utc(t)) => Some(zones.from_utc(*t, &zone)),
            Some(Until::Local(l)) => Some(*l),
            None => None,
        };
        // Look from a little before `from` in wall time: zones shift
        // times by at most a day, and long events start earlier.
        let back = len.unwrap_or(0).clamp(0, 366 * DAY) + 2 * DAY;
        let from_wall = Civil::from_secs(from.saturating_sub(back));
        for wall in rule.iter(start_dt.civil, until, Some(from_wall)) {
            let t = zones.civil_to_utc(wall, &zone);
            if t >= to {
                break;
            }
            starts.push(t);
            if starts.len() > max * 4 {
                break;
            }
        }
    } else {
        starts.push(zones.to_utc(&start_dt));
    }
    for d in date_list(c, "RDATE") {
        starts.push(zones.to_utc(&d));
    }
    starts.sort_unstable();
    starts.dedup();
    for t in starts {
        if exdates.contains(&t) {
            continue;
        }
        push(t, &mut out);
        if out.len() >= max {
            break;
        }
    }
    out
}

/// Every instance of the object in [from, to), overrides replacing the
/// instances they stand for. Each comes with the component it is from.
pub fn object_instances<'a>(
    obj: &'a CalendarObject,
    zones: &mut Zones,
    from: i64,
    to: i64,
) -> Vec<(Instance, &'a Component)> {
    let mut overrides: Vec<(i64, &Component)> = Vec::new();
    for c in obj.components() {
        if let Some(r) = c.prop("RECURRENCE-ID").and_then(DateTime::from_prop) {
            overrides.push((zones.to_utc(&r), c));
        }
    }
    let mut out = Vec::new();
    if let Some(m) = obj.master() {
        for i in instances(m, zones, from, to, MAX_INSTANCES) {
            if !overrides.iter().any(|(rid, _)| *rid == i.rid) {
                out.push((i, m));
            }
        }
    }
    for (rid, c) in overrides {
        for mut i in instances(c, zones, from, to, 1) {
            i.rid = rid;
            out.push((i, c));
        }
    }
    out.sort_by_key(|(i, _)| i.start);
    out
}

// ------------------------------------------------------------ time ranges

/// Whether a component overlaps [start, end) as RFC 4791 section 9.9
/// defines it for its kind.
pub fn component_in_range(
    obj: &CalendarObject,
    comp_name: &str,
    zones: &mut Zones,
    start: i64,
    end: i64,
) -> bool {
    match comp_name {
        "VEVENT" | "VJOURNAL" => {
            let journal = comp_name == "VJOURNAL";
            object_instances(obj, zones, start, end)
                .iter()
                .any(|(i, c)| {
                    if journal && c.prop("DTSTART").is_none() {
                        return false;
                    }
                    match i.end {
                        Some(e) if e > i.start => start < e && end > i.start,
                        _ => start <= i.start && end > i.start,
                    }
                })
        }
        "VTODO" => obj
            .components()
            .any(|c| todo_in_range(obj, c, zones, start, end)),
        "VFREEBUSY" => obj
            .components()
            .any(|c| freebusy_in_range(c, zones, start, end)),
        _ => false,
    }
}

fn todo_in_range(
    obj: &CalendarObject,
    c: &Component,
    zones: &mut Zones,
    start: i64,
    end: i64,
) -> bool {
    let dtstart = c.prop("DTSTART").and_then(DateTime::from_prop);
    let due = c.prop("DUE").and_then(DateTime::from_prop);
    let duration = c.value("DURATION").and_then(parse_duration);
    let completed = c
        .prop("COMPLETED")
        .and_then(DateTime::from_prop)
        .map(|d| zones.to_utc(&d));
    let created = c
        .prop("CREATED")
        .and_then(DateTime::from_prop)
        .map(|d| zones.to_utc(&d));
    if dtstart.is_some() {
        // Each instance moves DTSTART and DUE together.
        let due_len = due
            .as_ref()
            .zip(dtstart.as_ref())
            .map(|(d, s)| zones.to_utc(d) - zones.to_utc(s));
        let wide_from = start.saturating_sub(due_len.unwrap_or(0).max(duration.unwrap_or(0)) + DAY);
        let inst: Vec<Instance> = if c.prop("RECURRENCE-ID").is_some() {
            instances(c, zones, MIN_TIME, MAX_TIME, 1)
        } else {
            let mut v = instances(c, zones, wide_from, end.saturating_add(1), MAX_INSTANCES);
            let overridden: Vec<i64> = obj
                .components()
                .filter_map(|o| o.prop("RECURRENCE-ID").and_then(DateTime::from_prop))
                .map(|r| zones.to_utc(&r))
                .collect();
            v.retain(|i| !overridden.contains(&i.rid));
            v
        };
        return inst.iter().any(|i| {
            let s = i.start;
            if let Some(d) = duration {
                (start <= s + d) && (end > s || end >= s + d)
            } else if let Some(l) = due_len {
                let due = s + l;
                (start < due || start <= s) && (end > s || end >= due)
            } else {
                start <= s && end > s
            }
        });
    }
    if let Some(due) = due {
        let d = zones.to_utc(&due);
        return start < d && end >= d;
    }
    match (completed, created) {
        (Some(done), Some(made)) => {
            (start <= made || start <= done) && (end >= made || end >= done)
        }
        (Some(done), None) => start <= done && end >= done,
        (None, Some(made)) => end > made,
        (None, None) => true,
    }
}

fn freebusy_in_range(c: &Component, zones: &mut Zones, start: i64, end: i64) -> bool {
    for p in c.props_named("FREEBUSY") {
        for period in p.value.split(',') {
            if let Some((s, e)) = parse_period(period)
                && start < e
                && end > s
            {
                return true;
            }
        }
    }
    match (
        c.prop("DTSTART").and_then(DateTime::from_prop),
        c.prop("DTEND").and_then(DateTime::from_prop),
    ) {
        (Some(s), Some(e)) => {
            let (s, e) = (zones.to_utc(&s), zones.to_utc(&e));
            start <= e && end > s
        }
        _ => false,
    }
}

/// Parses a UTC PERIOD: `start/end` or `start/duration`.
pub fn parse_period(s: &str) -> Option<(i64, i64)> {
    let (a, b) = s.trim().split_once('/')?;
    let start = crate::time::parse_utc(a)?;
    let end = match crate::time::parse_utc(b) {
        Some(e) => e,
        None => start + parse_duration(b)?,
    };
    Some((start, end))
}

/// Whether an alarm of the object goes off in [start, end).
pub fn alarm_in_range(obj: &CalendarObject, zones: &mut Zones, start: i64, end: i64) -> bool {
    // Alarms come at most a few weeks before or after their instance.
    const REACH: i64 = 60 * DAY;
    for (inst, comp) in object_instances(obj, zones, start - REACH, end + REACH) {
        for alarm in comp.comps_named("VALARM") {
            let Some(trigger) = alarm.prop("TRIGGER") else {
                continue;
            };
            let at = if trigger
                .param("VALUE")
                .is_some_and(|v| v.eq_ignore_ascii_case("DATE-TIME"))
            {
                match crate::time::parse_utc(&trigger.value) {
                    Some(t) => t,
                    None => continue,
                }
            } else {
                let Some(off) = parse_duration(&trigger.value) else {
                    continue;
                };
                let base = if trigger
                    .param("RELATED")
                    .is_some_and(|r| r.eq_ignore_ascii_case("END"))
                {
                    inst.end.unwrap_or(inst.start)
                } else {
                    inst.start
                };
                base + off
            };
            let repeat: i64 = alarm
                .value("REPEAT")
                .and_then(|r| r.trim().parse().ok())
                .unwrap_or(0)
                .clamp(0, 100);
            let every = alarm
                .value("DURATION")
                .and_then(parse_duration)
                .unwrap_or(0);
            for n in 0..=repeat {
                let t = at + n * every;
                if start <= t && t < end {
                    return true;
                }
            }
        }
    }
    false
}

// ------------------------------------------------------------ free-busy

/// One busy period, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Busy {
    pub start: i64,
    pub end: i64,
    pub tentative: bool,
}

/// The busy periods of an object in [from, to): opaque, not cancelled
/// events (RFC 4791 section 7.10), and VFREEBUSY objects' BUSY periods.
pub fn busy_periods(obj: &CalendarObject, zones: &mut Zones, from: i64, to: i64) -> Vec<Busy> {
    let mut out = Vec::new();
    match obj.kind.as_str() {
        "VEVENT" => {
            for (i, c) in object_instances(obj, zones, from, to) {
                if c.value("TRANSP")
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("TRANSPARENT"))
                {
                    continue;
                }
                let status = c.value("STATUS").map(|s| s.trim().to_ascii_uppercase());
                if status.as_deref() == Some("CANCELLED") {
                    continue;
                }
                let end = i.end.unwrap_or(i.start);
                if end <= i.start {
                    continue;
                }
                out.push(Busy {
                    start: i.start.max(from),
                    end: end.min(to),
                    tentative: status.as_deref() == Some("TENTATIVE"),
                });
            }
        }
        "VFREEBUSY" => {
            for c in obj.components() {
                for p in c.props_named("FREEBUSY") {
                    let kind = p.param("FBTYPE").unwrap_or("BUSY").to_ascii_uppercase();
                    if kind == "FREE" {
                        continue;
                    }
                    for period in p.value.split(',') {
                        if let Some((s, e)) = parse_period(period)
                            && s < to
                            && e > from
                        {
                            out.push(Busy {
                                start: s.max(from),
                                end: e.min(to),
                                tentative: kind == "BUSY-TENTATIVE",
                            });
                        }
                    }
                }
            }
        }
        _ => {}
    }
    out
}

/// Joins overlapping periods of the same kind.
pub fn merge_busy(mut v: Vec<Busy>) -> Vec<Busy> {
    v.sort_by_key(|b| (b.tentative, b.start));
    let mut out: Vec<Busy> = Vec::new();
    for b in v {
        if let Some(last) = out.last_mut()
            && last.tentative == b.tentative
            && b.start <= last.end
        {
            last.end = last.end.max(b.end);
            continue;
        }
        out.push(b);
    }
    out.sort_by_key(|b| b.start);
    out
}

/// A VCALENDAR with one VFREEBUSY for [from, to).
pub fn freebusy_calendar(
    busy: &[Busy],
    from: i64,
    to: i64,
    now: i64,
    extra: &[Property],
    method: Option<&str>,
) -> Component {
    let mut cal = Component::new("VCALENDAR");
    cal.set("VERSION", "2.0");
    cal.set("PRODID", crate::PRODID);
    if let Some(m) = method {
        cal.set("METHOD", m);
    }
    let mut fb = Component::new("VFREEBUSY");
    fb.set("DTSTAMP", format_utc(now));
    fb.set("DTSTART", format_utc(from));
    fb.set("DTEND", format_utc(to));
    fb.props.extend(extra.iter().cloned());
    for b in busy {
        let mut p = Property::new(
            "FREEBUSY",
            format!("{}/{}", format_utc(b.start), format_utc(b.end)),
        );
        if b.tentative {
            p.set_param("FBTYPE", "BUSY-TENTATIVE");
        }
        fb.props.push(p);
    }
    cal.comps.push(fb);
    cal
}

// ------------------------------------------------------------ expansion

/// The object with its recurrence expanded into the instances
/// overlapping [from, to), all times in UTC (RFC 4791 section 9.6.5).
pub fn expand(obj: &CalendarObject, zones: &mut Zones, from: i64, to: i64) -> Component {
    let mut cal = Component {
        name: obj.cal.name.clone(),
        props: obj.cal.props.clone(),
        comps: Vec::new(),
    };
    let recurring = obj
        .master()
        .is_some_and(|m| m.prop("RRULE").is_some() || m.prop("RDATE").is_some())
        || obj.components().count() > 1;
    for (i, c) in object_instances(obj, zones, from, to) {
        let mut out = c.clone();
        for name in [
            "RRULE",
            "RDATE",
            "EXDATE",
            "EXRULE",
            "RECURRENCE-ID",
            "DTSTART",
            "DTEND",
            "DUE",
            "DURATION",
        ] {
            out.remove(name);
        }
        let all_day = c
            .prop("DTSTART")
            .and_then(DateTime::from_prop)
            .is_some_and(|d| d.date_only);
        let put = |name: &str, t: i64| {
            if all_day {
                let mut p = Property::new(name, Civil::from_secs(t).format_date());
                p.set_param("VALUE", "DATE");
                p
            } else {
                Property::new(name, format_utc(t))
            }
        };
        if c.prop("DTSTART").is_some() {
            out.props.push(put("DTSTART", i.start));
        }
        if let Some(e) = i.end {
            if c.prop("DUE").is_some() {
                out.props.push(put("DUE", e));
            } else if c.prop("DTEND").is_some() || c.prop("DURATION").is_some() {
                out.props.push(put("DTEND", e));
            }
        } else if let Some(due) = c.prop("DUE") {
            out.props.push(due.clone());
        }
        if recurring {
            out.props.push(put("RECURRENCE-ID", i.rid));
        }
        cal.comps.push(out);
    }
    cal
}

// ------------------------------------------------------- partial data

/// What `calendar-data` asks to see of each object (RFC 4791 section
/// 9.6): some components, some properties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompSelect {
    pub name: String,
    /// `None` means every property.
    pub props: Option<Vec<String>>,
    /// `None` means every component.
    pub comps: Option<Vec<CompSelect>>,
}

impl CompSelect {
    pub fn apply(&self, c: &Component) -> Component {
        let mut out = Component::new(&c.name);
        out.props = match &self.props {
            None => c.props.clone(),
            Some(names) => c
                .props
                .iter()
                .filter(|p| names.iter().any(|n| n.eq_ignore_ascii_case(&p.name)))
                .cloned()
                .collect(),
        };
        out.comps = match &self.comps {
            None => c.comps.clone(),
            Some(sel) => c
                .comps
                .iter()
                .filter_map(|sub| {
                    sel.iter()
                        .find(|s| s.name.eq_ignore_ascii_case(&sub.name))
                        .map(|s| s.apply(sub))
                })
                .collect(),
        };
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::time::Civil;

    fn t(s: &str) -> i64 {
        crate::time::parse_utc(s).unwrap()
    }

    fn obj(body: &str) -> CalendarObject {
        CalendarObject::parse(&format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//test//EN\r\n{body}END:VCALENDAR\r\n"
        ))
        .unwrap()
    }

    #[test]
    fn checks() {
        let bad = |body: &str| {
            CalendarObject::parse(&format!(
                "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{body}END:VCALENDAR\r\n"
            ))
            .is_err()
        };
        assert!(bad(""));
        assert!(
            bad("BEGIN:VEVENT\r\nDTSTART:20260101T100000Z\r\nEND:VEVENT\r\n"),
            "no UID"
        );
        assert!(bad(
            "BEGIN:VEVENT\r\nUID:a\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:b\r\nRECURRENCE-ID:20260101T100000Z\r\nEND:VEVENT\r\n"
        ));
        assert!(bad(
            "BEGIN:VEVENT\r\nUID:a\r\nEND:VEVENT\r\nBEGIN:VTODO\r\nUID:a\r\nEND:VTODO\r\n"
        ));
        assert!(bad(
            "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:nope\r\nEND:VEVENT\r\n"
        ));
        assert!(bad(
            "BEGIN:VEVENT\r\nUID:a\r\nRRULE:FREQ=DAILY\r\nEND:VEVENT\r\n"
        ));
        assert!(bad(
            "BEGIN:VEVENT\r\nUID:a\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:a\r\nEND:VEVENT\r\n"
        ));
        assert!(CalendarObject::parse("BEGIN:VCALENDAR\r\nVERSION:2.0\r\nMETHOD:REQUEST\r\nBEGIN:VEVENT\r\nUID:a\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n").is_err());
        let o = obj("BEGIN:VTODO\r\nUID:x\r\nSUMMARY:do\r\nEND:VTODO\r\n");
        assert_eq!(o.kind, "VTODO");
        assert_eq!(o.uid, "x");
    }

    #[test]
    fn recurring_event_with_override_and_exdate() {
        let o = obj(
            "BEGIN:VEVENT\r\nUID:r\r\nDTSTART;TZID=Europe/Bucharest:20261201T090000\r\nDTEND;TZID=Europe/Bucharest:20261201T100000\r\nRRULE:FREQ=DAILY;COUNT=5\r\nEXDATE;TZID=Europe/Bucharest:20261203T090000\r\nEND:VEVENT\r\nBEGIN:VEVENT\r\nUID:r\r\nRECURRENCE-ID;TZID=Europe/Bucharest:20261204T090000\r\nDTSTART;TZID=Europe/Bucharest:20261204T150000\r\nDTEND;TZID=Europe/Bucharest:20261204T160000\r\nEND:VEVENT\r\n",
        );
        let mut z = Zones::new(Some(&o.cal), None);
        let all = object_instances(&o, &mut z, MIN_TIME, MAX_TIME);
        let starts: Vec<String> = all.iter().map(|(i, _)| format_utc(i.start)).collect();
        assert_eq!(
            starts,
            [
                "20261201T070000Z",
                "20261202T070000Z",
                "20261204T130000Z",
                "20261205T070000Z"
            ]
        );
        assert!(component_in_range(
            &o,
            "VEVENT",
            &mut z,
            t("20261204T125959Z"),
            t("20261204T130001Z")
        ));
        assert!(!component_in_range(
            &o,
            "VEVENT",
            &mut z,
            t("20261203T060000Z"),
            t("20261203T090000Z")
        ));
        assert_eq!(
            o.bounds(&mut z),
            (t("20261201T070000Z"), Some(t("20261205T080000Z")))
        );
        let ex = expand(&o, &mut z, t("20261202T000000Z"), t("20261205T000000Z"));
        assert_eq!(ex.comps.len(), 2);
        assert_eq!(ex.comps[0].value("RECURRENCE-ID"), Some("20261202T070000Z"));
        assert_eq!(ex.comps[1].value("DTSTART"), Some("20261204T130000Z"));
        assert!(ex.comps.iter().all(|c| c.prop("RRULE").is_none()));
    }

    #[test]
    fn infinite_rules_have_open_bounds() {
        let o = obj(
            "BEGIN:VEVENT\r\nUID:w\r\nDTSTART:20200106T100000Z\r\nDURATION:PT1H\r\nRRULE:FREQ=WEEKLY\r\nEND:VEVENT\r\n",
        );
        let mut z = Zones::new(Some(&o.cal), None);
        assert_eq!(o.bounds(&mut z), (t("20200106T100000Z"), None));
        assert!(component_in_range(
            &o,
            "VEVENT",
            &mut z,
            t("20991228T100000Z"),
            t("20991228T103000Z")
        ));
    }

    #[test]
    fn all_day_and_floating() {
        let o = obj("BEGIN:VEVENT\r\nUID:d\r\nDTSTART;VALUE=DATE:20261224\r\nEND:VEVENT\r\n");
        let mut z = Zones::new(Some(&o.cal), None);
        assert!(component_in_range(
            &o,
            "VEVENT",
            &mut z,
            t("20261224T230000Z"),
            t("20261225T000000Z")
        ));
        assert!(!component_in_range(
            &o,
            "VEVENT",
            &mut z,
            t("20261225T000000Z"),
            t("20261226T000000Z")
        ));
        // In a calendar set to Bucharest, the day starts two hours earlier.
        let tz = crate::vobject::parse("BEGIN:VCALENDAR\r\nBEGIN:VTIMEZONE\r\nTZID:Europe/Bucharest\r\nEND:VTIMEZONE\r\nEND:VCALENDAR\r\n").unwrap();
        let mut z = Zones::new(Some(&o.cal), Some(&tz[0]));
        assert!(component_in_range(
            &o,
            "VEVENT",
            &mut z,
            t("20261223T220000Z"),
            t("20261223T223000Z")
        ));
    }

    #[test]
    fn todo_ranges() {
        let due = obj("BEGIN:VTODO\r\nUID:t\r\nDUE:20261210T120000Z\r\nEND:VTODO\r\n");
        let mut z = Zones::new(None, None);
        assert!(component_in_range(
            &due,
            "VTODO",
            &mut z,
            t("20261210T000000Z"),
            t("20261211T000000Z")
        ));
        assert!(!component_in_range(
            &due,
            "VTODO",
            &mut z,
            t("20261211T000000Z"),
            t("20261212T000000Z")
        ));
        let none = obj("BEGIN:VTODO\r\nUID:n\r\nEND:VTODO\r\n");
        assert!(component_in_range(
            &none,
            "VTODO",
            &mut z,
            t("20261211T000000Z"),
            t("20261212T000000Z")
        ));
        let both = obj(
            "BEGIN:VTODO\r\nUID:b\r\nDTSTART:20261201T000000Z\r\nDUE:20261205T000000Z\r\nEND:VTODO\r\n",
        );
        assert!(component_in_range(
            &both,
            "VTODO",
            &mut z,
            t("20261203T000000Z"),
            t("20261204T000000Z")
        ));
        assert!(!component_in_range(
            &both,
            "VTODO",
            &mut z,
            t("20261206T000000Z"),
            t("20261207T000000Z")
        ));
    }

    #[test]
    fn freebusy() {
        let o = obj(
            "BEGIN:VEVENT\r\nUID:f\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nRRULE:FREQ=DAILY;COUNT=3\r\nEND:VEVENT\r\n",
        );
        let mut z = Zones::new(None, None);
        let busy = busy_periods(&o, &mut z, t("20261201T093000Z"), t("20261203T000000Z"));
        assert_eq!(busy.len(), 2);
        assert_eq!(busy[0].start, t("20261201T093000Z"));
        let transparent = obj(
            "BEGIN:VEVENT\r\nUID:g\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nTRANSP:TRANSPARENT\r\nEND:VEVENT\r\n",
        );
        assert!(busy_periods(&transparent, &mut z, MIN_TIME, MAX_TIME).is_empty());
        let merged = merge_busy(vec![
            Busy {
                start: 0,
                end: 10,
                tentative: false,
            },
            Busy {
                start: 5,
                end: 20,
                tentative: false,
            },
            Busy {
                start: 30,
                end: 40,
                tentative: true,
            },
        ]);
        assert_eq!(merged.len(), 2);
        assert_eq!(merged[0].end, 20);
        let cal = freebusy_calendar(&merged, 0, 100, 0, &[], None);
        assert!(
            cal.serialize()
                .contains("FREEBUSY;FBTYPE=BUSY-TENTATIVE:19700101T000030Z/19700101T000040Z")
        );
    }

    #[test]
    fn alarms() {
        let o = obj(
            "BEGIN:VEVENT\r\nUID:a\r\nDTSTART:20261201T090000Z\r\nBEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nEND:VALARM\r\nEND:VEVENT\r\n",
        );
        let mut z = Zones::new(None, None);
        assert!(alarm_in_range(
            &o,
            &mut z,
            t("20261201T084000Z"),
            t("20261201T085000Z")
        ));
        assert!(!alarm_in_range(
            &o,
            &mut z,
            t("20261201T085000Z"),
            t("20261201T090000Z")
        ));
    }

    #[test]
    fn partial_data() {
        let o = obj(
            "BEGIN:VEVENT\r\nUID:p\r\nSUMMARY:s\r\nDESCRIPTION:d\r\nBEGIN:VALARM\r\nTRIGGER:-PT1M\r\nEND:VALARM\r\nEND:VEVENT\r\n",
        );
        let sel = CompSelect {
            name: "VCALENDAR".into(),
            props: None,
            comps: Some(vec![CompSelect {
                name: "VEVENT".into(),
                props: Some(vec!["UID".into(), "SUMMARY".into()]),
                comps: Some(vec![]),
            }]),
        };
        let out = sel.apply(&o.cal);
        let ev = &out.comps[0];
        assert_eq!(ev.props.len(), 2);
        assert!(ev.comps.is_empty());
        let _ = Civil::from_secs(0);
    }
}
