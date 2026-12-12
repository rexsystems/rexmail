//! The query filters of CalDAV (RFC 4791 section 9.7) and CardDAV
//! (RFC 6352 section 10.5): parsed from the request, then tested on each
//! object.

use crate::{
    calendar::{self, CalendarObject},
    time::{DateTime, Zones, parse_utc},
    vobject::{Component, Property},
    xml::{CALDAV, CARDDAV, Element},
};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum FilterError {
    #[error("the filter isn't valid: {0}")]
    Invalid(String),
    #[error("the collation {0} isn't supported")]
    Collation(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collation {
    AsciiCasemap,
    UnicodeCasemap,
    Octet,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchType {
    Equals,
    Contains,
    StartsWith,
    EndsWith,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMatch {
    pub text: String,
    pub collation: Collation,
    pub negate: bool,
    pub match_type: MatchType,
}

impl TextMatch {
    fn parse(el: &Element) -> Result<Self, FilterError> {
        let collation = match el.attr("collation").unwrap_or("i;ascii-casemap") {
            "i;ascii-casemap" => Collation::AsciiCasemap,
            "i;unicode-casemap" => Collation::UnicodeCasemap,
            "i;octet" => Collation::Octet,
            other => return Err(FilterError::Collation(other.to_owned())),
        };
        let negate = matches!(el.attr("negate-condition"), Some("yes"));
        let match_type = match el.attr("match-type").unwrap_or("contains") {
            "equals" => MatchType::Equals,
            "contains" => MatchType::Contains,
            "starts-with" => MatchType::StartsWith,
            "ends-with" => MatchType::EndsWith,
            other => return Err(FilterError::Invalid(format!("match-type {other}"))),
        };
        Ok(TextMatch {
            text: el.text.clone(),
            collation,
            negate,
            match_type,
        })
    }

    pub fn matches(&self, value: &str) -> bool {
        let fold = |s: &str| match self.collation {
            Collation::AsciiCasemap => s.to_ascii_lowercase(),
            Collation::UnicodeCasemap => s.to_lowercase(),
            Collation::Octet => s.to_owned(),
        };
        let (v, t) = (fold(value), fold(&self.text));
        let hit = match self.match_type {
            MatchType::Equals => v == t,
            MatchType::Contains => v.contains(&t),
            MatchType::StartsWith => v.starts_with(&t),
            MatchType::EndsWith => v.ends_with(&t),
        };
        hit != self.negate
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TimeRange {
    pub start: i64,
    pub end: i64,
}

impl TimeRange {
    pub fn parse(el: &Element) -> Result<Self, FilterError> {
        let get = |name: &str| -> Result<Option<i64>, FilterError> {
            match el.attr(name) {
                None => Ok(None),
                Some(v) => parse_utc(v)
                    .map(Some)
                    .ok_or_else(|| FilterError::Invalid(format!("{name}={v} must be a UTC time"))),
            }
        };
        let start = get("start")?;
        let end = get("end")?;
        if start.is_none() && end.is_none() {
            return Err(FilterError::Invalid("time-range needs start or end".into()));
        }
        let r = TimeRange {
            start: start.unwrap_or(calendar::MIN_TIME),
            end: end.unwrap_or(calendar::MAX_TIME),
        };
        if r.end <= r.start {
            return Err(FilterError::Invalid(
                "time-range ends before it starts".into(),
            ));
        }
        Ok(r)
    }
}

// ------------------------------------------------------------ CalDAV

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompFilter {
    pub name: String,
    pub not_defined: bool,
    pub time_range: Option<TimeRange>,
    pub props: Vec<PropFilter>,
    pub comps: Vec<CompFilter>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropFilter {
    pub name: String,
    pub not_defined: bool,
    pub time_range: Option<TimeRange>,
    pub text: Vec<TextMatch>,
    pub params: Vec<ParamFilter>,
    /// CardDAV: whether every test must pass.
    pub all_of: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParamFilter {
    pub name: String,
    pub not_defined: bool,
    pub text: Option<TextMatch>,
}

fn name_attr(el: &Element) -> Result<String, FilterError> {
    el.attr("name")
        .map(|n| n.trim().to_ascii_uppercase())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| FilterError::Invalid(format!("{} without name", el.name)))
}

fn parse_param_filter(el: &Element, ns: &str) -> Result<ParamFilter, FilterError> {
    Ok(ParamFilter {
        name: name_attr(el)?,
        not_defined: el.child(ns, "is-not-defined").is_some(),
        text: el
            .child(ns, "text-match")
            .map(TextMatch::parse)
            .transpose()?,
    })
}

fn parse_prop_filter(el: &Element, ns: &str) -> Result<PropFilter, FilterError> {
    let mut f = PropFilter {
        name: name_attr(el)?,
        not_defined: el.child(ns, "is-not-defined").is_some(),
        time_range: None,
        text: Vec::new(),
        params: Vec::new(),
        all_of: el.attr("test") == Some("allof"),
    };
    for c in &el.children {
        if c.ns != ns {
            continue;
        }
        match c.name.as_str() {
            "time-range" => f.time_range = Some(TimeRange::parse(c)?),
            "text-match" => f.text.push(TextMatch::parse(c)?),
            "param-filter" => f.params.push(parse_param_filter(c, ns)?),
            _ => {}
        }
    }
    Ok(f)
}

pub fn parse_comp_filter(el: &Element) -> Result<CompFilter, FilterError> {
    let mut f = CompFilter {
        name: name_attr(el)?,
        not_defined: el.child(CALDAV, "is-not-defined").is_some(),
        time_range: None,
        props: Vec::new(),
        comps: Vec::new(),
    };
    for c in &el.children {
        if c.ns != CALDAV {
            continue;
        }
        match c.name.as_str() {
            "time-range" => f.time_range = Some(TimeRange::parse(c)?),
            "prop-filter" => f.props.push(parse_prop_filter(c, CALDAV)?),
            "comp-filter" => f.comps.push(parse_comp_filter(c)?),
            _ => {}
        }
    }
    Ok(f)
}

/// The `C:filter` of a calendar-query: one comp-filter for VCALENDAR.
pub fn parse_cal_filter(el: &Element) -> Result<CompFilter, FilterError> {
    let comp = el
        .child(CALDAV, "comp-filter")
        .ok_or_else(|| FilterError::Invalid("filter needs a comp-filter".into()))?;
    let f = parse_comp_filter(comp)?;
    if f.name != "VCALENDAR" {
        return Err(FilterError::Invalid(
            "the top comp-filter must be VCALENDAR".into(),
        ));
    }
    Ok(f)
}

impl CompFilter {
    /// The component kind the filter asks for, like VEVENT, when it does.
    pub fn wanted_kind(&self) -> Option<&str> {
        self.comps
            .iter()
            .find(|c| !c.not_defined)
            .map(|c| c.name.as_str())
    }

    /// The time range on the object's main component, for the index.
    pub fn main_time_range(&self) -> Option<TimeRange> {
        self.comps
            .iter()
            .find(|c| !c.not_defined)
            .and_then(|c| c.time_range)
    }

    /// Tests the whole object (this filter is the VCALENDAR one).
    pub fn matches(&self, obj: &CalendarObject, zones: &mut Zones) -> bool {
        self.test_in(obj, &obj.cal, zones)
    }

    /// Tests this filter's props and sub-filters against `comp`, which
    /// already has this filter's name.
    fn test_in(&self, obj: &CalendarObject, comp: &Component, zones: &mut Zones) -> bool {
        if !self.props.iter().all(|p| p.matches(comp, zones)) {
            return false;
        }
        self.comps.iter().all(|sub| {
            let children: Vec<&Component> = comp.comps_named(&sub.name).collect();
            if sub.not_defined {
                return children.is_empty();
            }
            if children.is_empty() {
                return false;
            }
            if let Some(tr) = sub.time_range {
                let in_range = match sub.name.as_str() {
                    "VALARM" => calendar::alarm_in_range(obj, zones, tr.start, tr.end),
                    name if comp.name == "VCALENDAR" => {
                        calendar::component_in_range(obj, name, zones, tr.start, tr.end)
                    }
                    _ => false,
                };
                if !in_range {
                    return false;
                }
            }
            children.iter().any(|c| sub.test_in(obj, c, zones))
        })
    }
}

impl PropFilter {
    fn matches(&self, comp: &Component, zones: &mut Zones) -> bool {
        let props: Vec<&Property> = comp.props_named(&self.name).collect();
        if self.not_defined {
            return props.is_empty();
        }
        props.iter().any(|p| self.matches_prop(p, zones))
    }

    fn matches_prop(&self, p: &Property, zones: &mut Zones) -> bool {
        if let Some(tr) = self.time_range {
            let Some(dt) = DateTime::from_prop(p) else {
                return false;
            };
            let t = zones.to_utc(&dt);
            if !(tr.start <= t && t < tr.end) {
                return false;
            }
        }
        let value = p.text();
        let texts = self.text.iter().map(|m| m.matches(&value));
        let params = self.params.iter().map(|f| f.matches(p));
        let mut tests = texts.chain(params);
        if self.all_of {
            tests.all(|x| x)
        } else {
            let v: Vec<bool> = tests.collect();
            v.is_empty() || v.into_iter().any(|x| x)
        }
    }
}

impl ParamFilter {
    fn matches(&self, p: &Property) -> bool {
        let values = p.param_values(&self.name);
        let defined = p.has_param(&self.name);
        if self.not_defined {
            return !defined;
        }
        if !defined {
            return false;
        }
        match &self.text {
            None => true,
            Some(m) => {
                // vCard 3 writes `TYPE=a,b` as one value; test each part.
                values
                    .iter()
                    .flat_map(|v| v.split(','))
                    .any(|v| m.matches(v))
            }
        }
    }
}

// ------------------------------------------------------------ CardDAV

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CardFilter {
    pub all_of: bool,
    pub props: Vec<PropFilter>,
}

pub fn parse_card_filter(el: &Element) -> Result<CardFilter, FilterError> {
    let mut props = Vec::new();
    for c in el.children_named(CARDDAV, "prop-filter") {
        props.push(parse_prop_filter(c, CARDDAV)?);
    }
    Ok(CardFilter {
        all_of: el.attr("test") == Some("allof"),
        props,
    })
}

impl CardFilter {
    pub fn matches(&self, card: &Component) -> bool {
        if self.props.is_empty() {
            return true;
        }
        let mut zones = Zones::new(None, None);
        let mut results = self.props.iter().map(|p| p.matches(card, &mut zones));
        if self.all_of {
            results.all(|x| x)
        } else {
            results.any(|x| x)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::xml::parse;

    fn cal(body: &str) -> CalendarObject {
        CalendarObject::parse(&format!(
            "BEGIN:VCALENDAR\r\nVERSION:2.0\r\n{body}END:VCALENDAR\r\n"
        ))
        .unwrap()
    }

    fn cal_filter(x: &str) -> CompFilter {
        let el = parse(&format!(
            r#"<C:filter xmlns:C="urn:ietf:params:xml:ns:caldav">{x}</C:filter>"#
        ))
        .unwrap();
        parse_cal_filter(&el).unwrap()
    }

    #[test]
    fn caldav_filters() {
        let o = cal(
            "BEGIN:VEVENT\r\nUID:1\r\nSUMMARY:Team Meeting\r\nDTSTART:20261201T090000Z\r\nDTEND:20261201T100000Z\r\nATTENDEE;PARTSTAT=ACCEPTED:mailto:a@example.com\r\nEND:VEVENT\r\n",
        );
        let mut z = Zones::new(Some(&o.cal), None);
        let f = cal_filter(
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20261201T000000Z" end="20261202T000000Z"/></C:comp-filter></C:comp-filter>"#,
        );
        assert_eq!(f.wanted_kind(), Some("VEVENT"));
        assert!(f.matches(&o, &mut z));
        let f = cal_filter(
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="20261202T000000Z"/></C:comp-filter></C:comp-filter>"#,
        );
        assert!(!f.matches(&o, &mut z));
        let f = cal_filter(
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VTODO"/></C:comp-filter>"#,
        );
        assert!(!f.matches(&o, &mut z));
        let f = cal_filter(
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="SUMMARY"><C:text-match>meeting</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>"#,
        );
        assert!(f.matches(&o, &mut z));
        let f = cal_filter(
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="SUMMARY"><C:text-match collation="i;octet">meeting</C:text-match></C:prop-filter></C:comp-filter></C:comp-filter>"#,
        );
        assert!(!f.matches(&o, &mut z));
        let f = cal_filter(
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="LOCATION"><C:is-not-defined/></C:prop-filter><C:prop-filter name="ATTENDEE"><C:param-filter name="PARTSTAT"><C:text-match>accepted</C:text-match></C:param-filter></C:prop-filter></C:comp-filter></C:comp-filter>"#,
        );
        assert!(f.matches(&o, &mut z));
        let f = cal_filter(
            r#"<C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:prop-filter name="DTSTART"><C:time-range start="20261201T085959Z" end="20261201T090001Z"/></C:prop-filter></C:comp-filter></C:comp-filter>"#,
        );
        assert!(f.matches(&o, &mut z));
    }

    #[test]
    fn caldav_filter_errors() {
        let el = parse(r#"<C:filter xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp-filter name="VCALENDAR"><C:prop-filter name="X"><C:text-match collation="i;klingon">a</C:text-match></C:prop-filter></C:comp-filter></C:filter>"#).unwrap();
        assert_eq!(
            parse_cal_filter(&el),
            Err(FilterError::Collation("i;klingon".into()))
        );
        let el = parse(r#"<C:filter xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp-filter name="VEVENT"/></C:filter>"#).unwrap();
        assert!(parse_cal_filter(&el).is_err());
        let el = parse(r#"<C:filter xmlns:C="urn:ietf:params:xml:ns:caldav"><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"><C:time-range start="2026"/></C:comp-filter></C:comp-filter></C:filter>"#).unwrap();
        assert!(parse_cal_filter(&el).is_err());
    }

    #[test]
    fn carddav_filters() {
        let card = crate::vcard::Card::parse("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:c\r\nFN:Ana Pop\r\nEMAIL;TYPE=INTERNET,WORK:ana@example.com\r\nEND:VCARD\r\n").unwrap().card;
        let f = |x: &str| {
            let el = parse(&format!(
                r#"<CR:filter xmlns:CR="urn:ietf:params:xml:ns:carddav" {x}</CR:filter>"#
            ))
            .unwrap();
            parse_card_filter(&el).unwrap()
        };
        assert!(f(r#"><CR:prop-filter name="FN"><CR:text-match match-type="starts-with">ana</CR:text-match></CR:prop-filter>"#).matches(&card));
        assert!(!f(r#"><CR:prop-filter name="FN"><CR:text-match match-type="equals">ana</CR:text-match></CR:prop-filter>"#).matches(&card));
        assert!(f(r#"><CR:prop-filter name="EMAIL"><CR:param-filter name="TYPE"><CR:text-match match-type="equals">work</CR:text-match></CR:param-filter></CR:prop-filter>"#).matches(&card));
        assert!(
            f(r#"test="anyof"><CR:prop-filter name="NICKNAME"/><CR:prop-filter name="FN"/>"#)
                .matches(&card)
        );
        assert!(
            !f(r#"test="allof"><CR:prop-filter name="NICKNAME"/><CR:prop-filter name="FN"/>"#)
                .matches(&card)
        );
        assert!(
            f(r#"><CR:prop-filter name="TEL"><CR:is-not-defined/></CR:prop-filter>"#)
                .matches(&card)
        );
        assert!(f(r#"><CR:prop-filter name="FN"><CR:text-match negate-condition="yes">bob</CR:text-match></CR:prop-filter>"#).matches(&card));
        assert!(!f(r#"><CR:prop-filter name="EMAIL" test="allof"><CR:text-match>ana</CR:text-match><CR:text-match>bob</CR:text-match></CR:prop-filter>"#).matches(&card));
    }
}
