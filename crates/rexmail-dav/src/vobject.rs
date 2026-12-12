//! The text format shared by iCalendar (RFC 5545) and vCard (RFC 6350,
//! RFC 2426): folded content lines grouped by BEGIN/END into components.
//!
//! Parsing keeps property values as they were written (escaped), so data
//! is given back to clients the way they sent it, apart from line folding.

use std::fmt::Write as _;

/// Most content lines one object may have.
const MAX_LINES: usize = 200_000;
/// Deepest nesting of components.
const MAX_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Component {
    /// Upper case, like `VEVENT`.
    pub name: String,
    pub props: Vec<Property>,
    pub comps: Vec<Component>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Property {
    /// vCard groups, like `item1` in `item1.EMAIL`.
    pub group: Option<String>,
    /// Upper case, like `DTSTART`.
    pub name: String,
    pub params: Vec<Param>,
    /// As written, with its escapes.
    pub value: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Param {
    /// Upper case.
    pub name: String,
    /// Without quotes. A bare vCard 2.1 style parameter (`TEL;WORK:`) has
    /// no values.
    pub values: Vec<String>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ParseError {
    #[error("line {0}: {1}")]
    Line(usize, String),
    #[error("the data has no {0} object")]
    Missing(String),
    #[error("the data is too large or too deeply nested")]
    TooBig,
}

impl Property {
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Property {
            group: None,
            name: name.to_ascii_uppercase(),
            params: Vec::new(),
            value: value.into(),
        }
    }

    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .and_then(|p| p.values.first())
            .map(String::as_str)
    }

    pub fn param_values(&self, name: &str) -> Vec<&str> {
        self.params
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(name))
            .flat_map(|p| p.values.iter().map(String::as_str))
            .collect()
    }

    pub fn has_param(&self, name: &str) -> bool {
        self.params
            .iter()
            .any(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn set_param(&mut self, name: &str, value: &str) {
        let name = name.to_ascii_uppercase();
        self.params.retain(|p| p.name != name);
        self.params.push(Param {
            name,
            values: vec![value.to_owned()],
        });
    }

    pub fn remove_param(&mut self, name: &str) {
        self.params.retain(|p| !p.name.eq_ignore_ascii_case(name));
    }

    /// The value with text escapes undone.
    pub fn text(&self) -> String {
        unescape_text(&self.value)
    }
}

impl Component {
    pub fn new(name: &str) -> Self {
        Component {
            name: name.to_ascii_uppercase(),
            ..Default::default()
        }
    }

    pub fn prop(&self, name: &str) -> Option<&Property> {
        self.props
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn prop_mut(&mut self, name: &str) -> Option<&mut Property> {
        self.props
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn props_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Property> + 'a {
        self.props
            .iter()
            .filter(move |p| p.name.eq_ignore_ascii_case(name))
    }

    pub fn value(&self, name: &str) -> Option<&str> {
        self.prop(name).map(|p| p.value.as_str())
    }

    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        match self.prop_mut(name) {
            Some(p) => {
                p.value = value;
                p.params.clear();
            }
            None => self.props.push(Property::new(name, value)),
        }
    }

    pub fn remove(&mut self, name: &str) {
        self.props.retain(|p| !p.name.eq_ignore_ascii_case(name));
    }

    pub fn comps_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Component> + 'a {
        self.comps
            .iter()
            .filter(move |c| c.name.eq_ignore_ascii_case(name))
    }

    /// Writes the component with CRLF line ends and lines folded at 75
    /// octets.
    pub fn serialize(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        fold_into(out, &format!("BEGIN:{}", self.name));
        for p in &self.props {
            fold_into(out, &p.to_line());
        }
        for c in &self.comps {
            c.write(out);
        }
        fold_into(out, &format!("END:{}", self.name));
    }
}

impl Property {
    pub fn to_line(&self) -> String {
        let mut line = String::new();
        if let Some(g) = &self.group {
            line.push_str(g);
            line.push('.');
        }
        line.push_str(&self.name);
        for p in &self.params {
            line.push(';');
            line.push_str(&p.name);
            if p.values.is_empty() {
                continue;
            }
            line.push('=');
            for (i, v) in p.values.iter().enumerate() {
                if i > 0 {
                    line.push(',');
                }
                // Quotes can't be escaped in parameter values; drop them.
                let v = v.replace('"', "");
                if v.contains([':', ';', ',']) {
                    let _ = write!(line, "\"{v}\"");
                } else {
                    line.push_str(&v);
                }
            }
        }
        line.push(':');
        line.push_str(&self.value);
        line
    }
}

/// Appends `line` folded to 75 octets, never inside a UTF-8 character.
fn fold_into(out: &mut String, line: &str) {
    let mut width = 0;
    for c in line.chars() {
        let len = c.len_utf8();
        if width + len > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += len;
    }
    out.push_str("\r\n");
}

/// Undoes line folding: a line break followed by a space or tab joins
/// the lines.
pub fn unfold(input: &str) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for raw in input.split('\n') {
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        if let Some(rest) = raw.strip_prefix([' ', '\t'])
            && let Some(last) = lines.last_mut()
        {
            last.push_str(rest);
            continue;
        }
        lines.push(raw.to_owned());
    }
    lines
}

/// Parses one content line.
pub fn parse_line(line: &str) -> Result<Property, String> {
    // The name runs to the first ';' or ':'.
    let end = line
        .find([';', ':'])
        .ok_or_else(|| "a line without ':'".to_owned())?;
    let full_name = &line[..end];
    if full_name.is_empty() {
        return Err("a line without a name".into());
    }
    let (group, name) = match full_name.rsplit_once('.') {
        Some((g, n)) => (Some(g.to_owned()), n),
        None => (None, full_name),
    };
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(format!("{full_name:?} is not a property name"));
    }
    let mut prop = Property {
        group,
        name: name.to_ascii_uppercase(),
        params: Vec::new(),
        value: String::new(),
    };
    let bytes = line.as_bytes();
    let mut i = end;
    while i < bytes.len() && bytes[i] == b';' {
        i += 1;
        let start = i;
        while i < bytes.len() && !matches!(bytes[i], b'=' | b';' | b':') {
            i += 1;
        }
        let pname = line[start..i].trim().to_ascii_uppercase();
        if pname.is_empty() {
            return Err("an empty parameter name".into());
        }
        let mut values = Vec::new();
        if i < bytes.len() && bytes[i] == b'=' {
            i += 1;
            loop {
                if i < bytes.len() && bytes[i] == b'"' {
                    i += 1;
                    let s = i;
                    while i < bytes.len() && bytes[i] != b'"' {
                        i += 1;
                    }
                    if i >= bytes.len() {
                        return Err("an unclosed quote".into());
                    }
                    values.push(line[s..i].to_owned());
                    i += 1;
                } else {
                    let s = i;
                    while i < bytes.len() && !matches!(bytes[i], b',' | b';' | b':') {
                        i += 1;
                    }
                    values.push(line[s..i].to_owned());
                }
                if i < bytes.len() && bytes[i] == b',' {
                    i += 1;
                    continue;
                }
                break;
            }
        }
        prop.params.push(Param {
            name: pname,
            values,
        });
    }
    if i >= bytes.len() || bytes[i] != b':' {
        return Err("a line without ':'".into());
    }
    prop.value = line[i + 1..].to_owned();
    Ok(prop)
}

/// Parses every top-level component in `input`.
pub fn parse(input: &str) -> Result<Vec<Component>, ParseError> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let lines = unfold(input);
    if lines.len() > MAX_LINES {
        return Err(ParseError::TooBig);
    }
    let mut stack: Vec<Component> = Vec::new();
    let mut done = Vec::new();
    for (n, line) in lines.iter().enumerate() {
        let n = n + 1;
        if line.trim().is_empty() {
            continue;
        }
        if line.chars().any(|c| c.is_control() && c != '\t') {
            return Err(ParseError::Line(n, "control characters".into()));
        }
        let prop = parse_line(line).map_err(|e| ParseError::Line(n, e))?;
        match prop.name.as_str() {
            "BEGIN" => {
                if stack.len() >= MAX_DEPTH {
                    return Err(ParseError::TooBig);
                }
                let name = prop.value.trim().to_ascii_uppercase();
                if name.is_empty() {
                    return Err(ParseError::Line(n, "BEGIN without a name".into()));
                }
                stack.push(Component::new(&name));
            }
            "END" => {
                let c = stack
                    .pop()
                    .ok_or_else(|| ParseError::Line(n, "END without BEGIN".into()))?;
                if !c.name.eq_ignore_ascii_case(prop.value.trim()) {
                    return Err(ParseError::Line(
                        n,
                        format!("END:{} closes {}", prop.value.trim(), c.name),
                    ));
                }
                match stack.last_mut() {
                    Some(parent) => parent.comps.push(c),
                    None => done.push(c),
                }
            }
            _ => match stack.last_mut() {
                Some(c) => c.props.push(prop),
                None => return Err(ParseError::Line(n, "a property outside BEGIN/END".into())),
            },
        }
    }
    if let Some(c) = stack.last() {
        return Err(ParseError::Line(
            lines.len(),
            format!("{} is not closed", c.name),
        ));
    }
    Ok(done)
}

/// Undoes the TEXT escapes of RFC 5545 and RFC 6350.
pub fn unescape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n' | 'N') => out.push('\n'),
            Some(c) => out.push(c),
            None => out.push('\\'),
        }
    }
    out
}

/// Escapes text for a TEXT value.
pub fn escape_text(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_and_serialize() {
        let data = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//x//y\r\nBEGIN:VEVENT\r\nUID:1\r\nSUMMARY:Long\r\n  line\r\nATTENDEE;CN=\"Doe, Jane\";ROLE=REQ-PARTICIPANT:mailto:jane@example.com\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n";
        let comps = parse(data).unwrap();
        assert_eq!(comps.len(), 1);
        let cal = &comps[0];
        assert_eq!(cal.name, "VCALENDAR");
        let ev = &cal.comps[0];
        assert_eq!(ev.value("SUMMARY"), Some("Long line"));
        let att = ev.prop("attendee").unwrap();
        assert_eq!(att.param("cn"), Some("Doe, Jane"));
        assert_eq!(att.value, "mailto:jane@example.com");
        let out = cal.serialize();
        assert!(out.contains(
            "ATTENDEE;CN=\"Doe, Jane\";ROLE=REQ-PARTICIPANT:mailto:jane@example.com\r\n"
        ));
        assert_eq!(parse(&out).unwrap()[0], *cal);
    }

    #[test]
    fn vcard_groups_and_bare_params() {
        let data = "BEGIN:VCARD\nVERSION:3.0\nitem1.EMAIL;type=INTERNET,pref:a@example.com\nTEL;WORK;VOICE:+1 555\nFN:A\nEND:VCARD\n";
        let c = &parse(data).unwrap()[0];
        let e = c.prop("EMAIL").unwrap();
        assert_eq!(e.group.as_deref(), Some("item1"));
        assert_eq!(e.param_values("TYPE"), vec!["INTERNET", "pref"]);
        let t = c.prop("TEL").unwrap();
        assert_eq!(t.params.len(), 2);
        assert!(t.params[0].values.is_empty());
        assert!(
            c.serialize()
                .contains("item1.EMAIL;TYPE=INTERNET,pref:a@example.com")
        );
    }

    #[test]
    fn errors() {
        assert!(parse("BEGIN:VCALENDAR\r\n").is_err());
        assert!(parse("BEGIN:A\r\nEND:B\r\n").is_err());
        assert!(parse("FOO:bar\r\n").is_err());
        assert!(parse("BEGIN:A\r\nno colon\r\nEND:A\r\n").is_err());
        assert!(parse("BEGIN:A\r\nX;P=\"open:1\r\nEND:A\r\n").is_err());
        let deep = "BEGIN:A\r\n".repeat(20) + &"END:A\r\n".repeat(20);
        assert_eq!(parse(&deep), Err(ParseError::TooBig));
    }

    #[test]
    fn folding_respects_utf8() {
        let mut c = Component::new("VEVENT");
        c.set("SUMMARY", "é".repeat(100));
        let s = c.serialize();
        for line in s.split("\r\n") {
            assert!(line.len() <= 75);
        }
        assert_eq!(parse(&s).unwrap()[0], c);
    }

    #[test]
    fn text_escapes() {
        assert_eq!(unescape_text("a\\, b\\; c\\nd\\\\"), "a, b; c\nd\\");
        assert_eq!(escape_text("a, b; c\nd\\"), "a\\, b\\; c\\nd\\\\");
    }
}
