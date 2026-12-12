//! A small, namespace-aware XML tree for WebDAV request bodies, and the
//! writer for `multistatus` answers.
//!
//! Requests are parsed whole into a tree with limits on depth and size,
//! after the body itself was limited. A `DOCTYPE` is refused, so no entity
//! can be declared, expanded or fetched.

use quick_xml::{
    NsReader, XmlVersion,
    events::Event,
    name::{Namespace, ResolveResult},
};
use std::fmt::Write as _;

pub const DAV: &str = "DAV:";
pub const CALDAV: &str = "urn:ietf:params:xml:ns:caldav";
pub const CARDDAV: &str = "urn:ietf:params:xml:ns:carddav";
pub const CS: &str = "http://calendarserver.org/ns/";
pub const ICAL: &str = "http://apple.com/ns/ical/";

/// Deepest nesting a request may have.
const MAX_DEPTH: usize = 48;
/// Most elements a request may have.
const MAX_ELEMENTS: usize = 50_000;

/// A namespaced XML element.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Element {
    pub ns: String,
    pub name: String,
    /// Attributes by local name (WebDAV doesn't namespace its attributes).
    pub attrs: Vec<(String, String)>,
    pub children: Vec<Element>,
    /// The element's own text, its pieces joined.
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Name {
    pub ns: String,
    pub name: String,
}

impl Name {
    pub fn new(ns: &str, name: &str) -> Self {
        Name {
            ns: ns.to_owned(),
            name: name.to_owned(),
        }
    }

    pub fn is(&self, ns: &str, name: &str) -> bool {
        self.ns == ns && self.name == name
    }
}

impl Element {
    pub fn new(ns: &str, name: &str) -> Self {
        Element {
            ns: ns.to_owned(),
            name: name.to_owned(),
            ..Default::default()
        }
    }

    pub fn is(&self, ns: &str, name: &str) -> bool {
        self.ns == ns && self.name == name
    }

    pub fn qname(&self) -> Name {
        Name::new(&self.ns, &self.name)
    }

    pub fn child(&self, ns: &str, name: &str) -> Option<&Element> {
        self.children.iter().find(|c| c.is(ns, name))
    }

    pub fn children_named<'a>(
        &'a self,
        ns: &'a str,
        name: &'a str,
    ) -> impl Iterator<Item = &'a Element> + 'a {
        self.children.iter().filter(move |c| c.is(ns, name))
    }

    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }

    /// The text of this element and every element inside it.
    pub fn all_text(&self) -> String {
        let mut s = self.text.clone();
        for c in &self.children {
            s.push_str(&c.all_text());
        }
        s
    }

    /// The element as XML text, declaring its namespaces itself, so it
    /// can be stored and given back later as it came.
    pub fn to_xml(&self) -> String {
        let mut out = String::new();
        let mut prefixes = Prefixes::default();
        self.write(&mut out, &mut prefixes);
        out
    }

    fn write(&self, out: &mut String, prefixes: &mut Prefixes) {
        let (prefix, decl) = prefixes.get(&self.ns);
        let tag = qualified(&prefix, &self.name);
        let _ = write!(out, "<{tag}");
        if let Some(d) = &decl {
            out.push_str(d);
        }
        for (k, v) in &self.attrs {
            let _ = write!(out, " {}=\"{}\"", k, escape_attr(v));
        }
        if self.children.is_empty() && self.text.is_empty() {
            out.push_str("/>");
        } else {
            out.push('>');
            out.push_str(&escape(&self.text));
            for c in &self.children {
                c.write(out, prefixes);
            }
            let _ = write!(out, "</{tag}>");
        }
        if decl.is_some() {
            prefixes.pop(&self.ns);
        }
    }
}

/// Namespace prefixes declared while writing one stored element.
#[derive(Default)]
struct Prefixes {
    declared: Vec<String>,
}

impl Prefixes {
    /// The prefix for `ns`, and the declaration to add when it is new.
    fn get(&mut self, ns: &str) -> (String, Option<String>) {
        if ns.is_empty() {
            return (String::new(), None);
        }
        if let Some(i) = self.declared.iter().position(|d| d == ns) {
            return (format!("x{i}"), None);
        }
        let i = self.declared.len();
        self.declared.push(ns.to_owned());
        (
            format!("x{i}"),
            Some(format!(" xmlns:x{i}=\"{}\"", escape_attr(ns))),
        )
    }

    fn pop(&mut self, ns: &str) {
        if self.declared.last().map(String::as_str) == Some(ns) {
            self.declared.pop();
        }
    }
}

fn qualified(prefix: &str, name: &str) -> String {
    if prefix.is_empty() {
        name.to_owned()
    } else {
        format!("{prefix}:{name}")
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum XmlError {
    #[error("the request body is not well-formed XML: {0}")]
    Syntax(String),
    #[error("the request body has no root element")]
    Empty,
    #[error("the request body is too deeply nested or too large")]
    TooBig,
    #[error("the request body may not declare a DOCTYPE")]
    Doctype,
}

fn predefined(name: &str) -> Option<char> {
    Some(match name {
        "amp" => '&',
        "lt" => '<',
        "gt" => '>',
        "quot" => '"',
        "apos" => '\'',
        _ => return None,
    })
}

fn bad(e: impl std::fmt::Display) -> XmlError {
    XmlError::Syntax(e.to_string())
}

fn ns_of(r: &ResolveResult<'_>) -> Result<String, XmlError> {
    match r {
        ResolveResult::Bound(Namespace(ns)) => Ok((*ns).to_owned()),
        ResolveResult::Unbound => Ok(String::new()),
        ResolveResult::Unknown(p) => Err(XmlError::Syntax(format!("unknown prefix {p:?}"))),
    }
}

/// Parses a whole document into its root element.
pub fn parse(input: &str) -> Result<Element, XmlError> {
    let mut reader = NsReader::from_str(input);
    let cfg = reader.config_mut();
    cfg.check_end_names = true;
    cfg.expand_empty_elements = false;
    let mut stack: Vec<Element> = Vec::new();
    let mut root: Option<Element> = None;
    let mut count = 0usize;
    loop {
        let (res, ev) = reader.read_resolved_event().map_err(bad)?;
        match ev {
            Event::Start(ref e) | Event::Empty(ref e) => {
                count += 1;
                if count > MAX_ELEMENTS || stack.len() >= MAX_DEPTH {
                    return Err(XmlError::TooBig);
                }
                if root.is_some() {
                    return Err(XmlError::Syntax("content after the root element".into()));
                }
                let ns = ns_of(&res)?;
                let name = e.local_name().as_ref().to_owned();
                let mut el = Element {
                    ns,
                    name,
                    ..Default::default()
                };
                for a in e.attributes() {
                    let a = a.map_err(bad)?;
                    let key = a.key.as_ref();
                    if key == "xmlns" || key.starts_with("xmlns:") {
                        continue;
                    }
                    let local = key.rsplit(':').next().unwrap_or(key).to_owned();
                    let value = a.normalized_value(XmlVersion::Implicit1_0).map_err(bad)?;
                    el.attrs.push((local, value.into_owned()));
                }
                if matches!(ev, Event::Empty(_)) {
                    match stack.last_mut() {
                        Some(parent) => parent.children.push(el),
                        None => root = Some(el),
                    }
                } else {
                    stack.push(el);
                }
            }
            Event::End(_) => {
                let el = stack
                    .pop()
                    .ok_or_else(|| XmlError::Syntax("unexpected end tag".into()))?;
                match stack.last_mut() {
                    Some(parent) => parent.children.push(el),
                    None => root = Some(el),
                }
            }
            Event::Text(t) => {
                let s = t.xml10_content();
                match stack.last_mut() {
                    Some(el) => el.text.push_str(&s),
                    None if s.trim().is_empty() => {}
                    None => return Err(XmlError::Syntax("text outside the root".into())),
                }
            }
            Event::CData(t) => {
                if let Some(el) = stack.last_mut() {
                    el.text.push_str(&t.xml10_content());
                }
            }
            Event::GeneralRef(r) => {
                let c = if r.is_char_ref() {
                    r.resolve_char_ref().map_err(bad)?
                } else {
                    predefined(&r.xml10_content())
                };
                let c = c.ok_or_else(|| XmlError::Syntax("unknown entity".into()))?;
                if let Some(el) = stack.last_mut() {
                    el.text.push(c);
                }
            }
            Event::DocType(_) => return Err(XmlError::Doctype),
            Event::Decl(_) | Event::PI(_) | Event::Comment(_) => {}
            Event::Eof => break,
        }
        if input.len() > 64 * 1024 * 1024 {
            return Err(XmlError::TooBig);
        }
    }
    if !stack.is_empty() {
        return Err(XmlError::Syntax("unclosed element".into()));
    }
    let mut root = root.ok_or(XmlError::Empty)?;
    trim_whitespace(&mut root);
    Ok(root)
}

/// Drops the whitespace between elements, keeping text of leaf elements.
fn trim_whitespace(el: &mut Element) {
    if !el.children.is_empty() && el.text.trim().is_empty() {
        el.text.clear();
    }
    for c in &mut el.children {
        trim_whitespace(c);
    }
}

pub fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '\r' => out.push_str("&#13;"),
            // XML 1.0 can't carry other control characters at all.
            c if (c as u32) < 0x20 && c != '\n' && c != '\t' => {}
            c => out.push(c),
        }
    }
    out
}

pub fn escape_attr(s: &str) -> String {
    escape(s).replace('"', "&quot;")
}

// ------------------------------------------------------------------ writer

/// Prefixes used in every answer. Other namespaces are declared where
/// they appear.
const FIXED: &[(&str, &str)] = &[
    ("d", DAV),
    ("c", CALDAV),
    ("card", CARDDAV),
    ("cs", CS),
    ("ical", ICAL),
];

fn fixed_prefix(ns: &str) -> Option<&'static str> {
    FIXED.iter().find(|(_, n)| *n == ns).map(|(p, _)| *p)
}

/// Writes XML answers with the fixed prefixes declared on the root.
pub struct Writer {
    out: String,
    stack: Vec<String>,
    /// A fragment goes inside a document that declared the prefixes.
    fragment: bool,
}

impl Writer {
    pub fn new() -> Self {
        Writer {
            out: String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n"),
            stack: Vec::new(),
            fragment: false,
        }
    }

    /// A writer for a piece of a document, to be added with `raw`.
    pub fn fragment() -> Self {
        Writer {
            out: String::new(),
            stack: Vec::new(),
            fragment: true,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.out.is_empty()
    }

    /// Writes an element that came in a request, empty: the name of a
    /// property that wasn't found, say.
    pub fn empty_name(&mut self, ns: &str, name: &str) -> &mut Self {
        self.empty(ns, name)
    }

    fn tag(&self, ns: &str, name: &str) -> (String, String) {
        match fixed_prefix(ns) {
            Some(p) => (format!("{p}:{name}"), String::new()),
            None if ns.is_empty() => (name.to_owned(), String::new()),
            None => (
                format!("x:{name}"),
                format!(" xmlns:x=\"{}\"", escape_attr(ns)),
            ),
        }
    }

    fn root_decls(&self) -> String {
        if self.fragment || !self.stack.is_empty() {
            return String::new();
        }
        let mut s = String::new();
        for (p, ns) in FIXED {
            let _ = write!(s, " xmlns:{p}=\"{ns}\"");
        }
        s
    }

    pub fn open(&mut self, ns: &str, name: &str) -> &mut Self {
        self.open_attrs(ns, name, &[])
    }

    pub fn open_attrs(&mut self, ns: &str, name: &str, attrs: &[(&str, &str)]) -> &mut Self {
        let (tag, decl) = self.tag(ns, name);
        let roots = self.root_decls();
        let _ = write!(self.out, "<{tag}{roots}{decl}");
        for (k, v) in attrs {
            let _ = write!(self.out, " {k}=\"{}\"", escape_attr(v));
        }
        self.out.push('>');
        self.stack.push(tag);
        self
    }

    pub fn close(&mut self) -> &mut Self {
        if let Some(tag) = self.stack.pop() {
            let _ = write!(self.out, "</{tag}>");
        }
        self
    }

    pub fn empty(&mut self, ns: &str, name: &str) -> &mut Self {
        self.empty_attrs(ns, name, &[])
    }

    pub fn empty_attrs(&mut self, ns: &str, name: &str, attrs: &[(&str, &str)]) -> &mut Self {
        let (tag, decl) = self.tag(ns, name);
        let roots = self.root_decls();
        let _ = write!(self.out, "<{tag}{roots}{decl}");
        for (k, v) in attrs {
            let _ = write!(self.out, " {k}=\"{}\"", escape_attr(v));
        }
        self.out.push_str("/>");
        self
    }

    pub fn text_el(&mut self, ns: &str, name: &str, text: &str) -> &mut Self {
        self.open(ns, name);
        self.out.push_str(&escape(text));
        self.close()
    }

    pub fn text(&mut self, text: &str) -> &mut Self {
        self.out.push_str(&escape(text));
        self
    }

    /// XML that was checked before, like a stored dead property.
    pub fn raw(&mut self, xml: &str) -> &mut Self {
        self.out.push_str(xml);
        self
    }

    pub fn href(&mut self, href: &str) -> &mut Self {
        self.text_el(DAV, "href", href)
    }

    pub fn finish(mut self) -> String {
        while !self.stack.is_empty() {
            self.close();
        }
        self.out
    }
}

impl Default for Writer {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_namespaces_and_text() {
        let x = r#"<?xml version="1.0"?>
<D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:displayname/>
    <C:calendar-description>a &amp; b &#65;</C:calendar-description>
    <x:color xmlns:x="http://apple.com/ns/ical/" a="1">#ff0000</x:color>
  </D:prop>
</D:propfind>"#;
        let root = parse(x).unwrap();
        assert!(root.is(DAV, "propfind"));
        let prop = root.child(DAV, "prop").unwrap();
        assert_eq!(prop.children.len(), 3);
        assert_eq!(prop.children[1].text, "a & b A");
        assert_eq!(prop.children[2].ns, ICAL);
        assert_eq!(prop.children[2].attr("a"), Some("1"));
        assert_eq!(root.text, "");
    }

    #[test]
    fn default_namespace() {
        let root = parse(r#"<propfind xmlns="DAV:"><allprop/></propfind>"#).unwrap();
        assert!(root.is(DAV, "propfind"));
        assert!(root.child(DAV, "allprop").is_some());
    }

    #[test]
    fn refuses_doctype_and_bad_xml() {
        let x = r#"<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><x>&a;</x>"#;
        assert_eq!(parse(x), Err(XmlError::Doctype));
        assert!(parse("<a><b></a>").is_err());
        assert!(parse("").is_err());
        assert!(parse("<a/><b/>").is_err());
        assert!(parse("<x:a/>").is_err());
        let deep = "<a>".repeat(100) + &"</a>".repeat(100);
        assert_eq!(parse(&deep), Err(XmlError::TooBig));
    }

    #[test]
    fn element_round_trip() {
        let el = parse(r#"<x:color xmlns:x="urn:x" k="v">a&lt;b<y:z xmlns:y="urn:y"/></x:color>"#)
            .unwrap();
        let again = parse(&el.to_xml()).unwrap();
        assert_eq!(el, again);
    }

    #[test]
    fn writer() {
        let mut w = Writer::new();
        w.open(DAV, "multistatus").open(DAV, "response");
        w.href("/a&b");
        w.empty("urn:other", "thing");
        let s = w.finish();
        assert!(s.contains(r#"<d:multistatus xmlns:d="DAV:""#));
        assert!(s.contains("<d:href>/a&amp;b</d:href>"));
        assert!(s.contains(r#"<x:thing xmlns:x="urn:other"/>"#));
        assert!(parse(&s).is_ok());
    }
}
