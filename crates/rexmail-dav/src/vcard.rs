//! vCards (RFC 6350 version 4.0 and RFC 2426 version 3.0): the checks an
//! address object resource must pass (RFC 6352 section 6.3.2) and the
//! conversion between the two versions, for clients that ask for the
//! other one.

use crate::vobject::{self, Component, Param, Property};

#[derive(Debug, Clone)]
pub struct Card {
    pub card: Component,
    pub uid: String,
    /// `3.0` or `4.0`.
    pub version: String,
}

impl Card {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut comps = vobject::parse(text).map_err(|e| e.to_string())?;
        if comps.len() != 1 || comps[0].name != "VCARD" {
            return Err("expected exactly one VCARD".into());
        }
        let card = comps.remove(0);
        let version = card
            .value("VERSION")
            .map(|v| v.trim().to_owned())
            .ok_or("VCARD needs VERSION")?;
        if version != "3.0" && version != "4.0" {
            return Err(format!(
                "vCard version {version} isn't supported; use 3.0 or 4.0"
            ));
        }
        if card.prop("FN").is_none() {
            return Err("VCARD needs FN".into());
        }
        let uid = card
            .value("UID")
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())
            .ok_or("VCARD needs UID")?;
        if uid.len() > 1024 {
            return Err("UID is too long".into());
        }
        Ok(Card { card, uid, version })
    }

    /// The card as the given version (`3.0` or `4.0`).
    pub fn as_version(&self, version: &str) -> Component {
        match (self.version.as_str(), version) {
            ("3.0", "4.0") => to_v4(&self.card),
            ("4.0", "3.0") => to_v3(&self.card),
            _ => self.card.clone(),
        }
    }
}

/// Splits vCard 3 `TYPE=a,b` and bare `;WORK` parameters into a list of
/// lower-case types.
fn types_of(p: &Property) -> Vec<String> {
    let mut out = Vec::new();
    for param in &p.params {
        if param.name == "TYPE" {
            for v in &param.values {
                out.extend(v.split(',').map(|t| t.trim().to_ascii_lowercase()));
            }
        } else if param.values.is_empty() {
            out.push(param.name.to_ascii_lowercase());
        }
    }
    out.retain(|t| !t.is_empty());
    out
}

fn with_types(p: &Property, types: Vec<String>, extra: Vec<Param>) -> Property {
    let mut q = p.clone();
    q.params
        .retain(|x| x.name != "TYPE" && !x.values.is_empty() && x.name != "PREF");
    if !types.is_empty() {
        q.params.push(Param {
            name: "TYPE".into(),
            values: types,
        });
    }
    q.params.extend(extra);
    q
}

fn media_type(t: &str) -> String {
    let t = t.to_ascii_lowercase();
    match t.as_str() {
        "jpeg" | "jpg" => "image/jpeg".into(),
        "png" => "image/png".into(),
        "gif" => "image/gif".into(),
        t if t.contains('/') => t.into(),
        t => format!("image/{t}"),
    }
}

fn to_v4(c: &Component) -> Component {
    let mut out = Component::new("VCARD");
    for p in &c.props {
        match p.name.as_str() {
            "VERSION" => out.props.push(Property::new("VERSION", "4.0")),
            "PHOTO" | "LOGO" | "SOUND" | "KEY"
                if p.param("ENCODING")
                    .is_some_and(|e| e.eq_ignore_ascii_case("b")) =>
            {
                let mime = p
                    .param("TYPE")
                    .map(media_type)
                    .unwrap_or_else(|| "application/octet-stream".into());
                let mut q =
                    Property::new(&p.name, format!("data:{mime};base64,{}", p.value.trim()));
                q.group = p.group.clone();
                out.props.push(q);
            }
            "TEL" | "EMAIL" | "ADR" | "URL" | "IMPP" => {
                let mut types = types_of(p);
                let mut extra = Vec::new();
                if let Some(i) = types.iter().position(|t| t == "pref") {
                    types.remove(i);
                    extra.push(Param {
                        name: "PREF".into(),
                        values: vec!["1".into()],
                    });
                }
                types.retain(|t| !matches!(t.as_str(), "internet" | "x400"));
                out.props.push(with_types(p, types, extra));
            }
            // Gone in version 4.
            "NAME" | "MAILER" | "LABEL" | "CLASS" | "PROFILE" | "SORT-STRING" => {}
            _ => out.props.push(p.clone()),
        }
    }
    out.comps = c.comps.clone();
    out
}

fn to_v3(c: &Component) -> Component {
    let mut out = Component::new("VCARD");
    for p in &c.props {
        match p.name.as_str() {
            "VERSION" => out.props.push(Property::new("VERSION", "3.0")),
            "PHOTO" | "LOGO" | "SOUND" | "KEY" if p.value.starts_with("data:") => {
                let rest = &p.value[5..];
                let Some((meta, data)) = rest.split_once(',') else {
                    continue;
                };
                let mut q = Property::new(&p.name, data);
                q.group = p.group.clone();
                q.set_param("ENCODING", "b");
                let mime = meta.trim_end_matches(";base64");
                if let Some(sub) = mime.strip_prefix("image/") {
                    q.set_param("TYPE", &sub.to_ascii_uppercase());
                }
                out.props.push(q);
            }
            "TEL" | "EMAIL" | "ADR" | "URL" | "IMPP" => {
                let mut types = types_of(p);
                if p.param("PREF").is_some() {
                    types.push("pref".into());
                }
                if p.name == "EMAIL" && !types.iter().any(|t| t == "internet") {
                    types.insert(0, "internet".into());
                }
                let mut q = with_types(p, types, Vec::new());
                q.remove_param("PREF");
                out.props.push(q);
            }
            // Only in version 4.
            "KIND" | "GENDER" | "LANG" | "ANNIVERSARY" | "XML" | "CLIENTPIDMAP" | "MEMBER" => {
                out.props.push(Property {
                    name: format!("X-{}", p.name),
                    ..p.clone()
                });
            }
            _ => out.props.push(p.clone()),
        }
    }
    out.comps = c.comps.clone();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const V3: &str = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u1\r\nFN:Ana Pop\r\nN:Pop;Ana;;;\r\nEMAIL;TYPE=INTERNET,WORK,pref:ana@example.com\r\nTEL;WORK;VOICE:+40 21 000\r\nPHOTO;ENCODING=b;TYPE=JPEG:AAEC\r\nEND:VCARD\r\n";

    #[test]
    fn checks() {
        assert!(Card::parse(V3).is_ok());
        assert!(
            Card::parse("BEGIN:VCARD\r\nVERSION:2.1\r\nUID:a\r\nFN:a\r\nEND:VCARD\r\n").is_err()
        );
        assert!(Card::parse("BEGIN:VCARD\r\nVERSION:4.0\r\nFN:a\r\nEND:VCARD\r\n").is_err());
        assert!(Card::parse("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:a\r\nEND:VCARD\r\n").is_err());
        assert!(Card::parse("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n").is_err());
    }

    #[test]
    fn converts_both_ways() {
        let c = Card::parse(V3).unwrap();
        let v4 = c.as_version("4.0");
        assert_eq!(v4.value("VERSION"), Some("4.0"));
        let email = v4.prop("EMAIL").unwrap();
        assert_eq!(email.param("PREF"), Some("1"));
        assert_eq!(email.param_values("TYPE"), vec!["work"]);
        assert_eq!(v4.value("PHOTO"), Some("data:image/jpeg;base64,AAEC"));
        assert_eq!(
            v4.prop("TEL").unwrap().param_values("TYPE"),
            vec!["work", "voice"]
        );
        let again = Card::parse(&v4.serialize()).unwrap().as_version("3.0");
        assert_eq!(again.value("PHOTO"), Some("AAEC"));
        assert_eq!(again.prop("PHOTO").unwrap().param("ENCODING"), Some("b"));
        assert!(
            again
                .prop("EMAIL")
                .unwrap()
                .param_values("TYPE")
                .contains(&"pref")
        );
        assert_eq!(c.as_version("3.0"), c.card);
    }
}
