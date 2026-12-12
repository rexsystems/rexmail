//! Which remote folders a job copies, and into which local folders.
//!
//! By default every folder is copied under the same name, with the other
//! server's folder separator turned into `/`. The special folders (Sent,
//! Drafts, Junk, Trash, Archive) go to this server's own, found by their
//! special-use attribute or, failing that, by common names such as
//! "Sent Items" or "Deleted Messages". Virtual folders that only show mail
//! kept elsewhere (Gmail's "All Mail", "Starred") are skipped unless
//! included by name, so mail isn't copied twice.
//!
//! People can narrow this down with include and exclude patterns (`*` and
//! `?`), map folders by hand (`Old Mail/* => Archive/*`) and put
//! everything under one folder.

use crate::client::RemoteFolder;
use serde::{Deserialize, Serialize};

/// A job's folder settings.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FolderRules {
    /// Only folders matching one of these, when there are any.
    #[serde(default)]
    pub include: Vec<String>,
    /// Never folders matching one of these.
    #[serde(default)]
    pub exclude: Vec<String>,
    /// `(remote, local)`; a trailing `*` on both maps a whole subtree.
    #[serde(default)]
    pub map: Vec<(String, String)>,
    /// Put everything under this local folder.
    #[serde(default)]
    pub prefix: String,
}

impl FolderRules {
    /// Parses `remote => local` lines.
    pub fn parse_map(text: &str) -> Result<Vec<(String, String)>, String> {
        let mut out = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (a, b) = line
                .split_once("=>")
                .ok_or_else(|| format!("line {}: write it as `remote => local`", n + 1))?;
            let (a, b) = (a.trim(), b.trim());
            if a.is_empty() || b.is_empty() {
                return Err(format!("line {}: both sides need a folder", n + 1));
            }
            if a.ends_with('*') != b.ends_with('*') {
                return Err(format!(
                    "line {}: use * at the end of both sides or neither",
                    n + 1
                ));
            }
            out.push((a.to_owned(), b.to_owned()));
        }
        Ok(out)
    }

    /// One pattern per line, blank lines ignored.
    pub fn parse_patterns(text: &str) -> Vec<String> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.is_empty())
            .map(str::to_owned)
            .collect()
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.include.len() + self.exclude.len() + self.map.len() > 500 {
            return Err("too many folder rules".into());
        }
        if !self.prefix.is_empty() {
            check_local_name(&self.prefix)?;
        }
        for (_, local) in &self.map {
            check_local_name(local.trim_end_matches('*').trim_end_matches('/'))
                .or_else(|e| if local == "*" { Ok(()) } else { Err(e) })?;
        }
        Ok(())
    }
}

fn check_local_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 400
        || name.chars().any(char::is_control)
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains("//")
    {
        return Err(format!("{name:?} is not a usable folder name"));
    }
    Ok(())
}

/// What happens to one remote folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Planned {
    pub remote: String,
    /// `None` when it is skipped.
    pub local: Option<String>,
    /// Why it is skipped, or how the local name was chosen.
    pub note: &'static str,
    #[serde(skip)]
    pub raw: Vec<u8>,
}

const ROLES: &[(&str, &str, &[&str])] = &[
    (
        "\\Sent",
        "Sent",
        &[
            "sent",
            "sent items",
            "sent messages",
            "sent mail",
            "sent-mail",
            "[gmail]/sent mail",
            "[google mail]/sent mail",
            "gesendet",
            "gesendete elemente",
            "gesendete objekte",
            "envoyés",
            "elementos enviados",
            "posta inviata",
        ],
    ),
    (
        "\\Drafts",
        "Drafts",
        &[
            "drafts",
            "draft",
            "[gmail]/drafts",
            "[google mail]/drafts",
            "entwürfe",
            "brouillons",
            "borradores",
            "bozze",
        ],
    ),
    (
        "\\Junk",
        "Junk",
        &[
            "junk",
            "spam",
            "junk e-mail",
            "junk email",
            "bulk mail",
            "[gmail]/spam",
            "[google mail]/spam",
            "junk-e-mail",
        ],
    ),
    (
        "\\Trash",
        "Trash",
        &[
            "trash",
            "deleted items",
            "deleted messages",
            "bin",
            "[gmail]/trash",
            "[gmail]/bin",
            "[google mail]/trash",
            "[google mail]/bin",
            "papierkorb",
            "gelöschte elemente",
            "corbeille",
            "papelera",
            "cestino",
        ],
    ),
    ("\\Archive", "Archive", &["archive", "archives", "archiv"]),
];

/// Folders that only show mail kept in other folders.
const VIRTUAL: &[&str] = &["\\All", "\\Flagged", "\\Important"];

/// Case-insensitive glob with `*` and `?`.
pub fn glob(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.to_lowercase().chars().collect();
    let n: Vec<char> = name.to_lowercase().chars().collect();
    let (mut pi, mut ni) = (0, 0);
    let (mut star, mut mark) = (None, 0);
    while ni < n.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == n[ni]) {
            pi += 1;
            ni += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star = Some(pi);
            mark = ni;
            pi += 1;
        } else if let Some(s) = star {
            pi = s + 1;
            mark += 1;
            ni = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

/// The remote name with the server's separator turned into `/`.
fn path_of(f: &RemoteFolder) -> String {
    let Some(d) = f.delimiter.filter(|&d| d != '/') else {
        return f.name.clone();
    };
    f.name
        .split(d)
        .map(|part| part.replace('/', "_"))
        .collect::<Vec<_>>()
        .join("/")
}

fn clean(name: &str) -> String {
    let s: String = name.chars().filter(|c| !c.is_control()).collect();
    s.split('/')
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .collect::<Vec<_>>()
        .join("/")
}

/// Decides what happens to each remote folder.
pub fn plan(folders: &[RemoteFolder], rules: &FolderRules) -> Vec<Planned> {
    // Servers that keep every folder under INBOX (`INBOX.Sent`) get the
    // INBOX part removed, so `INBOX.Work` becomes `Work`.
    let inbox_namespace = folders.iter().any(|f| {
        f.delimiter == Some('.') && f.name.len() > 6 && f.name[..6].eq_ignore_ascii_case("INBOX.")
    });
    let path = |f: &RemoteFolder| -> String {
        let p = path_of(f);
        if inbox_namespace && p.len() > 6 && p[..6].eq_ignore_ascii_case("INBOX/") {
            p[6..].to_owned()
        } else {
            p
        }
    };
    // Roles claimed by an attribute win over names.
    let by_attr: Vec<&str> = ROLES
        .iter()
        .filter(|(attr, _, _)| folders.iter().any(|f| f.selectable() && f.has(attr)))
        .map(|(attr, _, _)| *attr)
        .collect();

    let mut out = Vec::new();
    let mut named_roles: Vec<&str> = Vec::new();
    for f in folders {
        let remote = f.name.clone();
        let raw = f.raw.clone();
        let skip = |note| Planned {
            remote: remote.clone(),
            local: None,
            note,
            raw: raw.clone(),
        };
        if !f.selectable() {
            out.push(skip("holds no mail"));
            continue;
        }
        let included = rules.include.iter().any(|p| glob(p, &f.name));
        if !rules.include.is_empty() && !included {
            out.push(skip("not included"));
            continue;
        }
        if rules.exclude.iter().any(|p| glob(p, &f.name)) {
            out.push(skip("excluded"));
            continue;
        }
        if !included && VIRTUAL.iter().any(|a| f.has(a)) {
            out.push(skip("shows mail from other folders"));
            continue;
        }

        let mut note = "same name";
        let mut local = None;
        for (from, to) in &rules.map {
            if let Some(stem) = from.strip_suffix('*') {
                if f.name.len() >= stem.len()
                    && f.name.is_char_boundary(stem.len())
                    && f.name[..stem.len()].eq_ignore_ascii_case(stem)
                {
                    let rest = path_of(&RemoteFolder {
                        name: f.name[stem.len()..].to_owned(),
                        ..f.clone()
                    });
                    local = Some(format!("{}{}", to.trim_end_matches('*'), rest));
                    note = "your mapping";
                    break;
                }
            } else if from.eq_ignore_ascii_case(&f.name) {
                local = Some(to.clone());
                note = "your mapping";
                break;
            }
        }
        if local.is_none() {
            if f.name == "INBOX" {
                local = Some("INBOX".to_owned());
            } else if let Some((_, to, _)) = ROLES.iter().find(|(attr, _, _)| f.has(attr)) {
                local = Some((*to).to_owned());
                note = "special folder";
            } else {
                let p = path(f);
                let lower = p.to_lowercase();
                let lower_full = f.name.to_lowercase().replace(['.'], "/");
                if let Some((attr, to, _)) = ROLES.iter().find(|(attr, _, names)| {
                    !by_attr.contains(attr)
                        && (names.contains(&lower.as_str()) || names.contains(&lower_full.as_str()))
                }) && !named_roles.contains(attr)
                {
                    named_roles.push(attr);
                    local = Some((*to).to_owned());
                    note = "special folder";
                } else {
                    local = Some(p);
                }
            }
        }
        let mut local = clean(&local.unwrap_or_default());
        if local.eq_ignore_ascii_case("INBOX") {
            local = "INBOX".to_owned();
        }
        if !rules.prefix.is_empty() {
            local = clean(&format!("{}/{local}", rules.prefix));
        }
        if local.is_empty() || local.len() > 500 {
            out.push(skip("no usable local name"));
            continue;
        }
        out.push(Planned {
            remote,
            local: Some(local),
            note,
            raw,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(name: &str, delim: char, attrs: &[&str]) -> RemoteFolder {
        RemoteFolder {
            raw: name.as_bytes().to_vec(),
            name: name.to_owned(),
            delimiter: Some(delim),
            attributes: attrs.iter().map(|s| s.to_string()).collect(),
        }
    }

    fn locals(p: &[Planned]) -> Vec<(String, Option<String>)> {
        p.iter()
            .map(|x| (x.remote.clone(), x.local.clone()))
            .collect()
    }

    #[test]
    fn globs() {
        assert!(glob("*", "anything"));
        assert!(glob("Old*", "old/2019"));
        assert!(glob("a?c", "abc"));
        assert!(!glob("a?c", "abbc"));
        assert!(glob("*/2019", "Archive/2019"));
        assert!(!glob("Spam", "Spam2"));
    }

    #[test]
    fn gmail_layout() {
        let folders = vec![
            f("INBOX", '/', &[]),
            f("[Gmail]", '/', &["\\Noselect"]),
            f("[Gmail]/All Mail", '/', &["\\All"]),
            f("[Gmail]/Sent Mail", '/', &["\\Sent"]),
            f("[Gmail]/Spam", '/', &["\\Junk"]),
            f("[Gmail]/Starred", '/', &["\\Flagged"]),
            f("[Gmail]/Trash", '/', &["\\Trash"]),
            f("Work/Clients", '/', &[]),
        ];
        let p = plan(&folders, &FolderRules::default());
        assert_eq!(
            locals(&p),
            vec![
                ("INBOX".into(), Some("INBOX".into())),
                ("[Gmail]".into(), None),
                ("[Gmail]/All Mail".into(), None),
                ("[Gmail]/Sent Mail".into(), Some("Sent".into())),
                ("[Gmail]/Spam".into(), Some("Junk".into())),
                ("[Gmail]/Starred".into(), None),
                ("[Gmail]/Trash".into(), Some("Trash".into())),
                ("Work/Clients".into(), Some("Work/Clients".into())),
            ]
        );
        // Asking for All Mail by name gets it.
        let rules = FolderRules {
            include: vec!["*All Mail".into()],
            ..Default::default()
        };
        let p = plan(&folders, &rules);
        assert_eq!(p.iter().filter(|x| x.local.is_some()).count(), 1, "{p:?}");
    }

    #[test]
    fn courier_layout_by_names() {
        let folders = vec![
            f("INBOX", '.', &[]),
            f("INBOX.Sent Items", '.', &[]),
            f("INBOX.Deleted Messages", '.', &[]),
            f("INBOX.Projects.2026", '.', &[]),
            f("INBOX.a/b", '.', &[]),
        ];
        let p = plan(&folders, &FolderRules::default());
        assert_eq!(
            locals(&p),
            vec![
                ("INBOX".into(), Some("INBOX".into())),
                ("INBOX.Sent Items".into(), Some("Sent".into())),
                ("INBOX.Deleted Messages".into(), Some("Trash".into())),
                ("INBOX.Projects.2026".into(), Some("Projects/2026".into())),
                ("INBOX.a/b".into(), Some("a_b".into())),
            ]
        );
    }

    #[test]
    fn rules_and_prefix() {
        let folders = vec![
            f("INBOX", '/', &[]),
            f("Sent", '/', &[]),
            f("Old/2019", '/', &[]),
            f("Old/2020", '/', &[]),
            f("Spam", '/', &[]),
        ];
        let rules = FolderRules {
            include: vec![],
            exclude: vec!["spam".into()],
            map: FolderRules::parse_map("Old/* => Archive/Old/*\n# comment\n").unwrap(),
            prefix: "Imported".into(),
        };
        rules.validate().unwrap();
        let p = plan(&folders, &rules);
        assert_eq!(
            locals(&p),
            vec![
                ("INBOX".into(), Some("Imported/INBOX".into())),
                ("Sent".into(), Some("Imported/Sent".into())),
                ("Old/2019".into(), Some("Imported/Archive/Old/2019".into())),
                ("Old/2020".into(), Some("Imported/Archive/Old/2020".into())),
                ("Spam".into(), None),
            ]
        );
        assert!(FolderRules::parse_map("a -> b").is_err());
        assert!(FolderRules::parse_map("a* => b").is_err());
        let bad = FolderRules {
            prefix: "/x".into(),
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }
}
