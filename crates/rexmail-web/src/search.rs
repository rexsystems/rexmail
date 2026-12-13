//! The panel's search box: mail in every folder, contacts, events, and for
//! those who manage them, accounts, domains and aliases. Each part is
//! scoped exactly like the page it leads to, so a search never shows
//! something its user couldn't open.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    mail::{fill_summaries, has_flag, role_of},
    session::User,
};
use axum::{
    Json,
    extract::{Query, State},
};
use rexmail_dav::db::Owner;
use rexmail_store::{ListFilter, ListedMessage, Store, domain_of};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// Results of each kind, unless asked for more.
const FEW: usize = 6;
const MOST: usize = 100;
const MAX_QUERY: usize = 200;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SearchQuery {
    q: String,
    limit: Option<usize>,
}

struct Folder {
    id: i64,
    name: String,
    role: Option<&'static str>,
    owner: Option<String>,
}

/// The folders this account reads: its own and those shared with it.
fn folders(st: &Store, account: i64) -> ApiResult<Vec<Folder>> {
    let mut out: Vec<Folder> = st
        .mailboxes(account)?
        .into_iter()
        .map(|m| Folder {
            id: m.id,
            role: role_of(&m.name),
            name: m.name,
            owner: None,
        })
        .collect();
    out.extend(
        st.shared_with(account)?
            .into_iter()
            .filter(|s| s.rights.contains('r'))
            .map(|s| Folder {
                id: s.mailbox.id,
                name: s.mailbox.name,
                role: None,
                owner: Some(s.owner),
            }),
    );
    Ok(out)
}

fn message_json(f: &Folder, m: &ListedMessage) -> Value {
    let flags = &m.meta.flags;
    json!({
        "mailbox_id": f.id,
        "folder": f.name,
        "role": f.role,
        "owner": f.owner,
        "uid": m.meta.uid,
        "subject": m.summary.subject,
        "from": { "name": m.summary.from_name, "address": m.summary.from_addr },
        "recipients": m.summary.recipients,
        "date": m.summary.sent_at.unwrap_or(m.meta.internal_date),
        "preview": m.summary.preview,
        "attachments": m.summary.attachments,
        "seen": has_flag(flags, "\\Seen"),
        "flagged": has_flag(flags, "\\Flagged"),
    })
}

/// The newest matching messages over all folders, and how many match.
fn messages(st: &Store, account: i64, q: &str, limit: usize) -> ApiResult<(u64, Vec<Value>)> {
    let filter = ListFilter {
        query: Some(q.to_owned()),
        ..Default::default()
    };
    let mut total = 0;
    let mut found = Vec::new();
    for f in folders(st, account)? {
        fill_summaries(st, f.id)?;
        let (n, page) = st.list_messages(f.id, &filter, 0, limit)?;
        total += n;
        found.extend(
            page.iter()
                .map(|m| (m.meta.internal_date, message_json(&f, m))),
        );
    }
    found.sort_by_key(|(at, _)| std::cmp::Reverse(*at));
    found.truncate(limit);
    Ok((total, found.into_iter().map(|(_, v)| v).collect()))
}

/// Keeps what has every word in it, those starting with the first word
/// before the others.
fn pick<T>(items: Vec<T>, words: &[String], limit: usize, text: impl Fn(&T) -> String) -> Vec<T> {
    let mut found: Vec<(bool, String, T)> = items
        .into_iter()
        .filter_map(|i| {
            let t = text(&i).to_lowercase();
            words
                .iter()
                .all(|w| t.contains(w.as_str()))
                .then(|| (!t.starts_with(words[0].as_str()), t, i))
        })
        .collect();
    found.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    found.into_iter().take(limit).map(|(_, _, i)| i).collect()
}

/// Accounts, domains and aliases the account manages: all of them for a
/// server admin, those of their domains for a domain admin.
fn managed(st: &Store, user: &User, words: &[String], limit: usize) -> ApiResult<Value> {
    let only = if user.is_admin() {
        None
    } else {
        Some(st.managed_domains(user.info.id)?)
    };
    let mine = |domain: &str| match &only {
        None => true,
        Some(list) => list.iter().any(|d| d.eq_ignore_ascii_case(domain)),
    };
    if only.as_ref().is_some_and(Vec::is_empty) {
        return Ok(json!({ "accounts": [], "domains": [], "aliases": [] }));
    }
    let accounts = st
        .account_infos()?
        .into_iter()
        .filter(|a| mine(domain_of(&a.address)))
        .collect();
    let domains = st.domains()?.into_iter().filter(|d| mine(d)).collect();
    let aliases = st
        .aliases()?
        .into_iter()
        .filter(|a| mine(domain_of(&a.address)))
        .collect();
    let accounts = pick(accounts, words, limit, |a| {
        format!("{} {}", a.address, a.display_name)
    });
    let domains: Vec<String> = pick(domains, words, limit, String::clone);
    let aliases = pick(aliases, words, limit, |a| {
        format!("{} {}", a.address, a.target)
    });
    Ok(json!({
        "accounts": accounts
            .iter()
            .map(|a| json!({
                "id": a.id,
                "address": a.address,
                "display_name": a.display_name,
                "disabled": a.disabled,
            }))
            .collect::<Vec<_>>(),
        "domains": domains,
        "aliases": aliases
            .iter()
            .map(|a| json!({ "address": a.address, "target": a.target }))
            .collect::<Vec<_>>(),
    }))
}

pub async fn search(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Query(q): Query<SearchQuery>,
) -> ApiResult<Json<Value>> {
    let text = q.q.trim().to_owned();
    if text.is_empty() {
        return Err(ApiError::bad_request("write something to search for"));
    }
    if text.len() > MAX_QUERY {
        return Err(ApiError::bad_request("the search text is too long"));
    }
    let limit = q.limit.unwrap_or(FEW).clamp(1, MOST);
    let words: Vec<String> = text
        .to_lowercase()
        .replace('"', " ")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let dav = ctx.dav.clone();
    ctx.store
        .run(move |st| -> ApiResult<_> {
            let (total, messages) = messages(st, user.info.id, &text, limit)?;
            let mut out = json!({ "accounts": [], "domains": [], "aliases": [] });
            let (mut contacts, mut events) = (Vec::new(), Vec::new());
            if !words.is_empty() {
                out = managed(st, &user, &words, limit)?;
                if let Some(dav) = dav {
                    let me = Owner {
                        id: user.info.id,
                        address: user.info.address.clone(),
                    };
                    (contacts, events) = dav.panel_search(&me, &words, limit)?;
                }
            }
            out["messages"] = json!(messages);
            out["messages_total"] = json!(total);
            out["contacts"] = json!(contacts);
            out["events"] = json!(events);
            Ok(Json(out))
        })
        .await
}
