//! Mailbox/get, query and set. Folders are stored by their full IMAP
//! path (`Projects/2026`); JMAP sees the last part as the name and the
//! folder above as the parent.

use super::{
    Call, MethodError, MethodResult, SetResult, check_state, get_ids, get_properties, mailbox_id,
    matches, page, parse_id, set_args, set_error,
};
use crate::mail::{SPECIAL, role_of};
use rexmail_store::{ChangeKind, Mailbox, StoreError};
use serde_json::{Map, Value, json};
use std::collections::HashMap;

const DEFAULTS: &[&str] = &[
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
];

const MAX_DEPTH: usize = 10;

/// A folder as JMAP sees it.
pub(crate) struct Folder {
    pub mb: Mailbox,
    pub name: String,
    pub parent: Option<i64>,
    pub role: Option<&'static str>,
    pub sort: u32,
    pub total: u64,
    pub unread: u64,
}

/// All folders of the account, with names, parents and counts.
pub(crate) fn folders(call: &Call<'_>) -> MethodResult<Vec<Folder>> {
    let st = call.st();
    let mut list = st.mailboxes(call.account())?;
    // Of another person's folders, only those they share show.
    list.retain(|m| call.may(m.id, 'l'));
    let counts: HashMap<i64, (u64, u64)> = st
        .mailbox_counts(call.account())?
        .into_iter()
        .map(|c| (c.mailbox_id, (c.total, c.unread)))
        .collect();
    let by_path: HashMap<&str, i64> = list.iter().map(|m| (m.name.as_str(), m.id)).collect();
    let mut out = Vec::with_capacity(list.len());
    for mb in &list {
        // The nearest folder above that exists is the parent; the rest of
        // the path is the name.
        let mut parent = None;
        let mut name = mb.name.clone();
        let mut cut = mb.name.len();
        while let Some(i) = mb.name[..cut].rfind('/') {
            if let Some(id) = by_path.get(&mb.name[..i]) {
                parent = Some(*id);
                name = mb.name[i + 1..].to_owned();
                break;
            }
            cut = i;
        }
        let role = if parent.is_none() {
            role_of(&mb.name)
        } else {
            None
        };
        let sort = match role {
            Some(r) => SPECIAL.iter().position(|(_, x)| *x == r).unwrap_or(0) as u32 + 1,
            None => 100,
        };
        let (total, unread) = counts.get(&mb.id).copied().unwrap_or_default();
        out.push(Folder {
            mb: mb.clone(),
            name,
            parent,
            role,
            sort,
            total,
            unread,
        });
    }
    Ok(out)
}

fn rights(call: &Call<'_>, f: &Folder) -> Value {
    if call.shared.is_some() {
        let may = |c| call.may(f.mb.id, c);
        return json!({
            "mayReadItems": may('r'),
            "mayAddItems": may('i'),
            "mayRemoveItems": may('t') && may('e'),
            "maySetSeen": may('s'),
            "maySetKeywords": may('w'),
            "mayCreateChild": false,
            "mayRename": false,
            "mayDelete": false,
            "maySubmit": false,
        });
    }
    own_rights(f.role)
}

/// Rights in the account's own folders: special ones can't be renamed or
/// removed.
fn own_rights(role: Option<&str>) -> Value {
    let fixed = role.is_some();
    json!({
        "mayReadItems": true,
        "mayAddItems": true,
        "mayRemoveItems": true,
        "maySetSeen": true,
        "maySetKeywords": true,
        "mayCreateChild": true,
        "mayRename": !fixed,
        "mayDelete": !fixed,
        "maySubmit": true,
    })
}

fn to_json(call: &Call<'_>, f: &Folder, props: &[String]) -> Value {
    let mut o = Map::new();
    for p in props {
        let v = match p.as_str() {
            "id" => json!(mailbox_id(f.mb.id)),
            "name" => json!(f.name),
            "parentId" => json!(f.parent.map(mailbox_id)),
            "role" => json!(f.role),
            "sortOrder" => json!(f.sort),
            "totalEmails" | "totalThreads" => json!(f.total),
            "unreadEmails" | "unreadThreads" => json!(f.unread),
            "myRights" => rights(call, f),
            "isSubscribed" => json!(f.mb.subscribed),
            _ => continue,
        };
        o.insert(p.clone(), v);
    }
    Value::Object(o)
}

pub(crate) fn get(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let ids = get_ids(call, args)?;
    let props = get_properties(args, DEFAULTS)?;
    let state = call.state(ChangeKind::Mailbox)?;
    let all = folders(call)?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match ids {
        None => list.extend(all.iter().map(|f| to_json(call, f, &props))),
        Some(ids) => {
            for id in ids {
                match parse_id(&id, 'm').and_then(|n| all.iter().find(|f| f.mb.id == n)) {
                    Some(f) => list.push(to_json(call, f, &props)),
                    None => not_found.push(id),
                }
            }
        }
    }
    Ok(json!({
        "accountId": call.account_id(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) fn query(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let all = folders(call)?;
    let filter = args.get("filter").filter(|v| !v.is_null());
    let cond = |c: &Map<String, Value>, f: &Folder| -> MethodResult<bool> {
        for (k, v) in c {
            let ok = match k.as_str() {
                "parentId" => match v {
                    Value::Null => f.parent.is_none(),
                    Value::String(s) => {
                        let s = call.resolve(s).unwrap_or(s);
                        f.parent.is_some_and(|p| Some(p) == parse_id(s, 'm'))
                    }
                    _ => return Err(MethodError::invalid("parentId must be an id or null")),
                },
                "name" => v
                    .as_str()
                    .is_some_and(|n| f.name.to_lowercase().contains(&n.to_lowercase())),
                "role" => match v {
                    Value::Null => f.role.is_none(),
                    Value::String(r) => f.role == Some(r.as_str()),
                    _ => false,
                },
                "hasAnyRole" => v.as_bool() == Some(f.role.is_some()),
                "isSubscribed" => v.as_bool() == Some(f.mb.subscribed),
                other => {
                    return Err(MethodError::new(
                        "unsupportedFilter",
                        format!("can't filter folders by {other}"),
                    ));
                }
            };
            if !ok {
                return Ok(false);
            }
        }
        Ok(true)
    };
    let mut kept: Vec<&Folder> = Vec::new();
    for f in &all {
        if filter.is_none_or(|flt| matches(flt, f, &cond).unwrap_or(false)) {
            kept.push(f);
        }
    }
    if let Some(flt) = filter {
        // Surface a bad filter as an error rather than an empty list.
        if let Some(f) = all.first() {
            matches(flt, f, &cond)?;
        }
    }
    let mut sorts: Vec<(String, bool)> = Vec::new();
    if let Some(Value::Array(list)) = args.get("sort") {
        for s in list {
            let prop = s.get("property").and_then(Value::as_str).unwrap_or("");
            if !matches!(prop, "name" | "sortOrder") {
                return Err(MethodError::new(
                    "unsupportedSort",
                    format!("can't sort folders by {prop}"),
                ));
            }
            let asc = s
                .get("isAscending")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            sorts.push((prop.to_owned(), asc));
        }
    }
    kept.sort_by(|a, b| {
        for (p, asc) in &sorts {
            let o = match p.as_str() {
                "name" => a.name.to_lowercase().cmp(&b.name.to_lowercase()),
                _ => a.sort.cmp(&b.sort),
            };
            let o = if *asc { o } else { o.reverse() };
            if o.is_ne() {
                return o;
            }
        }
        a.mb.id.cmp(&b.mb.id)
    });
    if args.get("sortAsTree").and_then(Value::as_bool) == Some(true) {
        kept = as_tree(&kept);
    }
    let ids: Vec<String> = kept.iter().map(|f| mailbox_id(f.mb.id)).collect();
    let (position, ids_page) = page(&ids, args)?;
    let mut out = json!({
        "accountId": call.account_id(),
        "queryState": call.state(ChangeKind::Mailbox)?,
        "canCalculateChanges": false,
        "position": position,
        "ids": ids_page,
    });
    if args.get("calculateTotal").and_then(Value::as_bool) == Some(true) {
        out["total"] = json!(ids.len());
    }
    Ok(out)
}

/// Orders folders so each comes right after its parent, keeping the
/// given order among siblings.
fn as_tree<'a>(list: &[&'a Folder]) -> Vec<&'a Folder> {
    fn walk<'a>(parent: Option<i64>, list: &[&'a Folder], out: &mut Vec<&'a Folder>) {
        for f in list.iter().filter(|f| f.parent == parent) {
            out.push(f);
            walk(Some(f.mb.id), list, out);
        }
    }
    let mut out = Vec::with_capacity(list.len());
    walk(None, list, &mut out);
    // Folders whose parent was filtered out still show, at the end.
    for f in list {
        if !out.iter().any(|o| o.mb.id == f.mb.id) {
            out.push(f);
        }
    }
    out
}

/// Checks one part of a folder path.
fn check_name(name: &str) -> Result<(), Value> {
    if name.is_empty() || name.chars().count() > 100 {
        return Err(set_error(
            "invalidProperties",
            "a folder name needs 1 to 100 characters",
        ));
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '*' | '%' | '"' | '\\'))
    {
        return Err(set_error(
            "invalidProperties",
            "a folder name can't have / * % \" or \\ in it",
        ));
    }
    Ok(())
}

/// The path a folder gets under a parent.
fn path_under(call: &Call<'_>, parent: Option<i64>, name: &str) -> Result<String, Value> {
    check_name(name)?;
    let Some(pid) = parent else {
        if role_of(name).is_some() || name.eq_ignore_ascii_case("INBOX") {
            return Err(set_error("alreadyExists", format!("{name} already exists")));
        }
        return Ok(name.to_owned());
    };
    let p = match call.st().mailbox_by_id(pid) {
        Ok(Some(m)) if m.account_id == call.account() => m,
        _ => return Err(set_error("invalidProperties", "no such parent folder")),
    };
    let path = format!("{}/{name}", p.name);
    if path.matches('/').count() >= MAX_DEPTH {
        return Err(set_error(
            "invalidProperties",
            "folders are nested too deep",
        ));
    }
    Ok(path)
}

fn parent_arg(call: &Call<'_>, v: &Value) -> Result<Option<i64>, Value> {
    match v {
        Value::Null => Ok(None),
        Value::String(s) => call
            .resolve(s)
            .and_then(|s| parse_id(s, 'm'))
            .map(Some)
            .ok_or_else(|| set_error("invalidProperties", "no such parent folder")),
        _ => Err(set_error(
            "invalidProperties",
            "parentId must be an id or null",
        )),
    }
}

fn store_error(e: StoreError) -> Value {
    match e {
        StoreError::Exists(n) => set_error("alreadyExists", format!("{n} already exists")),
        StoreError::Invalid(m) => set_error("invalidProperties", m),
        StoreError::NotFound(_) => set_error("notFound", "no such folder"),
        other => {
            tracing::error!("jmap: {other}");
            set_error("serverFail", "something went wrong on the server")
        }
    }
}

fn create_one(call: &mut Call<'_>, o: &Map<String, Value>) -> Result<Value, Value> {
    for k in o.keys() {
        if !matches!(
            k.as_str(),
            "name" | "parentId" | "isSubscribed" | "role" | "sortOrder"
        ) {
            return Err(set_error(
                "invalidProperties",
                format!("{k} can't be set on a new folder"),
            ));
        }
    }
    if o.get("role").is_some_and(|r| !r.is_null()) {
        return Err(set_error(
            "invalidProperties",
            "folders with a role are made by the server",
        ));
    }
    if o.get("sortOrder")
        .is_some_and(|v| !v.is_null() && v != &json!(100))
    {
        return Err(set_error("invalidProperties", "sortOrder can't be chosen"));
    }
    let name = o
        .get("name")
        .and_then(Value::as_str)
        .ok_or_else(|| set_error("invalidProperties", "a folder needs a name"))?;
    let parent = parent_arg(call, o.get("parentId").unwrap_or(&Value::Null))?;
    let path = path_under(call, parent, name.trim())?;
    let mb = call
        .st()
        .create_mailbox(call.account(), &path)
        .map_err(store_error)?;
    let subscribed = o
        .get("isSubscribed")
        .and_then(Value::as_bool)
        .unwrap_or(true);
    if !subscribed {
        call.st()
            .set_subscribed(call.account(), &path, false)
            .map_err(store_error)?;
    }
    Ok(json!({
        "id": mailbox_id(mb.id),
        "role": null,
        "sortOrder": 100,
        "totalEmails": 0,
        "unreadEmails": 0,
        "totalThreads": 0,
        "unreadThreads": 0,
        "myRights": own_rights(None),
        "isSubscribed": subscribed,
    }))
}

fn update_one(call: &mut Call<'_>, id: &str, patch: &Map<String, Value>) -> Result<(), Value> {
    let all = folders(call).map_err(|e| set_error("serverFail", e.description))?;
    let f = parse_id(id, 'm')
        .and_then(|n| all.iter().find(|f| f.mb.id == n))
        .ok_or_else(|| set_error("notFound", "no such folder"))?;
    let mut name = f.name.clone();
    let mut parent = f.parent;
    for (k, v) in patch {
        match k.as_str() {
            "name" => {
                name = v
                    .as_str()
                    .ok_or_else(|| set_error("invalidProperties", "name must be text"))?
                    .trim()
                    .to_owned();
            }
            "parentId" => parent = parent_arg(call, v)?,
            "isSubscribed" => {
                let on = v.as_bool().ok_or_else(|| {
                    set_error("invalidProperties", "isSubscribed must be true or false")
                })?;
                call.st()
                    .set_subscribed(call.account(), &f.mb.name, on)
                    .map_err(store_error)?;
            }
            "role" if v.as_str() == f.role || (v.is_null() && f.role.is_none()) => {}
            "sortOrder" if v.as_u64() == Some(f.sort as u64) => {}
            other => {
                return Err(set_error(
                    "invalidProperties",
                    format!("{other} can't be changed"),
                ));
            }
        }
    }
    if name == f.name && parent == f.parent {
        return Ok(());
    }
    if f.role.is_some() || f.mb.name.eq_ignore_ascii_case("INBOX") {
        return Err(set_error(
            "forbidden",
            "this folder can't be renamed or moved",
        ));
    }
    // A folder can't go inside itself.
    let mut up = parent;
    while let Some(p) = up {
        if p == f.mb.id {
            return Err(set_error(
                "invalidProperties",
                "a folder can't go inside itself",
            ));
        }
        up = all.iter().find(|x| x.mb.id == p).and_then(|x| x.parent);
    }
    let old = f.mb.name.clone();
    let new = path_under(call, parent, &name)?;
    call.st()
        .rename_mailbox(call.account(), &old, &new)
        .map_err(store_error)?;
    // Folders inside it move along.
    let prefix = format!("{old}/");
    for child in all.iter().filter(|x| x.mb.name.starts_with(&prefix)) {
        let to = format!("{new}/{}", &child.mb.name[prefix.len()..]);
        call.st()
            .rename_mailbox(call.account(), &child.mb.name, &to)
            .map_err(store_error)?;
    }
    Ok(())
}

fn destroy_one(call: &mut Call<'_>, id: &str, remove_emails: bool) -> Result<(), Value> {
    let all = folders(call).map_err(|e| set_error("serverFail", e.description))?;
    let f = parse_id(id, 'm')
        .and_then(|n| all.iter().find(|f| f.mb.id == n))
        .ok_or_else(|| set_error("notFound", "no such folder"))?;
    if f.role.is_some() || f.mb.name.eq_ignore_ascii_case("INBOX") {
        return Err(set_error("forbidden", "this folder can't be deleted"));
    }
    if all.iter().any(|x| x.parent == Some(f.mb.id)) {
        return Err(set_error(
            "mailboxHasChild",
            "delete the folders inside it first",
        ));
    }
    if f.total > 0 && !remove_emails {
        return Err(set_error(
            "mailboxHasEmail",
            "the folder still has messages",
        ));
    }
    call.st()
        .delete_mailbox(call.account(), &f.mb.name)
        .map_err(store_error)
}

pub(crate) fn set(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let old = call.state(ChangeKind::Mailbox)?;
    check_state(args, &old)?;
    let sa = set_args(call, args)?;
    let remove_emails = args
        .get("onDestroyRemoveEmails")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut r = SetResult::default();
    // Another person's folders are theirs to create, change and remove.
    if call.shared.is_some() {
        let no = || set_error("forbidden", "only the owner can change these folders");
        r.not_created = sa.create.iter().map(|(k, _)| (k.clone(), no())).collect();
        r.not_updated = sa.update.iter().map(|(k, _)| (k.clone(), no())).collect();
        r.not_destroyed = sa.destroy.iter().map(|k| (k.clone(), no())).collect();
        return Ok(r.into_json(call.account_id(), old.clone(), old));
    }
    for (cid, o) in &sa.create {
        match create_one(call, o) {
            Ok(v) => {
                if let Some(id) = v.get("id").and_then(Value::as_str) {
                    call.created.insert(cid.clone(), id.to_owned());
                }
                r.created.insert(cid.clone(), v);
            }
            Err(e) => {
                r.not_created.insert(cid.clone(), e);
            }
        }
    }
    for (id, patch) in &sa.update {
        match update_one(call, id, patch) {
            Ok(()) => {
                r.updated.insert(id.clone(), Value::Null);
            }
            Err(e) => {
                r.not_updated.insert(id.clone(), e);
            }
        }
    }
    for id in &sa.destroy {
        match destroy_one(call, id, remove_emails) {
            Ok(()) => r.destroyed.push(id.clone()),
            Err(e) => {
                r.not_destroyed.insert(id.clone(), e);
            }
        }
    }
    let new = call.state(ChangeKind::Mailbox)?;
    Ok(r.into_json(call.account_id(), old, new))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_checked() {
        assert!(check_name("Projects").is_ok());
        assert!(check_name("").is_err());
        assert!(check_name("a/b").is_err());
        assert!(check_name(&"x".repeat(101)).is_err());
    }
}
