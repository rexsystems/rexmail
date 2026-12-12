//! JMAP quotas (RFC 9425): how much the account and its domain may keep
//! and how much they use, so mail apps can show it.

use super::{Call, MethodError, MethodResult, get_ids};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

fn quotas(call: &Call<'_>) -> MethodResult<Vec<Value>> {
    let u = call.st().usage(call.account())?;
    let mut list = Vec::new();
    if u.quota_bytes > 0 {
        list.push(json!({
            "id": "account",
            "resourceType": "octets",
            "used": u.used_bytes,
            "hardLimit": u.quota_bytes,
            "warnLimit": u.quota_bytes / 10 * 9,
            "scope": "account",
            "name": "Your mailbox",
            "types": ["Mail"],
            "description": null,
        }));
    }
    if u.domain_quota_bytes > 0 {
        list.push(json!({
            "id": "domain",
            "resourceType": "octets",
            "used": u.domain_used_bytes,
            "hardLimit": u.domain_quota_bytes,
            "scope": "domain",
            "name": "Your domain",
            "types": ["Mail"],
            "description": null,
        }));
    }
    Ok(list)
}

fn state(list: &[Value]) -> String {
    let h = Sha256::digest(serde_json::to_vec(list).unwrap_or_default());
    hex::encode(&h[..6])
}

pub(crate) fn get(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let all = quotas(call)?;
    let ids = get_ids(call, args)?;
    let (list, not_found): (Vec<Value>, Vec<String>) = match ids {
        None => (all.clone(), Vec::new()),
        Some(ids) => {
            let mut list = Vec::new();
            let mut missing = Vec::new();
            for id in ids {
                match all.iter().find(|q| q["id"] == id.as_str()) {
                    Some(q) => list.push(q.clone()),
                    None => missing.push(id),
                }
            }
            (list, missing)
        }
    };
    Ok(json!({
        "accountId": call.user.account_id(),
        "state": state(&all),
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) fn changes(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let all = quotas(call)?;
    let now = state(&all);
    let since = args.get("sinceState").and_then(Value::as_str).unwrap_or("");
    if since != now {
        return Err(MethodError::new(
            "cannotCalculateChanges",
            "quotas changed; get them again",
        ));
    }
    Ok(json!({
        "accountId": call.user.account_id(),
        "oldState": now,
        "newState": now,
        "hasMoreChanges": false,
        "created": [],
        "updated": [],
        "destroyed": [],
        "updatedProperties": null,
    }))
}

pub(crate) fn query(call: &mut Call<'_>, args: &Map<String, Value>) -> MethodResult {
    call.check_account(args)?;
    let all = quotas(call)?;
    let ids: Vec<&Value> = all.iter().map(|q| &q["id"]).collect();
    Ok(json!({
        "accountId": call.user.account_id(),
        "queryState": state(&all),
        "canCalculateChanges": false,
        "position": 0,
        "ids": ids,
        "total": ids.len(),
    }))
}
