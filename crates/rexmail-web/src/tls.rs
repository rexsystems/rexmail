//! TLS between mail servers: each person can ask that their mail travels
//! encrypted, and admins keep rules per destination and see the MTA-STS
//! policies other domains published.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::{Admin, User},
};
use axum::{
    Json,
    extract::{Path, State},
};
use rexmail_store::{AccountTls, StoredSts, TlsPolicy, TlsPolicyEntry, now};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn account_json(t: AccountTls) -> Value {
    json!({ "require_in": t.require_in, "require_out": t.require_out })
}

fn policy_json(p: &TlsPolicyEntry) -> Value {
    json!({
        "domain": p.domain,
        "policy": p.policy.as_str(),
        "note": p.note,
        "created_at": p.created_at,
    })
}

fn sts_json(domain: &str, p: &StoredSts) -> Value {
    json!({
        "domain": domain,
        "mode": p.mode,
        "mx": p.mx,
        "fetched_at": p.fetched_at,
        "expires_at": p.fetched_at.saturating_add(p.max_age),
        "fresh": p.is_fresh(now()),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBody {
    require_in: bool,
    require_out: bool,
}

fn describe(t: AccountTls) -> String {
    match (t.require_in, t.require_out) {
        (false, false) => "TLS not required".into(),
        (true, false) => "TLS required for incoming mail".into(),
        (false, true) => "TLS required for outgoing mail".into(),
        (true, true) => "TLS required for incoming and outgoing mail".into(),
    }
}

pub async fn get_mine(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    Ok(Json(account_json(ctx.store.account_tls(user.info.id)?)))
}

pub async fn set_mine(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<AccountBody>,
) -> ApiResult<Json<Value>> {
    let t = AccountTls {
        require_in: b.require_in,
        require_out: b.require_out,
    };
    ctx.store.set_account_tls(user.info.id, t)?;
    user.audit(&ctx, "TLS settings changed", &describe(t));
    Ok(Json(account_json(t)))
}

pub async fn get_account(
    State(ctx): State<Arc<WebContext>>,
    Admin(_user): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    ctx.store
        .account_info(id)?
        .ok_or_else(|| ApiError::not_found("account"))?;
    Ok(Json(account_json(ctx.store.account_tls(id)?)))
}

pub async fn set_account(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
    Json(b): Json<AccountBody>,
) -> ApiResult<Json<Value>> {
    let acc = ctx
        .store
        .account_info(id)?
        .ok_or_else(|| ApiError::not_found("account"))?;
    let t = AccountTls {
        require_in: b.require_in,
        require_out: b.require_out,
    };
    ctx.store.set_account_tls(id, t)?;
    user.audit(
        &ctx,
        "TLS settings changed",
        &format!("{}: {}", acc.address, describe(t)),
    );
    Ok(Json(account_json(t)))
}

pub async fn overview(
    State(ctx): State<Arc<WebContext>>,
    Admin(_user): Admin,
) -> ApiResult<Json<Value>> {
    let policies: Vec<Value> = ctx.store.tls_policies()?.iter().map(policy_json).collect();
    let sts: Vec<Value> = ctx
        .store
        .mta_sts_known()?
        .iter()
        .map(|(d, p)| sts_json(d, p))
        .collect();
    Ok(Json(json!({ "policies": policies, "mta_sts": sts })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyBody {
    policy: String,
    #[serde(default)]
    note: String,
}

pub async fn set_policy(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(domain): Path<String>,
    Json(b): Json<PolicyBody>,
) -> ApiResult<Json<Value>> {
    let policy = TlsPolicy::parse(&b.policy)
        .ok_or_else(|| ApiError::bad_request("the rule is none, may, encrypt or verify"))?;
    let e = ctx.store.set_tls_policy(&domain, policy, &b.note)?;
    user.audit(
        &ctx,
        "TLS rule set",
        &format!("{}: {}", e.domain, e.policy.as_str()),
    );
    Ok(Json(policy_json(&e)))
}

pub async fn delete_policy(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(domain): Path<String>,
) -> ApiResult<Json<Value>> {
    ctx.store.delete_tls_policy(&domain)?;
    user.audit(&ctx, "TLS rule removed", &domain);
    Ok(Json(json!({ "status": "ok" })))
}
