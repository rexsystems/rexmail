//! Quotas and sending limits in the panel: what each person uses, the
//! limits of each domain, each account's own sending limits and the
//! server's defaults.

use crate::{
    WebContext,
    admin::managed_target,
    error::{ApiError, ApiResult},
    session::{Admin, Manager, User},
};
use axum::{
    Json,
    extract::{Path, State},
};
use rexmail_store::{AccountLimits, DomainLimits, Usage};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn usage_json(u: &Usage) -> Value {
    json!({
        "used_bytes": u.used_bytes,
        "quota_bytes": u.quota_bytes,
        "domain_used_bytes": u.domain_used_bytes,
        "domain_quota_bytes": u.domain_quota_bytes,
        "sent_hour": u.sent_hour,
        "sent_day": u.sent_day,
        "send_per_hour": u.send_per_hour,
        "send_per_day": u.send_per_day,
    })
}

fn domain_json(l: &DomainLimits) -> Value {
    json!({
        "quota_bytes": l.quota_bytes,
        "default_quota_bytes": l.default_quota_bytes,
        "max_accounts": l.max_accounts,
        "send_per_hour": l.send_per_hour,
        "send_per_day": l.send_per_day,
    })
}

fn account_json(l: &AccountLimits) -> Value {
    json!({ "send_per_hour": l.send_per_hour, "send_per_day": l.send_per_day })
}

/// Biggest number a limit may be: a petabyte, or a billion messages.
const MAX_BYTES: u64 = 1 << 50;
const MAX_COUNT: u64 = 1_000_000_000;

fn check_count(v: u64, what: &str) -> ApiResult<u64> {
    if v > MAX_COUNT {
        return Err(ApiError::bad_request(format!("{what} is too big")));
    }
    Ok(v)
}

fn check_bytes(v: u64, what: &str) -> ApiResult<u64> {
    if v > MAX_BYTES {
        return Err(ApiError::bad_request(format!("{what} is too big")));
    }
    Ok(v)
}

fn limit_text(v: u64) -> String {
    if v == 0 {
        "no limit".into()
    } else {
        v.to_string()
    }
}

pub async fn my_usage(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    Ok(Json(usage_json(&ctx.store.usage(user.info.id)?)))
}

/// The server's defaults and every domain's limits. A domain admin sees
/// only their own domains and can't change any of it.
pub async fn overview(State(ctx): State<Arc<WebContext>>, m: Manager) -> ApiResult<Json<Value>> {
    let (hour, day) = ctx.store.default_send_limits()?;
    let mut domains = Vec::new();
    for d in ctx.store.domains()?.into_iter().filter(|d| m.manages(d)) {
        let mut v = domain_json(&ctx.store.domain_limits(&d)?);
        v["domain"] = json!(d);
        v["accounts"] = json!(ctx.store.domain_account_count(&d)?);
        v["used_bytes"] = json!(ctx.store.domain_used(&d)?);
        domains.push(v);
    }
    Ok(Json(json!({
        "defaults": { "send_per_hour": hour, "send_per_day": day },
        "domains": domains,
        "can_change": m.is_full(),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultsBody {
    send_per_hour: u64,
    send_per_day: u64,
}

pub async fn set_defaults(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(b): Json<DefaultsBody>,
) -> ApiResult<Json<Value>> {
    let hour = check_count(b.send_per_hour, "the hourly limit")?;
    let day = check_count(b.send_per_day, "the daily limit")?;
    ctx.store.set_default_send_limits(hour, day)?;
    user.audit(
        &ctx,
        "default sending limits changed",
        &format!(
            "per hour: {}, per day: {}",
            limit_text(hour),
            limit_text(day)
        ),
    );
    Ok(Json(json!({ "send_per_hour": hour, "send_per_day": day })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DomainBody {
    quota_bytes: u64,
    default_quota_bytes: u64,
    max_accounts: u64,
    send_per_hour: u64,
    send_per_day: u64,
}

pub async fn set_domain(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(domain): Path<String>,
    Json(b): Json<DomainBody>,
) -> ApiResult<Json<Value>> {
    let domain = domain.trim().to_lowercase();
    if !ctx.store.is_local_domain(&domain)? {
        return Err(ApiError::not_found("domain"));
    }
    let l = DomainLimits {
        quota_bytes: check_bytes(b.quota_bytes, "the domain's storage")?,
        default_quota_bytes: check_bytes(b.default_quota_bytes, "the default mailbox size")?,
        max_accounts: check_count(b.max_accounts, "the account limit")?,
        send_per_hour: check_count(b.send_per_hour, "the hourly limit")?,
        send_per_day: check_count(b.send_per_day, "the daily limit")?,
    };
    if l.quota_bytes > 0 && l.default_quota_bytes > l.quota_bytes {
        return Err(ApiError::bad_request(
            "the default mailbox size can't be bigger than the domain's storage",
        ));
    }
    ctx.store.set_domain_limits(&domain, &l)?;
    user.audit(
        &ctx,
        "domain limits changed",
        &format!(
            "{domain}: storage {}, accounts {}, per hour {}, per day {}",
            limit_text(l.quota_bytes),
            limit_text(l.max_accounts),
            limit_text(l.send_per_hour),
            limit_text(l.send_per_day)
        ),
    );
    Ok(Json(domain_json(&l)))
}

pub async fn get_account(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    managed_target(&ctx, &m, id)?;
    Ok(Json(json!({
        "limits": account_json(&ctx.store.account_limits(id)?),
        "usage": usage_json(&ctx.store.usage(id)?),
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountBody {
    send_per_hour: Option<u64>,
    send_per_day: Option<u64>,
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
    let l = AccountLimits {
        send_per_hour: b
            .send_per_hour
            .map(|v| check_count(v, "the hourly limit"))
            .transpose()?,
        send_per_day: b
            .send_per_day
            .map(|v| check_count(v, "the daily limit"))
            .transpose()?,
    };
    ctx.store.set_account_limits(id, &l)?;
    let show = |v: Option<u64>| v.map_or("server default".to_owned(), limit_text);
    user.audit(
        &ctx,
        "sending limits changed",
        &format!(
            "{}: per hour {}, per day {}",
            acc.address,
            show(l.send_per_hour),
            show(l.send_per_day)
        ),
    );
    Ok(Json(json!({
        "limits": account_json(&l),
        "usage": usage_json(&ctx.store.usage(id)?),
    })))
}
