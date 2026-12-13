//! Address options in the panel: each domain's catch-all, tagged
//! addresses and footer, alias domains, send-as grants, BCC and
//! recipient maps, and the temporary aliases people make for themselves.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::{Admin, Manager, User},
};
use axum::{
    Json,
    extract::{Path, Query, State},
};
use rexmail_store::{
    BccKind, BccMap, DomainOptions, MAX_TEMPORARY_ALIASES, MAX_TEMPORARY_DAYS, PlusMode, domain_of,
    now,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn ok() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

fn options_json(o: &DomainOptions) -> Value {
    json!({
        "domain": o.domain,
        "catch_all": o.catch_all,
        "plus_mode": o.plus_mode.as_str(),
        "footer_on": o.footer_on,
        "footer_text": o.footer_text,
        "footer_html": o.footer_html,
    })
}

// ----- domain options -----

pub async fn get_options(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(domain): Path<String>,
) -> ApiResult<Json<Value>> {
    m.check_domain(&domain, "domain")?;
    if !ctx.store.is_local_domain(&domain)? {
        return Err(ApiError::not_found("domain"));
    }
    Ok(Json(options_json(&ctx.store.domain_options(&domain)?)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionsBody {
    #[serde(default)]
    catch_all: Option<String>,
    plus_mode: String,
    #[serde(default)]
    footer_on: bool,
    #[serde(default)]
    footer_text: String,
    #[serde(default)]
    footer_html: String,
}

pub async fn set_options(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(domain): Path<String>,
    Json(b): Json<OptionsBody>,
) -> ApiResult<Json<Value>> {
    m.check_domain(&domain, "domain")?;
    let before = ctx.store.domain_options(&domain)?;
    let o = DomainOptions {
        domain: domain.to_lowercase(),
        catch_all: b.catch_all.filter(|c| !c.trim().is_empty()),
        plus_mode: PlusMode::parse(&b.plus_mode)?,
        footer_on: b.footer_on,
        footer_text: b.footer_text,
        footer_html: b.footer_html,
    };
    ctx.store.set_domain_options(&o)?;
    let after = ctx.store.domain_options(&domain)?;
    let mut changes = Vec::new();
    if before.catch_all != after.catch_all {
        changes.push(format!(
            "catch-all {}",
            after.catch_all.as_deref().unwrap_or("off")
        ));
    }
    if before.plus_mode != after.plus_mode {
        changes.push(format!("tagged addresses {}", after.plus_mode.as_str()));
    }
    if before.footer_on != after.footer_on
        || before.footer_text != after.footer_text
        || before.footer_html != after.footer_html
    {
        changes.push(format!(
            "footer {}",
            if after.footer_on { "on" } else { "off" }
        ));
    }
    if !changes.is_empty() {
        m.user.audit(
            &ctx,
            "domain address options changed",
            &format!("{}: {}", after.domain, changes.join(", ")),
        );
    }
    Ok(Json(options_json(&after)))
}

// ----- alias domains -----

pub async fn alias_domains(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .alias_domains()?
        .into_iter()
        .filter(|a| m.manages(&a.target))
        .map(|a| json!({ "name": a.name, "target": a.target, "created_at": a.created_at }))
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewAliasDomain {
    name: String,
    target: String,
}

/// Alias domains are a server admin's to add: the name is a new domain
/// on this server, which a domain admin can't add either.
pub async fn add_alias_domain(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(b): Json<NewAliasDomain>,
) -> ApiResult<Json<Value>> {
    ctx.store.add_alias_domain(&b.name, &b.target)?;
    user.audit(
        &ctx,
        "alias domain added",
        &format!(
            "{} -> {}",
            b.name.trim().to_lowercase(),
            b.target.trim().to_lowercase()
        ),
    );
    Ok(ok())
}

pub async fn delete_alias_domain(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    ctx.store.delete_alias_domain(&name)?;
    user.audit(&ctx, "alias domain removed", &name.to_lowercase());
    Ok(ok())
}

// ----- send as -----

pub async fn send_as(State(ctx): State<Arc<WebContext>>, m: Manager) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .send_as_grants(None)?
        .into_iter()
        .filter(|g| m.manages_address(&g.account) && m.manages_address(&g.address))
        .map(|g| json!({ "account": g.account, "address": g.address, "created_at": g.created_at }))
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    account: String,
    address: String,
}

fn grant_target(ctx: &WebContext, m: &Manager, b: &Grant) -> ApiResult<i64> {
    if !m.manages_address(&b.account) || !m.manages_address(&b.address) {
        return Err(ApiError::not_found("account"));
    }
    crate::admin::not_above(ctx, m, &b.address)?;
    Ok(ctx
        .store
        .account_by_address(&b.account)?
        .ok_or_else(|| ApiError::not_found("account"))?
        .id)
}

pub async fn grant_send_as(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Json(b): Json<Grant>,
) -> ApiResult<Json<Value>> {
    let id = grant_target(&ctx, &m, &b)?;
    ctx.store.grant_send_as(id, &b.address)?;
    m.user.audit(
        &ctx,
        "send-as granted",
        &format!("{} may send as {}", b.account.trim(), b.address.trim()),
    );
    Ok(ok())
}

pub async fn revoke_send_as(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Query(b): Query<Grant>,
) -> ApiResult<Json<Value>> {
    let id = grant_target(&ctx, &m, &b)?;
    ctx.store.revoke_send_as(id, &b.address)?;
    m.user.audit(
        &ctx,
        "send-as removed",
        &format!(
            "{} no longer sends as {}",
            b.account.trim(),
            b.address.trim()
        ),
    );
    Ok(ok())
}

// ----- BCC maps (server admins: they copy mail) -----

fn bcc_json(m: &BccMap) -> Value {
    json!({
        "id": m.id,
        "kind": m.kind.as_str(),
        "pattern": m.pattern,
        "bcc": m.bcc,
        "active": m.active,
        "created_at": m.created_at,
    })
}

pub async fn bcc_maps(
    State(ctx): State<Arc<WebContext>>,
    Admin(_u): Admin,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx.store.bcc_maps()?.iter().map(bcc_json).collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewBcc {
    kind: String,
    pattern: String,
    bcc: String,
}

pub async fn add_bcc_map(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(b): Json<NewBcc>,
) -> ApiResult<Json<Value>> {
    let kind = BccKind::parse(&b.kind)?;
    let id = ctx.store.add_bcc_map(kind, &b.pattern, &b.bcc)?;
    let m = ctx
        .store
        .bcc_maps()?
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| ApiError::not_found("BCC map"))?;
    user.audit(
        &ctx,
        "BCC map added",
        &format!(
            "{} mail of {} copied to {}",
            m.kind.as_str(),
            m.pattern,
            m.bcc
        ),
    );
    Ok(Json(bcc_json(&m)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BccChange {
    active: bool,
}

pub async fn update_bcc_map(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
    Json(b): Json<BccChange>,
) -> ApiResult<Json<Value>> {
    ctx.store.set_bcc_map_active(id, b.active)?;
    let m = ctx
        .store
        .bcc_maps()?
        .into_iter()
        .find(|m| m.id == id)
        .ok_or_else(|| ApiError::not_found("BCC map"))?;
    user.audit(
        &ctx,
        if b.active {
            "BCC map turned on"
        } else {
            "BCC map turned off"
        },
        &format!("{} {} -> {}", m.kind.as_str(), m.pattern, m.bcc),
    );
    Ok(Json(bcc_json(&m)))
}

pub async fn delete_bcc_map(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let m = ctx.store.delete_bcc_map(id)?;
    user.audit(
        &ctx,
        "BCC map removed",
        &format!("{} {} -> {}", m.kind.as_str(), m.pattern, m.bcc),
    );
    Ok(ok())
}

// ----- recipient maps -----

pub async fn recipient_maps(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .recipient_maps()?
        .into_iter()
        .filter(|r| m.manages_address(&r.original) && m.manages_address(&r.target))
        .map(|r| json!({ "original": r.original, "target": r.target, "created_at": r.created_at }))
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewRecipientMap {
    original: String,
    target: String,
}

pub async fn add_recipient_map(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Json(b): Json<NewRecipientMap>,
) -> ApiResult<Json<Value>> {
    if !m.manages_address(&b.original) || !m.manages_address(&b.target) {
        return Err(ApiError::not_found("domain"));
    }
    crate::admin::not_above(&ctx, &m, &b.original)?;
    ctx.store.add_recipient_map(&b.original, &b.target)?;
    m.user.audit(
        &ctx,
        "recipient map added",
        &format!("{} -> {}", b.original.trim(), b.target.trim()),
    );
    Ok(ok())
}

pub async fn delete_recipient_map(
    State(ctx): State<Arc<WebContext>>,
    m: Manager,
    Path(original): Path<String>,
) -> ApiResult<Json<Value>> {
    if !m.manages_address(&original) {
        return Err(ApiError::not_found("recipient map"));
    }
    ctx.store.delete_recipient_map(&original)?;
    m.user.audit(&ctx, "recipient map removed", original.trim());
    Ok(ok())
}

// ----- temporary aliases, for each person -----

pub async fn my_temporary_aliases(
    State(ctx): State<Arc<WebContext>>,
    user: User,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .temporary_aliases(user.info.id)?
        .into_iter()
        .map(|a| json!({ "address": a.address, "note": a.note, "expires_at": a.expires_at }))
        .collect();
    Ok(Json(json!({
        "aliases": list,
        "max": MAX_TEMPORARY_ALIASES,
        "max_days": MAX_TEMPORARY_DAYS,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewTemporary {
    days: i64,
    #[serde(default)]
    note: String,
}

/// A random name on the account's own domain, like `kq7m-3fpa`.
fn random_local() -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghjkmnpqrstuvwxyz234567890";
    let mut b = [0u8; 8];
    getrandom::fill(&mut b).expect("the system has no randomness");
    let s: String = b
        .iter()
        .map(|x| ALPHABET[(*x & 31) as usize] as char)
        .collect();
    format!("{}-{}", &s[..4], &s[4..])
}

pub async fn add_temporary_alias(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<NewTemporary>,
) -> ApiResult<Json<Value>> {
    if !(1..=MAX_TEMPORARY_DAYS).contains(&b.days) {
        return Err(ApiError::bad_request(format!(
            "pick between 1 and {MAX_TEMPORARY_DAYS} days"
        )));
    }
    let domain = domain_of(&user.info.address).to_owned();
    let expires_at = now() + b.days * 86_400;
    let mut last = None;
    for _ in 0..5 {
        let address = format!("{}@{domain}", random_local());
        match ctx
            .store
            .add_temporary_alias(&address, user.info.id, expires_at, &b.note)
        {
            Ok(()) => {
                user.audit(
                    &ctx,
                    "temporary alias added",
                    &format!("{address} for {} days", b.days),
                );
                return Ok(Json(json!({
                    "address": address,
                    "note": b.note.trim(),
                    "expires_at": expires_at,
                })));
            }
            Err(rexmail_store::StoreError::Exists(a)) => last = Some(a),
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::bad_request(format!(
        "couldn't find a free name (last tried {}); try again",
        last.unwrap_or_default()
    )))
}

pub async fn delete_temporary_alias(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(address): Path<String>,
) -> ApiResult<Json<Value>> {
    ctx.store.delete_temporary_alias(user.info.id, &address)?;
    user.audit(&ctx, "temporary alias removed", address.trim());
    Ok(ok())
}
