//! What admins manage: the overview, domains and their DNS, accounts,
//! aliases and the audit log.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    me::{check_new_password, hash},
    session::Admin,
};
use axum::{
    Json,
    extract::{Path, Query, State},
    http::StatusCode,
};
use rexmail_setup::plan::{ChangeKind, Wanted, plan, wanted_records};
use rexmail_store::{AccountInfo, Role};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn ok() -> Json<Value> {
    Json(json!({ "status": "ok" }))
}

fn account_json(a: &AccountInfo) -> Value {
    json!({
        "id": a.id,
        "address": a.address,
        "display_name": a.display_name,
        "role": a.role.as_str(),
        "disabled": a.disabled,
        "quota_bytes": a.quota_bytes,
        "used_bytes": a.used_bytes,
        "aliases": a.aliases,
        "totp": a.totp,
        "passkeys": a.passkeys,
        "created_at": a.created_at,
    })
}

/// What the certificate in use says about itself.
fn certificate_json(ctx: &WebContext) -> Value {
    let Some(live) = &ctx.live_cert else {
        return Value::Null;
    };
    let key = live.current();
    let Some(der) = key.cert.first() else {
        return Value::Null;
    };
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der.as_ref()) else {
        return Value::Null;
    };
    let not_after = cert.validity().not_after.timestamp();
    let issuer = cert
        .issuer()
        .iter_organization()
        .chain(cert.issuer().iter_common_name())
        .find_map(|a| a.as_str().ok())
        .unwrap_or("")
        .to_owned();
    json!({
        "issuer": issuer,
        "self_signed": cert.issuer() == cert.subject(),
        "not_after": not_after,
        "days_left": (not_after - rexmail_store::now()) / 86_400,
    })
}

pub async fn overview(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
) -> ApiResult<Json<Value>> {
    let accounts = ctx.store.account_infos()?;
    let domains = ctx.store.domain_infos()?;
    let listeners: Vec<Value> = ctx
        .listeners
        .iter()
        .map(|(name, addr)| json!({ "name": name, "addr": addr.to_string() }))
        .collect();
    let recent: Vec<Value> = ctx
        .store
        .audit_log(8)?
        .into_iter()
        .map(|e| json!({ "at": e.at, "actor": e.actor, "action": e.action, "detail": e.detail }))
        .collect();
    Ok(Json(json!({
        "hostname": ctx.hostname,
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": ctx.started.elapsed().as_secs(),
        "domains": domains.len(),
        "accounts": accounts.len(),
        "admins": accounts.iter().filter(|a| a.role == Role::Admin).count(),
        "without_2fa": accounts.iter().filter(|a| !a.totp && a.passkeys == 0).count(),
        "disabled": accounts.iter().filter(|a| a.disabled).count(),
        "aliases": ctx.store.aliases()?.len(),
        "queue": ctx.store.queue_len()?,
        "used_bytes": accounts.iter().map(|a| a.used_bytes).sum::<u64>(),
        "certificate": certificate_json(&ctx),
        "listeners": listeners,
        "recent": recent,
    })))
}

pub async fn domains(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .domain_infos()?
        .into_iter()
        .map(|d| {
            json!({
                "name": d.name,
                "accounts": d.accounts,
                "aliases": d.aliases,
                "created_at": d.created_at,
            })
        })
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
pub struct NameBody {
    name: String,
}

pub async fn add_domain(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(body): Json<NameBody>,
) -> ApiResult<Json<Value>> {
    let name = body.name.trim().trim_end_matches('.').to_lowercase();
    let valid = name.contains('.')
        && name.len() <= 253
        && name
            .split('.')
            .all(|l| !l.is_empty() && l.len() <= 63 && !l.starts_with('-') && !l.ends_with('-'))
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-');
    if !valid {
        return Err(ApiError::bad_request(
            "write the domain like example.com, without http:// or @",
        ));
    }
    ctx.store.add_domain(&name)?;
    rexmail_mailauth::ensure_keys(&ctx.store, &name, rexmail_store::now())
        .map_err(ApiError::internal)?;
    user.audit(&ctx, "domain added", &name);
    Ok(ok())
}

pub async fn delete_domain(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    ctx.store.delete_domain(&name)?;
    user.audit(&ctx, "domain removed", &name);
    Ok(ok())
}

/// The records the domain needs and whether DNS has them now.
pub async fn domain_dns(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    let name = name.to_lowercase();
    if !ctx.store.domains()?.contains(&name) {
        return Err(ApiError::not_found("domain"));
    }
    let keys = ctx.store.dkim_keys(&name)?;
    let wanted = wanted_records(&Wanted {
        domain: &name,
        hostname: &ctx.hostname,
        keys: &keys,
        dmarc_reports: None,
        ipv4: None,
        ipv6: None,
    });
    let live = match rexmail_setup::checks::resolver() {
        Ok(r) => rexmail_setup::checks::live_records(&r, &wanted).await,
        Err(_) => None,
    };
    let records: Vec<Value> = match &live {
        Some(existing) => plan(&wanted, existing)
            .into_iter()
            .map(|c| {
                let status = match c.kind {
                    ChangeKind::Keep => "ok",
                    ChangeKind::Create => "missing",
                    ChangeKind::Update => "different",
                };
                json!({
                    "kind": c.new.kind,
                    "name": c.new.name,
                    "content": c.new.content,
                    "priority": c.new.priority,
                    "status": status,
                    "why": c.why,
                    "now": c.old.iter().map(|r| r.content.clone()).collect::<Vec<_>>(),
                })
            })
            .collect(),
        None => wanted
            .iter()
            .map(|r| {
                json!({
                    "kind": r.kind,
                    "name": r.name,
                    "content": r.content,
                    "priority": r.priority,
                    "status": "unknown",
                    "why": "",
                    "now": [],
                })
            })
            .collect(),
    };
    Ok(Json(json!({
        "domain": name,
        "checked": live.is_some(),
        "records": records,
    })))
}

pub async fn accounts(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .account_infos()?
        .iter()
        .map(account_json)
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
pub struct NewAccount {
    address: String,
    /// Left out: a strong one is made and shown once.
    password: Option<String>,
    #[serde(default)]
    display_name: String,
    #[serde(default)]
    admin: bool,
    #[serde(default)]
    quota_bytes: u64,
}

pub async fn add_account(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(body): Json<NewAccount>,
) -> ApiResult<Json<Value>> {
    let (password, generated) = match body.password.filter(|p| !p.is_empty()) {
        Some(p) => {
            check_new_password(&p)?;
            (p, false)
        }
        None => (
            rexmail_auth::generate_password().map_err(ApiError::internal)?,
            true,
        ),
    };
    let domain = rexmail_store::domain_of(body.address.trim()).to_lowercase();
    if !ctx.store.domain_has_room_for_account(&domain)? {
        return Err(ApiError::bad_request(format!(
            "{domain} already has as many accounts as its limit allows"
        )));
    }
    let acc = ctx
        .store
        .create_account(body.address.trim(), &hash(&password).await?)?;
    if !body.display_name.trim().is_empty() {
        ctx.store.set_display_name(acc.id, &body.display_name)?;
    }
    if body.admin {
        ctx.store.set_role(acc.id, Role::Admin)?;
    }
    let quota = match body.quota_bytes {
        0 => ctx.store.domain_limits(&domain)?.default_quota_bytes,
        q => q,
    };
    if quota > 0 {
        ctx.store.set_quota(acc.id, quota)?;
    }
    user.audit(
        &ctx,
        "account added",
        &format!(
            "{}{}",
            acc.address,
            if body.admin { " (admin)" } else { "" }
        ),
    );
    let info = ctx
        .store
        .account_info(acc.id)?
        .ok_or_else(|| ApiError::not_found("account"))?;
    Ok(Json(json!({
        "account": account_json(&info),
        "password": generated.then_some(password),
    })))
}

#[derive(Deserialize)]
pub struct AccountChange {
    display_name: Option<String>,
    role: Option<String>,
    disabled: Option<bool>,
    quota_bytes: Option<u64>,
}

fn target(ctx: &WebContext, id: i64) -> ApiResult<AccountInfo> {
    ctx.store
        .account_info(id)?
        .ok_or_else(|| ApiError::not_found("account"))
}

fn not_yourself(user: &crate::session::User, id: i64, what: &str) -> ApiResult<()> {
    if user.info.id == id {
        return Err(ApiError::new(
            StatusCode::CONFLICT,
            format!("you can't {what} your own account here; ask another admin"),
        ));
    }
    Ok(())
}

pub async fn update_account(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
    Json(body): Json<AccountChange>,
) -> ApiResult<Json<Value>> {
    let acc = target(&ctx, id)?;
    if let Some(name) = &body.display_name {
        ctx.store.set_display_name(id, name)?;
    }
    if let Some(role) = &body.role {
        let role = match role.as_str() {
            "admin" => Role::Admin,
            "user" => Role::User,
            _ => return Err(ApiError::bad_request("role must be admin or user")),
        };
        if role != acc.role {
            not_yourself(&user, id, "change the role of")?;
            ctx.store.set_role(id, role)?;
            if role != Role::Admin {
                ctx.store.delete_admin_api_keys_of(id)?;
            }
            user.audit(
                &ctx,
                "role changed",
                &format!("{} is now {}", acc.address, role.as_str()),
            );
        }
    }
    if let Some(disabled) = body.disabled
        && disabled != acc.disabled
    {
        not_yourself(&user, id, "turn off")?;
        ctx.store.set_disabled(id, disabled)?;
        let action = if disabled {
            "account turned off"
        } else {
            "account turned on"
        };
        user.audit(&ctx, action, &acc.address);
    }
    if let Some(q) = body.quota_bytes
        && q != acc.quota_bytes
    {
        ctx.store.set_quota(id, q)?;
        user.audit(
            &ctx,
            "quota changed",
            &format!("{}: {q} bytes", acc.address),
        );
    }
    Ok(Json(account_json(&target(&ctx, id)?)))
}

pub async fn delete_account(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let acc = target(&ctx, id)?;
    not_yourself(&user, id, "delete")?;
    ctx.store.delete_account_by_id(id)?;
    user.audit(&ctx, "account deleted", &acc.address);
    Ok(ok())
}

#[derive(Deserialize)]
pub struct ResetPassword {
    password: Option<String>,
}

/// Sets a new password (made up when left out) and signs the account out
/// everywhere.
pub async fn reset_password(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
    Json(body): Json<ResetPassword>,
) -> ApiResult<Json<Value>> {
    let acc = target(&ctx, id)?;
    let (password, generated) = match body.password.filter(|p| !p.is_empty()) {
        Some(p) => {
            check_new_password(&p)?;
            (p, false)
        }
        None => (
            rexmail_auth::generate_password().map_err(ApiError::internal)?,
            true,
        ),
    };
    ctx.store
        .set_password_hash_by_id(id, &hash(&password).await?)?;
    ctx.store.delete_sessions_of(id)?;
    ctx.store.delete_app_passwords_of(id)?;
    ctx.jmap.forget(id);
    user.audit(&ctx, "password reset", &acc.address);
    Ok(Json(json!({
        "status": "ok",
        "password": generated.then_some(password),
    })))
}

/// For someone who lost their phone or passkeys: turns the second factor
/// off and signs them out everywhere.
pub async fn reset_2fa(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let acc = target(&ctx, id)?;
    ctx.store.set_totp_secret(id, None)?;
    for p in ctx.store.passkeys(id)? {
        ctx.store.delete_passkey(id, p.id)?;
    }
    ctx.store.delete_sessions_of(id)?;
    user.audit(&ctx, "second factor reset", &acc.address);
    Ok(ok())
}

pub async fn aliases(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .aliases()?
        .into_iter()
        .map(|a| json!({ "address": a.address, "target": a.target }))
        .collect();
    Ok(Json(json!(list)))
}

#[derive(Deserialize)]
pub struct NewAlias {
    address: String,
    target: String,
}

pub async fn add_alias(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(body): Json<NewAlias>,
) -> ApiResult<Json<Value>> {
    ctx.store
        .add_alias(body.address.trim(), body.target.trim())?;
    user.audit(
        &ctx,
        "alias added",
        &format!("{} → {}", body.address.trim(), body.target.trim()),
    );
    Ok(ok())
}

pub async fn delete_alias(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(address): Path<String>,
) -> ApiResult<Json<Value>> {
    ctx.store.delete_alias(&address)?;
    user.audit(&ctx, "alias removed", &address);
    Ok(ok())
}

#[derive(Deserialize)]
pub struct AuditQuery {
    limit: Option<u32>,
}

pub async fn audit(
    State(ctx): State<Arc<WebContext>>,
    Admin(_): Admin,
    Query(q): Query<AuditQuery>,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .audit_log(q.limit.unwrap_or(200).min(1000))?
        .into_iter()
        .map(|e| {
            json!({
                "at": e.at,
                "actor": e.actor,
                "action": e.action,
                "detail": e.detail,
                "ip": e.ip,
            })
        })
        .collect();
    Ok(Json(json!(list)))
}
// ------------------------------------------------------------ relay hosts

const DEFAULT_RELAY: &str = "default_relay_host";

fn default_relay(ctx: &WebContext) -> ApiResult<Option<i64>> {
    Ok(ctx
        .store
        .setting(DEFAULT_RELAY)?
        .and_then(|v| v.parse().ok()))
}

/// The relay hosts, which domains use each and which one the whole
/// server uses. Passwords never leave the server.
pub async fn relays(State(ctx): State<Arc<WebContext>>, Admin(_): Admin) -> ApiResult<Json<Value>> {
    let domains = ctx.store.domain_relays()?;
    let list: Vec<Value> = ctx
        .store
        .relay_hosts()?
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "host": r.host,
                "port": r.port,
                "username": r.username,
                "has_login": !r.username.is_empty(),
                "created_at": r.created_at,
                "domains": domains
                    .iter()
                    .filter(|(_, id)| *id == r.id)
                    .map(|(d, _)| d)
                    .collect::<Vec<_>>(),
            })
        })
        .collect();
    Ok(Json(json!({
        "relays": list,
        "default": default_relay(&ctx)?,
    })))
}

#[derive(Deserialize)]
pub struct NewRelay {
    host: String,
    #[serde(default = "submission_port")]
    port: u16,
    #[serde(default)]
    username: String,
    #[serde(default)]
    password: String,
}

fn submission_port() -> u16 {
    587
}

pub async fn add_relay(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(body): Json<NewRelay>,
) -> ApiResult<Json<Value>> {
    if ctx.store.relay_hosts()?.len() >= 100 {
        return Err(ApiError::bad_request("there are 100 relay hosts already"));
    }
    let r =
        ctx.store
            .add_relay_host(&body.host, body.port, body.username.trim(), &body.password)?;
    user.audit(&ctx, "relay host added", &format!("{}:{}", r.host, r.port));
    Ok(Json(json!({ "id": r.id })))
}

pub async fn delete_relay(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let r = ctx
        .store
        .relay_hosts()?
        .into_iter()
        .find(|r| r.id == id)
        .ok_or_else(|| ApiError::not_found("relay host"))?;
    if default_relay(&ctx)? == Some(id) {
        ctx.store.set_setting(DEFAULT_RELAY, None)?;
    }
    ctx.store.delete_relay_host(id)?;
    user.audit(
        &ctx,
        "relay host removed",
        &format!("{}:{}", r.host, r.port),
    );
    Ok(ok())
}

#[derive(Deserialize)]
pub struct RelayChoice {
    /// The relay host, or none to send directly.
    id: Option<i64>,
}

fn relay_name(ctx: &WebContext, id: Option<i64>) -> ApiResult<String> {
    let Some(id) = id else {
        return Ok("direct".into());
    };
    ctx.store
        .relay_hosts()?
        .into_iter()
        .find(|r| r.id == id)
        .map(|r| format!("{}:{}", r.host, r.port))
        .ok_or_else(|| ApiError::not_found("relay host"))
}

/// Which relay the whole server sends through, for domains without one.
pub async fn set_default_relay(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Json(body): Json<RelayChoice>,
) -> ApiResult<Json<Value>> {
    let name = relay_name(&ctx, body.id)?;
    let value = body.id.map(|i| i.to_string());
    ctx.store.set_setting(DEFAULT_RELAY, value.as_deref())?;
    user.audit(&ctx, "default relay set", &name);
    Ok(ok())
}

pub async fn set_domain_relay(
    State(ctx): State<Arc<WebContext>>,
    Admin(user): Admin,
    Path(domain): Path<String>,
    Json(body): Json<RelayChoice>,
) -> ApiResult<Json<Value>> {
    let name = relay_name(&ctx, body.id)?;
    ctx.store.set_domain_relay(&domain, body.id)?;
    user.audit(&ctx, "domain relay set", &format!("{domain}: {name}"));
    Ok(ok())
}
