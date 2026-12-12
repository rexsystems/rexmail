//! Forwarding, the away reply, replies for single addresses, saved reply
//! texts and Sieve scripts, each person their own.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::User,
};
use axum::{
    Json,
    extract::{Path, State},
};
use rexmail_store::{
    AutoReply, MAX_AUTO_REPLIES, MAX_FORWARDS, MAX_SCRIPT_BYTES, MAX_SCRIPTS, MAX_TEMPLATES,
    MailRules, ReplyTemplate, SieveScript, valid_script_name,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

fn rules_json(r: &MailRules) -> Value {
    json!({
        "forward_to": r.forward_to,
        "forward_keep": r.forward_keep,
        "vacation": r.vacation,
        "vacation_subject": r.vacation_subject,
        "vacation_body": r.vacation_body,
        "vacation_start": r.vacation_start,
        "vacation_end": r.vacation_end,
        "vacation_days": r.vacation_days,
    })
}

fn script_json(s: &SieveScript, with_content: bool) -> Value {
    let mut v = json!({
        "name": s.name,
        "active": s.active,
        "size": s.content.len(),
        "updated_at": s.updated_at,
    });
    if with_content {
        v["content"] = json!(s.content);
    }
    v
}

pub async fn get_rules(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let id = user.info.id;
    Ok(Json(json!({
        "rules": rules_json(&ctx.store.mail_rules(id)?),
        "addresses": ctx.store.account_addresses(id)?,
        "max_forwards": MAX_FORWARDS,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RulesBody {
    forward_to: Vec<String>,
    forward_keep: bool,
    vacation: bool,
    #[serde(default)]
    vacation_subject: String,
    #[serde(default)]
    vacation_body: String,
    vacation_start: Option<i64>,
    vacation_end: Option<i64>,
    vacation_days: u32,
}

pub async fn set_rules(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<RulesBody>,
) -> ApiResult<Json<Value>> {
    let mut r = MailRules {
        forward_to: b.forward_to,
        forward_keep: b.forward_keep,
        vacation: b.vacation,
        vacation_subject: b.vacation_subject,
        vacation_body: b.vacation_body,
        vacation_start: b.vacation_start,
        vacation_end: b.vacation_end,
        vacation_days: b.vacation_days,
    };
    r.validate(&user.info.address)?;
    ctx.store.set_mail_rules(user.info.id, &r)?;
    let mut said = Vec::new();
    if !r.forward_to.is_empty() {
        said.push(format!(
            "forwarding to {}{}",
            r.forward_to.join(", "),
            if r.forward_keep {
                ""
            } else {
                " without a copy"
            }
        ));
    }
    if r.vacation {
        said.push("away reply on".to_owned());
    }
    user.audit(
        &ctx,
        "forwarding and away reply changed",
        &if said.is_empty() {
            "all off".to_owned()
        } else {
            said.join("; ")
        },
    );
    Ok(Json(json!({ "rules": rules_json(&r) })))
}

pub async fn list_scripts(
    State(ctx): State<Arc<WebContext>>,
    user: User,
) -> ApiResult<Json<Value>> {
    let scripts: Vec<Value> = ctx
        .store
        .sieve_scripts(user.info.id)?
        .iter()
        .map(|s| script_json(s, false))
        .collect();
    Ok(Json(json!({
        "scripts": scripts,
        "extensions": rexmail_rules::extensions(),
        "max_scripts": MAX_SCRIPTS,
        "max_bytes": MAX_SCRIPT_BYTES,
    })))
}

fn found(ctx: &WebContext, user: &User, name: &str) -> ApiResult<SieveScript> {
    ctx.store
        .sieve_script(user.info.id, name)?
        .ok_or_else(|| ApiError::not_found("no such script"))
}

pub async fn get_script(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    Ok(Json(script_json(&found(&ctx, &user, &name)?, true)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptBody {
    content: String,
}

fn checked(content: &str) -> ApiResult<()> {
    if content.len() > MAX_SCRIPT_BYTES {
        return Err(ApiError::bad_request(format!(
            "a script can be at most {} KB",
            MAX_SCRIPT_BYTES / 1024
        )));
    }
    rexmail_rules::check(content).map_err(ApiError::bad_request)
}

pub async fn check_script(
    State(_ctx): State<Arc<WebContext>>,
    _user: User,
    Json(b): Json<ScriptBody>,
) -> ApiResult<Json<Value>> {
    Ok(Json(match checked(&b.content) {
        Ok(()) => json!({ "ok": true }),
        Err(e) => json!({ "ok": false, "error": e.message }),
    }))
}

pub async fn put_script(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(name): Path<String>,
    Json(b): Json<ScriptBody>,
) -> ApiResult<Json<Value>> {
    valid_script_name(&name)?;
    checked(&b.content)?;
    ctx.store
        .put_sieve_script(user.info.id, &name, &b.content)?;
    user.audit(&ctx, "Sieve script saved", &name);
    Ok(Json(script_json(&found(&ctx, &user, &name)?, true)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ActiveBody {
    name: Option<String>,
}

pub async fn set_active(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<ActiveBody>,
) -> ApiResult<Json<Value>> {
    if let Some(name) = &b.name {
        // A script saved over ManageSieve was checked there too, but the
        // server's extensions may have changed since.
        checked(&found(&ctx, &user, name)?.content)?;
    }
    ctx.store
        .set_active_sieve(user.info.id, b.name.as_deref())?;
    user.audit(
        &ctx,
        "Sieve script switched",
        b.name.as_deref().unwrap_or("none active"),
    );
    Ok(Json(json!({ "active": b.name })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RenameBody {
    to: String,
}

pub async fn rename_script(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(name): Path<String>,
    Json(b): Json<RenameBody>,
) -> ApiResult<Json<Value>> {
    ctx.store.rename_sieve_script(user.info.id, &name, &b.to)?;
    user.audit(&ctx, "Sieve script renamed", &format!("{name} to {}", b.to));
    Ok(Json(script_json(&found(&ctx, &user, &b.to)?, false)))
}

pub async fn delete_script(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(name): Path<String>,
) -> ApiResult<Json<Value>> {
    ctx.store.delete_sieve_script(user.info.id, &name)?;
    user.audit(&ctx, "Sieve script deleted", &name);
    Ok(Json(json!({ "status": "ok" })))
}

fn auto_reply_json(r: &AutoReply) -> Value {
    json!({
        "id": r.id,
        "address": r.address,
        "subject": r.subject,
        "body": r.body,
        "active": r.active,
        "start_at": r.start_at,
        "end_at": r.end_at,
        "days": r.days,
    })
}

fn template_json(t: &ReplyTemplate) -> Value {
    json!({ "id": t.id, "name": t.name, "subject": t.subject, "body": t.body })
}

/// The replies for single addresses, the addresses they can be for, and
/// the saved reply texts.
pub async fn list_auto_replies(
    State(ctx): State<Arc<WebContext>>,
    user: User,
) -> ApiResult<Json<Value>> {
    let id = user.info.id;
    let replies: Vec<Value> = ctx
        .store
        .auto_replies(id)?
        .iter()
        .map(auto_reply_json)
        .collect();
    let templates: Vec<Value> = ctx
        .store
        .reply_templates(id)?
        .iter()
        .map(template_json)
        .collect();
    Ok(Json(json!({
        "replies": replies,
        "templates": templates,
        "addresses": ctx.store.account_addresses(id)?,
        "max_replies": MAX_AUTO_REPLIES,
        "max_templates": MAX_TEMPLATES,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoReplyBody {
    address: String,
    #[serde(default)]
    subject: String,
    body: String,
    #[serde(default)]
    active: bool,
    start_at: Option<i64>,
    end_at: Option<i64>,
    #[serde(default = "three")]
    days: u32,
}

fn three() -> u32 {
    3
}

/// Adds or changes the reply for one address.
pub async fn save_auto_reply(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<AutoReplyBody>,
) -> ApiResult<Json<Value>> {
    let r = ctx.store.save_auto_reply(
        user.info.id,
        &AutoReply {
            id: 0,
            address: b.address,
            subject: b.subject,
            body: b.body,
            active: b.active,
            start_at: b.start_at,
            end_at: b.end_at,
            days: b.days,
        },
    )?;
    user.audit(
        &ctx,
        "automatic reply saved",
        &format!("{} {}", r.address, if r.active { "on" } else { "off" }),
    );
    Ok(Json(json!({ "reply": auto_reply_json(&r) })))
}

pub async fn delete_auto_reply(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if !ctx.store.delete_auto_reply(user.info.id, id)? {
        return Err(ApiError::not_found("no such reply"));
    }
    user.audit(&ctx, "automatic reply removed", &id.to_string());
    Ok(Json(json!({ "ok": true })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateBody {
    name: String,
    #[serde(default)]
    subject: String,
    body: String,
}

/// Saves a reply text under its name.
pub async fn save_template(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<TemplateBody>,
) -> ApiResult<Json<Value>> {
    let t = ctx
        .store
        .save_reply_template(user.info.id, &b.name, &b.subject, &b.body)?;
    Ok(Json(json!({ "template": template_json(&t) })))
}

pub async fn delete_template(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    if !ctx.store.delete_reply_template(user.info.id, id)? {
        return Err(ApiError::not_found("no such template"));
    }
    Ok(Json(json!({ "ok": true })))
}
