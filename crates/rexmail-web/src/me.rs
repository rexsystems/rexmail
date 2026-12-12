//! The signed-in account's own settings: name, password, authenticator app
//! and passkeys.

use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::{User, start_session},
    totp,
};
use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
};
use rexmail_store::AccountInfo;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{sync::Arc, time::Instant};
use webauthn_rs::prelude::{RegisterPublicKeyCredential, Uuid};

pub const MIN_PASSWORD: usize = 12;

/// The account as the panel shows it to its owner.
pub fn me_json(ctx: &WebContext, info: &AccountInfo) -> ApiResult<Value> {
    let passkeys: Vec<Value> = ctx
        .store
        .passkeys(info.id)?
        .into_iter()
        .map(|p| {
            json!({
                "id": p.id,
                "name": p.name,
                "created_at": p.created_at,
                "last_used": p.last_used,
            })
        })
        .collect();
    Ok(json!({
        "id": info.id,
        "address": info.address,
        "display_name": info.display_name,
        "role": info.role.as_str(),
        "manages": ctx.store.managed_domains(info.id)?,
        "totp": info.totp,
        "passkeys": passkeys,
        "passkeys_available": ctx.webauthn.is_some(),
        "hostname": ctx.hostname,
    }))
}

pub async fn get_me(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let mut me = me_json(&ctx, &user.info)?;
    me["session_expires"] = json!(user.session_expires);
    Ok(Json(me))
}

/// Checks a password off the async threads (Argon2 is slow on purpose).
pub async fn password_matches(ctx: &WebContext, address: &str, password: &str) -> bool {
    let store = ctx.store.clone();
    let address = address.to_owned();
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || match store.login_account(&address) {
        Ok(Some(acc)) => rexmail_auth::verify_password(&password, &acc.password_hash),
        _ => false,
    })
    .await
    .unwrap_or(false)
}

pub fn check_new_password(password: &str) -> ApiResult<()> {
    let n = password.chars().count();
    if n < MIN_PASSWORD {
        return Err(ApiError::bad_request(format!(
            "the new password needs at least {MIN_PASSWORD} characters"
        )));
    }
    if n > 1024 {
        return Err(ApiError::bad_request("the new password is too long"));
    }
    Ok(())
}

pub async fn hash(password: &str) -> ApiResult<String> {
    let password = password.to_owned();
    tokio::task::spawn_blocking(move || rexmail_auth::hash_password(&password))
        .await
        .map_err(ApiError::internal)?
        .map_err(ApiError::internal)
}

async fn require_password(ctx: &WebContext, user: &User, password: &str) -> ApiResult<()> {
    if ctx.auth.is_blocked(user.ip) {
        return Err(ApiError::too_many());
    }
    if !password_matches(ctx, &user.info.address, password).await {
        ctx.auth.note_failure(user.ip);
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "your current password isn't right",
        ));
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct PasswordBody {
    current: String,
    new: String,
}

/// A new password signs the account out everywhere else.
pub async fn change_password(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    headers: HeaderMap,
    Json(body): Json<PasswordBody>,
) -> ApiResult<Response> {
    check_new_password(&body.new)?;
    require_password(&ctx, &user, &body.current).await?;
    let hashed = hash(&body.new).await?;
    ctx.store.set_password_hash_by_id(user.info.id, &hashed)?;
    ctx.store.delete_sessions_of(user.info.id)?;
    ctx.forget_logins(user.info.id);
    user.audit(&ctx, "password changed", "signed out everywhere else");
    let cookie = start_session(&ctx, user.info.id, user.ip, &headers)?;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Json(json!({ "status": "ok" })),
    )
        .into_response())
}

#[derive(Deserialize)]
pub struct NameBody {
    display_name: String,
}

pub async fn change_name(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<NameBody>,
) -> ApiResult<Json<Value>> {
    ctx.store
        .set_display_name(user.info.id, &body.display_name)?;
    Ok(Json(json!({ "status": "ok" })))
}

/// Shows a new secret to scan. It only takes effect once a code from it
/// is confirmed.
pub async fn totp_setup(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let secret = totp::new_secret();
    let uri = totp::otpauth_uri("rexmail", &user.info.address, &secret);
    let body = json!({
        "secret": totp::base32(&secret),
        "uri": uri,
        "qr_svg": totp::qr_svg(&uri),
    });
    ctx.pending()
        .totp_setups
        .insert(user.info.id, (secret, Instant::now()));
    Ok(Json(body))
}

#[derive(Deserialize)]
pub struct CodeBody {
    code: String,
}

pub async fn totp_enable(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<CodeBody>,
) -> ApiResult<Json<Value>> {
    let secret = ctx
        .pending()
        .totp_setups
        .get(&user.info.id)
        .map(|(s, _)| s.clone())
        .ok_or_else(|| ApiError::bad_request("start again: the code to scan has expired"))?;
    let now = rexmail_store::now().max(0) as u64;
    let step = totp::matching_step(&secret, &body.code, now).ok_or_else(|| {
        ApiError::bad_request("that code doesn't match; check the time on your phone")
    })?;
    ctx.store.set_totp_secret(user.info.id, Some(&secret))?;
    ctx.forget_logins(user.info.id);
    ctx.store.use_totp_step(user.info.id, step as i64)?;
    ctx.pending().totp_setups.remove(&user.info.id);
    user.audit(&ctx, "authenticator app on", "");
    Ok(Json(json!({ "status": "ok" })))
}

#[derive(Deserialize)]
pub struct ConfirmBody {
    password: String,
}

pub async fn totp_disable(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<ConfirmBody>,
) -> ApiResult<Json<Value>> {
    require_password(&ctx, &user, &body.password).await?;
    ctx.store.set_totp_secret(user.info.id, None)?;
    user.audit(&ctx, "authenticator app off", "");
    Ok(Json(json!({ "status": "ok" })))
}

/// The id passkeys know the account by. It is derived from the account id,
/// so it needs no column of its own and says nothing about the address.
fn passkey_user_id(account_id: i64) -> Uuid {
    let d = Sha256::digest(format!("rexmail passkey user {account_id}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    Uuid::from_bytes(b)
}

pub async fn passkey_start(
    State(ctx): State<Arc<WebContext>>,
    user: User,
) -> ApiResult<Json<Value>> {
    let webauthn = ctx
        .webauthn
        .as_ref()
        .ok_or_else(|| ApiError::bad_request("passkeys aren't available on this address"))?;
    let existing = ctx
        .store
        .passkeys(user.info.id)?
        .into_iter()
        .map(|p| p.credential_id)
        .collect::<Vec<_>>();
    let name = if user.info.display_name.is_empty() {
        user.info.address.clone()
    } else {
        user.info.display_name.clone()
    };
    let (options, state) = webauthn
        .start_passkey_registration(
            passkey_user_id(user.info.id),
            &user.info.address,
            &name,
            Some(existing),
        )
        .map_err(ApiError::internal)?;
    ctx.pending()
        .passkey_regs
        .insert(user.info.id, (state, Instant::now()));
    Ok(Json(json!({ "options": options })))
}

#[derive(Deserialize)]
pub struct PasskeyFinishBody {
    name: String,
    credential: RegisterPublicKeyCredential,
}

pub async fn passkey_finish(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<PasskeyFinishBody>,
) -> ApiResult<Json<Value>> {
    let webauthn = ctx
        .webauthn
        .as_ref()
        .ok_or_else(|| ApiError::bad_request("passkeys aren't available on this address"))?;
    let (state, _) = ctx
        .pending()
        .passkey_regs
        .remove(&user.info.id)
        .ok_or_else(|| ApiError::bad_request("that took too long; try again"))?;
    let key = webauthn
        .finish_passkey_registration(&body.credential, &state)
        .map_err(|e| ApiError::bad_request(format!("the passkey wasn't accepted ({e})")))?;
    let data = serde_json::to_string(&key).map_err(ApiError::internal)?;
    let cred_id: &[u8] = key.cred_id().as_ref();
    let id = ctx
        .store
        .add_passkey(user.info.id, cred_id, &body.name, &data)?;
    user.audit(&ctx, "passkey added", body.name.trim());
    Ok(Json(json!({ "status": "ok", "id": id })))
}

pub async fn passkey_delete(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    ctx.store.delete_passkey(user.info.id, id)?;
    user.audit(&ctx, "passkey removed", &id.to_string());
    Ok(Json(json!({ "status": "ok" })))
}

// ---------------------------------------------------------- app passwords

/// 20 letters and digits from an alphabet without look-alikes: 100 bits.
fn new_app_password() -> String {
    const ALPHABET: &[u8; 32] = b"abcdefghjkmnpqrstuvwxyz234567890";
    let mut b = [0u8; 20];
    getrandom::fill(&mut b).expect("the system has no randomness");
    let chars: Vec<char> = b
        .iter()
        .map(|x| ALPHABET[(*x & 31) as usize] as char)
        .collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

fn app_password_json(p: &rexmail_store::AppPassword) -> Value {
    json!({
        "id": p.id,
        "name": p.name,
        "protocols": p.protocols.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
        "created_at": p.created_at,
        "last_used": p.last_used,
        "last_ip": p.last_ip,
    })
}

pub async fn app_passwords(
    State(ctx): State<Arc<WebContext>>,
    user: User,
) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .app_passwords(user.info.id)?
        .iter()
        .map(app_password_json)
        .collect();
    let required = ctx.store.has_second_factor(user.info.id)?;
    Ok(Json(json!({ "app_passwords": list, "required": required })))
}

#[derive(Deserialize)]
pub struct NewAppPassword {
    name: String,
    protocols: Vec<String>,
}

/// Makes an app password and shows it once.
pub async fn add_app_password(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<NewAppPassword>,
) -> ApiResult<Json<Value>> {
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::bad_request(
            "give it a name of up to 80 characters, like the app or device",
        ));
    }
    let mut protocols = Vec::new();
    for p in &body.protocols {
        let p = rexmail_store::Protocol::parse(p)
            .ok_or_else(|| ApiError::bad_request(format!("unknown protocol {p}")))?;
        if !protocols.contains(&p) {
            protocols.push(p);
        }
    }
    if protocols.is_empty() {
        return Err(ApiError::bad_request("pick what the app may use"));
    }
    if ctx.store.app_passwords(user.info.id)?.len() >= 50 {
        return Err(ApiError::bad_request(
            "you have 50 app passwords; remove some you no longer use",
        ));
    }
    let secret = new_app_password();
    let p = ctx
        .store
        .add_app_password(user.info.id, name, &secret, &protocols)?;
    user.audit(&ctx, "app password added", name);
    let mut out = app_password_json(&p);
    out["password"] = json!(secret);
    Ok(Json(out))
}

pub async fn delete_app_password(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let name = ctx
        .store
        .app_passwords(user.info.id)?
        .into_iter()
        .find(|p| p.id == id)
        .map(|p| p.name)
        .ok_or_else(|| ApiError::not_found("app password"))?;
    ctx.store.delete_app_password(user.info.id, id)?;
    ctx.forget_logins(user.info.id);
    user.audit(&ctx, "app password removed", &name);
    Ok(Json(json!({ "status": "ok" })))
}

// ---------------------------------------------------------------- API keys

fn api_key_json(k: &rexmail_store::ApiKey) -> Value {
    json!({
        "id": k.id,
        "name": k.name,
        "prefix": k.prefix,
        "scopes": k.scopes.iter().map(|s| s.as_str()).collect::<Vec<_>>(),
        "allowed_ips": k.allowed_ips,
        "created_at": k.created_at,
        "expires_at": k.expires_at,
        "last_used": k.last_used,
        "last_ip": k.last_ip,
    })
}

pub async fn api_keys(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let list: Vec<Value> = ctx
        .store
        .api_keys(user.info.id)?
        .iter()
        .map(api_key_json)
        .collect();
    Ok(Json(json!({ "api_keys": list, "admin": user.is_admin() })))
}

#[derive(Deserialize)]
pub struct NewApiKey {
    name: String,
    scopes: Vec<String>,
    #[serde(default)]
    allowed_ips: Vec<String>,
    /// Days until it stops working; none or 0 for never.
    #[serde(default)]
    days: u32,
}

/// Makes an API key and shows it once.
pub async fn add_api_key(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(body): Json<NewApiKey>,
) -> ApiResult<Json<Value>> {
    let name = body.name.trim();
    if name.is_empty() || name.chars().count() > 80 {
        return Err(ApiError::bad_request(
            "give it a name of up to 80 characters, like the script or service",
        ));
    }
    let mut scopes = Vec::new();
    for s in &body.scopes {
        let s = rexmail_store::Scope::parse(s)
            .ok_or_else(|| ApiError::bad_request(format!("unknown scope {s}")))?;
        if s.is_admin() && !user.is_admin() {
            return Err(ApiError::forbidden());
        }
        if !scopes.contains(&s) {
            scopes.push(s);
        }
    }
    if scopes.is_empty() {
        return Err(ApiError::bad_request("pick what the key may do"));
    }
    if body.days > 3650 {
        return Err(ApiError::bad_request("a key can last 10 years at most"));
    }
    if ctx.store.api_keys(user.info.id)?.len() >= 50 {
        return Err(ApiError::bad_request(
            "you have 50 API keys; remove some you no longer use",
        ));
    }
    let expires_at = if body.days == 0 {
        0
    } else {
        rexmail_store::now() + i64::from(body.days) * 86_400
    };
    let secret = format!("rxk_{}", crate::random_token());
    let k = ctx.store.add_api_key(
        user.info.id,
        name,
        &secret,
        &scopes,
        &body.allowed_ips,
        expires_at,
    )?;
    let scope_list: Vec<&str> = scopes.iter().map(|s| s.as_str()).collect();
    user.audit(
        &ctx,
        "API key added",
        &format!("{name}: {}", scope_list.join(", ")),
    );
    let mut out = api_key_json(&k);
    out["key"] = json!(secret);
    Ok(Json(out))
}

pub async fn delete_api_key(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Path(id): Path<i64>,
) -> ApiResult<Json<Value>> {
    let name = ctx
        .store
        .api_keys(user.info.id)?
        .into_iter()
        .find(|k| k.id == id)
        .map(|k| k.name)
        .ok_or_else(|| ApiError::not_found("API key"))?;
    ctx.store.delete_api_key(user.info.id, id)?;
    user.audit(&ctx, "API key removed", &name);
    Ok(Json(json!({ "status": "ok" })))
}

#[cfg(test)]
mod tests {
    #[test]
    fn app_password_shape() {
        let p = super::new_app_password();
        assert_eq!(p.len(), 24);
        assert_eq!(p.matches('-').count(), 4);
        assert_ne!(p, super::new_app_password());
    }
}
