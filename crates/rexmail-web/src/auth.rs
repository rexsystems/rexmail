//! Signing in and out: password, then an authenticator code or a passkey
//! when the account has one; or a passkey alone.

use crate::{
    PasskeyLogin, STEP_TIMEOUT, Ticket, WebContext,
    error::{ApiError, ApiResult},
    me::me_json,
    random_token,
    session::{ClientIp, clear_cookie, end_session, start_session},
    totp,
};
use axum::{
    Json,
    extract::State,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use rexmail_auth::LoginResult;
use rexmail_store::{AccountInfo, LoginVia};
use serde::Deserialize;
use serde_json::json;
use std::{sync::Arc, time::Instant};
use webauthn_rs::prelude::{Passkey, PublicKeyCredential};

/// Wrong codes allowed for one password login before it has to start over.
const TICKET_FAILURES: u32 = 5;

#[derive(Deserialize)]
pub struct LoginBody {
    address: String,
    password: String,
}

/// Finishes a login: starts the session and writes the logs. Returns the
/// session cookie and who signed in.
pub(crate) fn complete_login(
    ctx: &WebContext,
    account_id: i64,
    ip: std::net::IpAddr,
    headers: &HeaderMap,
    how: &str,
    via: LoginVia,
) -> ApiResult<(HeaderValue, AccountInfo)> {
    let info = ctx
        .store
        .account_info(account_id)?
        .ok_or_else(ApiError::unauthorized)?;
    if info.disabled {
        let store = &ctx.store;
        let why = "the account is turned off";
        store.log_login(via, &info.address, false, why, &ip.to_string());
        return Err(ApiError::new(
            StatusCode::FORBIDDEN,
            "this account is turned off; ask an admin",
        ));
    }
    let cookie = start_session(ctx, account_id, ip, headers)?;
    ctx.store
        .log_login(via, &info.address, true, how, &ip.to_string());
    if let Err(e) = ctx
        .store
        .audit(&info.address, "login", how, &ip.to_string())
    {
        tracing::warn!("cannot write the audit log: {e}");
    }
    Ok((cookie, info))
}

/// Finishes a login: session cookie plus who signed in.
fn signed_in(
    ctx: &WebContext,
    account_id: i64,
    ip: std::net::IpAddr,
    headers: &HeaderMap,
    how: &str,
    via: LoginVia,
) -> ApiResult<Response> {
    let (cookie, info) = complete_login(ctx, account_id, ip, headers, how, via)?;
    let body = json!({ "status": "ok", "me": me_json(ctx, &info)? });
    Ok(([(header::SET_COOKIE, cookie)], Json(body)).into_response())
}

pub async fn login(
    State(ctx): State<Arc<WebContext>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(body): Json<LoginBody>,
) -> ApiResult<Response> {
    let account = match ctx
        .auth
        .login_panel(ip, body.address.trim(), &body.password)
        .await
    {
        LoginResult::Ok(a) => a,
        LoginResult::Blocked => return Err(ApiError::too_many()),
        LoginResult::BadCredentials | LoginResult::NeedsAppPassword => {
            return Err(ApiError::new(
                StatusCode::UNAUTHORIZED,
                "that address and password don't match",
            ));
        }
    };
    let info = ctx
        .store
        .account_info(account.id)?
        .ok_or_else(ApiError::unauthorized)?;
    let passkey = info.passkeys > 0 && ctx.webauthn.is_some();
    if !info.totp && !passkey {
        return signed_in(&ctx, account.id, ip, &headers, "password", LoginVia::Panel);
    }
    let ticket = random_token();
    ctx.pending().tickets.insert(
        ticket.clone(),
        Ticket {
            account_id: account.id,
            expires: Instant::now() + STEP_TIMEOUT,
            failures: 0,
            sso: false,
        },
    );
    Ok(Json(json!({
        "status": "second_factor",
        "ticket": ticket,
        "totp": info.totp,
        "passkey": passkey,
    }))
    .into_response())
}

#[derive(Deserialize)]
pub struct TotpBody {
    ticket: String,
    code: String,
}

/// The password was right; now the authenticator code.
pub async fn totp(
    State(ctx): State<Arc<WebContext>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(body): Json<TotpBody>,
) -> ApiResult<Response> {
    if ctx.auth.is_blocked(ip) {
        return Err(ApiError::too_many());
    }
    let (account_id, sso) = ctx
        .pending()
        .tickets
        .get(&body.ticket)
        .map(|t| (t.account_id, t.sso))
        .ok_or_else(expired)?;
    let secret = ctx
        .store
        .totp_secret(account_id)?
        .ok_or_else(|| ApiError::bad_request("this account has no authenticator app"))?;
    let now = rexmail_store::now().max(0) as u64;
    let ok = match totp::matching_step(&secret, &body.code, now) {
        Some(step) => ctx.store.use_totp_step(account_id, step as i64)?,
        None => false,
    };
    if !ok {
        let address = ctx.store.account_address(account_id)?;
        ctx.auth
            .failure_via(ip, via(sso), &address, "wrong authenticator code");
        let mut p = ctx.pending();
        if let Some(t) = p.tickets.get_mut(&body.ticket) {
            t.failures += 1;
            if t.failures >= TICKET_FAILURES {
                p.tickets.remove(&body.ticket);
            }
        }
        return Err(ApiError::new(
            StatusCode::UNAUTHORIZED,
            "that code isn't right; codes change every 30 seconds",
        ));
    }
    ctx.pending().tickets.remove(&body.ticket);
    let how = if sso {
        "single sign-on and authenticator app"
    } else {
        "password and authenticator app"
    };
    signed_in(&ctx, account_id, ip, &headers, how, via(sso))
}

/// Where a two-step sign-in started.
fn via(sso: bool) -> LoginVia {
    if sso { LoginVia::Sso } else { LoginVia::Panel }
}

fn expired() -> ApiError {
    ApiError::new(
        StatusCode::UNAUTHORIZED,
        "this sign-in took too long; enter your password again",
    )
}

fn passkeys_of(ctx: &WebContext, account_id: i64) -> ApiResult<Vec<(i64, Passkey)>> {
    Ok(ctx
        .store
        .passkeys(account_id)?
        .into_iter()
        .filter_map(|p| Some((p.id, serde_json::from_str::<Passkey>(&p.data).ok()?)))
        .collect())
}

#[derive(Deserialize)]
pub struct PasskeyStartBody {
    /// After a password: the ticket. Without one, any passkey may sign in.
    ticket: Option<String>,
}

pub async fn passkey_start(
    State(ctx): State<Arc<WebContext>>,
    Json(body): Json<PasskeyStartBody>,
) -> ApiResult<Json<serde_json::Value>> {
    let webauthn = ctx
        .webauthn
        .as_ref()
        .ok_or_else(|| ApiError::bad_request("passkeys aren't available on this address"))?;
    let (options, state) = match &body.ticket {
        Some(ticket) => {
            let account_id = ctx
                .pending()
                .tickets
                .get(ticket)
                .map(|t| t.account_id)
                .ok_or_else(expired)?;
            let keys: Vec<Passkey> = passkeys_of(&ctx, account_id)?
                .into_iter()
                .map(|(_, k)| k)
                .collect();
            if keys.is_empty() {
                return Err(ApiError::bad_request("this account has no passkeys"));
            }
            let (options, state) = webauthn
                .start_passkey_authentication(&keys)
                .map_err(ApiError::internal)?;
            (options, PasskeyLogin::For(account_id, state))
        }
        None => {
            let (options, state) = webauthn
                .start_discoverable_authentication()
                .map_err(ApiError::internal)?;
            (options, PasskeyLogin::Discoverable(state))
        }
    };
    let id = random_token();
    ctx.pending()
        .passkey_logins
        .insert(id.clone(), (state, Instant::now()));
    Ok(Json(json!({ "id": id, "options": options })))
}

#[derive(Deserialize)]
pub struct PasskeyFinishBody {
    id: String,
    credential: PublicKeyCredential,
    ticket: Option<String>,
}

pub async fn passkey_finish(
    State(ctx): State<Arc<WebContext>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Json(body): Json<PasskeyFinishBody>,
) -> ApiResult<Response> {
    if ctx.auth.is_blocked(ip) {
        return Err(ApiError::too_many());
    }
    let webauthn = ctx
        .webauthn
        .as_ref()
        .ok_or_else(|| ApiError::bad_request("passkeys aren't available on this address"))?;
    let (state, _) = ctx
        .pending()
        .passkey_logins
        .remove(&body.id)
        .ok_or_else(expired)?;
    let refused = |account: Option<i64>| {
        let address = account.and_then(|id| ctx.store.account_address(id).ok());
        ctx.auth
            .panel_failure(ip, &address.unwrap_or_default(), "passkey not accepted");
        ApiError::new(StatusCode::UNAUTHORIZED, "that passkey wasn't accepted")
    };
    let cred_id: Vec<u8> = body.credential.get_credential_id().to_vec();
    let stored = ctx
        .store
        .passkey_by_credential(&cred_id)?
        .ok_or_else(|| refused(None))?;
    let mut key: Passkey = serde_json::from_str(&stored.data).map_err(ApiError::internal)?;
    let result = match state {
        PasskeyLogin::For(account_id, state) => {
            if stored.account_id != account_id {
                return Err(refused(Some(account_id)));
            }
            webauthn
                .finish_passkey_authentication(&body.credential, &state)
                .map_err(|_| refused(Some(stored.account_id)))?
        }
        PasskeyLogin::Discoverable(state) => webauthn
            .finish_discoverable_authentication_v2(&body.credential, state, &key)
            .map_err(|_| refused(Some(stored.account_id)))?,
    };
    // Saved every time: the counter may move, and "last used" always does.
    key.update_credential(&result);
    let data = serde_json::to_string(&key).map_err(ApiError::internal)?;
    ctx.store.update_passkey_data(stored.id, &data)?;
    let ticket = body
        .ticket
        .as_ref()
        .and_then(|t| ctx.pending().tickets.remove(t));
    let (how, via) = match ticket {
        Some(t) if t.sso => ("single sign-on and passkey", LoginVia::Sso),
        Some(_) => ("password and passkey", LoginVia::Panel),
        None => ("passkey", LoginVia::Panel),
    };
    signed_in(&ctx, stored.account_id, ip, &headers, how, via)
}

pub async fn logout(State(ctx): State<Arc<WebContext>>, headers: HeaderMap) -> ApiResult<Response> {
    end_session(&ctx, &headers)?;
    Ok((
        [(header::SET_COOKIE, clear_cookie())],
        Json(json!({ "status": "ok" })),
    )
        .into_response())
}
