//! Session cookies and the extractors that check them.

use crate::{WebContext, error::ApiError, random_token};
use axum::{
    extract::{FromRequestParts, State},
    http::{HeaderMap, HeaderValue, Method, header, request::Parts},
};
use rexmail_store::{AccountInfo, Role, Scope};
use sha2::{Digest, Sha256};
use std::{net::IpAddr, sync::Arc};

pub const COOKIE: &str = "__Host-rexmail";
/// A session ends after this long, however busy.
pub const SESSION_LIFETIME: i64 = 24 * 3600;
/// Or after this long without a request.
pub const SESSION_IDLE: i64 = 4 * 3600;

/// The client's IP address, set for every connection.
#[derive(Debug, Clone, Copy)]
pub struct ClientIp(pub IpAddr);

impl<S: Send + Sync> FromRequestParts<S> for ClientIp {
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<ClientIp>()
            .copied()
            .ok_or_else(|| ApiError::internal("no client address on the request"))
    }
}

pub fn hash_token(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn cookie_token(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == COOKIE && !v.is_empty()).then(|| v.to_owned())
        })
}

/// Starts a session and returns the `Set-Cookie` header for it.
pub fn start_session(
    ctx: &WebContext,
    account_id: i64,
    ip: IpAddr,
    headers: &HeaderMap,
) -> Result<HeaderValue, ApiError> {
    let token = random_token();
    let ua = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    ctx.store.create_session(
        &hash_token(&token),
        account_id,
        rexmail_store::now() + SESSION_LIFETIME,
        &ip.to_string(),
        ua,
    )?;
    HeaderValue::from_str(&format!(
        "{COOKIE}={token}; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age={SESSION_LIFETIME}"
    ))
    .map_err(ApiError::internal)
}

pub fn clear_cookie() -> HeaderValue {
    HeaderValue::from_static(
        "__Host-rexmail=; Path=/; Secure; HttpOnly; SameSite=Strict; Max-Age=0",
    )
}

/// Ends the session the request carries, if any.
pub fn end_session(ctx: &WebContext, headers: &HeaderMap) -> Result<(), ApiError> {
    if let Some(token) = cookie_token(headers) {
        ctx.store.delete_session(&hash_token(&token))?;
    }
    Ok(())
}

/// A signed-in account.
pub struct User {
    pub info: AccountInfo,
    pub ip: IpAddr,
    /// When the session ends at the latest.
    pub session_expires: i64,
    /// The API key's name, when the request came with one and not with a
    /// session.
    pub via_key: Option<String>,
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.info.role == Role::Admin
    }

    /// Writes one line to the audit log in this user's name.
    pub fn audit(&self, ctx: &WebContext, action: &str, detail: &str) {
        let detail = match &self.via_key {
            Some(k) => format!("{detail} (API key {k})"),
            None => detail.to_owned(),
        };
        if let Err(e) = ctx
            .store
            .audit(&self.info.address, action, &detail, &self.ip.to_string())
        {
            tracing::warn!("cannot write the audit log: {e}");
        }
    }
}

impl FromRequestParts<Arc<WebContext>> for User {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebContext>,
    ) -> Result<Self, Self::Rejection> {
        let ClientIp(ip) = ClientIp::from_request_parts(parts, state).await?;
        let State(ctx) = State::<Arc<WebContext>>::from_request_parts(parts, state)
            .await
            .map_err(ApiError::internal)?;
        let token = cookie_token(&parts.headers).ok_or_else(ApiError::unauthorized)?;
        let session = ctx
            .store
            .touch_session(&hash_token(&token), SESSION_IDLE)?
            .ok_or_else(ApiError::unauthorized)?;
        let info = ctx
            .store
            .account_info(session.account_id)?
            .filter(|i| !i.disabled)
            .ok_or_else(ApiError::unauthorized)?;
        Ok(User {
            info,
            ip,
            session_expires: session.expires_at,
            via_key: None,
        })
    }
}

/// The secret of an `Authorization: Bearer` header, if the request has one.
pub fn bearer(headers: &HeaderMap) -> Option<&str> {
    let v = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, secret) = v.split_once(' ')?;
    scheme
        .eq_ignore_ascii_case("bearer")
        .then(|| secret.trim())
        .filter(|s| !s.is_empty())
}

/// Checks an API key for one scope and returns its owner. A wrong or
/// expired key is the same 401 as no key, so a guess learns nothing.
pub async fn key_user(
    parts: &mut Parts,
    state: &Arc<WebContext>,
    secret: &str,
    scope: Scope,
) -> Result<User, ApiError> {
    let ClientIp(ip) = ClientIp::from_request_parts(parts, state).await?;
    let ctx = state.clone();
    let secret = secret.to_owned();
    let found = ctx
        .store
        .run(move |s| {
            let Some(key) = s.find_api_key(&secret)? else {
                return Ok(None);
            };
            let info = s.account_info(key.account_id)?;
            Ok::<_, rexmail_store::StoreError>(Some((key, info)))
        })
        .await?;
    let Some((key, Some(info))) = found else {
        return Err(ApiError::unauthorized());
    };
    if key.expired(rexmail_store::now()) || info.disabled {
        return Err(ApiError::unauthorized());
    }
    if !key.allows_ip(ip) {
        return Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            "this API key can't be used from this address",
        ));
    }
    if !key.allows(scope) || (scope.is_admin() && info.role != Role::Admin) {
        return Err(ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            format!("this API key doesn't have the {} scope", scope.as_str()),
        ));
    }
    let (id, ip_s) = (key.id, ip.to_string());
    let store = state.store.clone();
    // Only the time and address of use; a failure here never blocks the call.
    let _ = store.run(move |s| s.mark_api_key_used(id, &ip_s)).await;
    Ok(User {
        info,
        ip,
        session_expires: i64::MAX,
        via_key: Some(key.name),
    })
}

/// The owner of an API key with the send scope, any role.
pub struct KeySender(pub User);

impl FromRequestParts<Arc<WebContext>> for KeySender {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebContext>,
    ) -> Result<Self, Self::Rejection> {
        let secret = bearer(&parts.headers)
            .ok_or_else(ApiError::unauthorized)?
            .to_owned();
        Ok(KeySender(
            key_user(parts, state, &secret, Scope::Send).await?,
        ))
    }
}

/// A signed-in admin.
pub struct Admin(pub User);

impl FromRequestParts<Arc<WebContext>> for Admin {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebContext>,
    ) -> Result<Self, Self::Rejection> {
        // Scripts use the admin API with a key: reading needs the read
        // scope, anything else the write scope.
        if let Some(secret) = bearer(&parts.headers).map(str::to_owned) {
            let scope = if matches!(parts.method, Method::GET | Method::HEAD) {
                Scope::Read
            } else {
                Scope::Write
            };
            return Ok(Admin(key_user(parts, state, &secret, scope).await?));
        }
        let user = User::from_request_parts(parts, state).await?;
        if !user.is_admin() {
            return Err(ApiError::forbidden());
        }
        Ok(Admin(user))
    }
}

/// Someone who manages accounts and aliases: a full admin, or a domain
/// admin who manages only some domains. API keys always act as full
/// admins, since only full admins can make keys with admin scopes.
pub struct Manager {
    pub user: User,
    /// `None` for a full admin.
    pub domains: Option<Vec<String>>,
}

impl Manager {
    pub fn is_full(&self) -> bool {
        self.domains.is_none()
    }

    pub fn manages(&self, domain: &str) -> bool {
        match &self.domains {
            None => true,
            Some(list) => list.iter().any(|d| d.eq_ignore_ascii_case(domain)),
        }
    }

    pub fn manages_address(&self, address: &str) -> bool {
        self.manages(rexmail_store::domain_of(address))
    }

    /// Refuses a domain this manager doesn't look after, as if it weren't
    /// there, so a domain admin learns nothing about other domains.
    pub fn check_domain(&self, domain: &str, what: &str) -> Result<(), ApiError> {
        if self.manages(domain) {
            Ok(())
        } else {
            Err(ApiError::not_found(what))
        }
    }

    pub fn require_full(&self) -> Result<(), ApiError> {
        if self.is_full() {
            Ok(())
        } else {
            Err(ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                "only a server admin can do this",
            ))
        }
    }
}

impl FromRequestParts<Arc<WebContext>> for Manager {
    type Rejection = ApiError;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<WebContext>,
    ) -> Result<Self, Self::Rejection> {
        if bearer(&parts.headers).is_some() {
            let Admin(user) = Admin::from_request_parts(parts, state).await?;
            return Ok(Manager {
                user,
                domains: None,
            });
        }
        let user = User::from_request_parts(parts, state).await?;
        if user.is_admin() {
            return Ok(Manager {
                user,
                domains: None,
            });
        }
        let id = user.info.id;
        let domains = state.store.run(move |s| s.managed_domains(id)).await?;
        if domains.is_empty() {
            return Err(ApiError::forbidden());
        }
        Ok(Manager {
            user,
            domains: Some(domains),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_the_cookie() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-rexmail=tok; b=2"),
        );
        assert_eq!(cookie_token(&h).as_deref(), Some("tok"));
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("rexmail=tok; __Host-rexmail="),
        );
        assert_eq!(cookie_token(&h), None);
    }
}
