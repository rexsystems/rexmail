//! Session cookies and the extractors that check them.

use crate::{WebContext, error::ApiError, random_token};
use axum::{
    extract::{FromRequestParts, State},
    http::{HeaderMap, HeaderValue, header, request::Parts},
};
use rexmail_store::{AccountInfo, Role};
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
}

impl User {
    pub fn is_admin(&self) -> bool {
        self.info.role == Role::Admin
    }

    /// Writes one line to the audit log in this user's name.
    pub fn audit(&self, ctx: &WebContext, action: &str, detail: &str) {
        if let Err(e) = ctx
            .store
            .audit(&self.info.address, action, detail, &self.ip.to_string())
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
            .ok_or_else(ApiError::unauthorized)?;
        Ok(User {
            info,
            ip,
            session_expires: session.expires_at,
        })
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
        let user = User::from_request_parts(parts, state).await?;
        if !user.is_admin() {
            return Err(ApiError::forbidden());
        }
        Ok(Admin(user))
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
