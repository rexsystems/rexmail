//! Single sign-on to the panel with OpenID Connect.
//!
//! The authorization code flow with PKCE (S256). Starting a sign-in keeps
//! its `state`, `nonce` and PKCE verifier here for ten minutes and ties
//! them to the browser with a short-lived cookie, so a sign-in someone
//! else started can't be finished in another person's browser. The
//! callback takes the state out (so it works once), trades the code for
//! tokens, and checks the ID token: its signature against the provider's
//! keys (RS256, RS384, RS512, PS256, ES256 and ES384), the issuer, the
//! audience, the times and the nonce.
//!
//! The token's email claim must be the address of an account here that
//! isn't turned off. The provider's sign-in counts as a full sign-in, so
//! the account's own authenticator app or passkey isn't asked for, unless
//! `require_local_2fa` is set: then it is, and accounts without either
//! can't use single sign-on.
//!
//! Requests to the provider follow the webhook rules: https:// and public
//! addresses only (unless `allow_private_issuer`), the name pinned to the
//! addresses checked, and no redirects.

use crate::{
    STEP_TIMEOUT, Ticket, WebContext,
    auth::complete_login,
    random_token,
    session::{ClientIp, hash_token},
    totp::constant_eq,
};
use axum::{
    Json,
    extract::{Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use rexmail_config::OidcConfig;
use rexmail_delivery::webhooks::{read_limited, safe_client};
use rexmail_store::{LoginVia, Role, normalize_address, now};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

/// The cookie that ties a sign-in to the browser that started it. It must
/// be `Lax`: the provider sends the browser back from another site.
const FLOW_COOKIE: &str = "__Host-rexmail-sso";
/// How long a sign-in at the provider may take.
const FLOW_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Most sign-ins in progress at once, so they can't fill the memory.
const MAX_FLOWS: usize = 10_000;
/// How long the provider's settings and keys are kept.
const CACHE_FOR: Duration = Duration::from_secs(3600);
/// Keys are fetched again for an unknown key id at most this often.
const REFRESH_AT_MOST: Duration = Duration::from_secs(30);
/// How far the provider's clock may be off ours.
const SKEW: i64 = 60;
/// Longest answer read from the provider.
const MAX_ANSWER: usize = 256 * 1024;
/// Longest ID token taken.
const MAX_TOKEN: usize = 16 * 1024;
/// How long one request to the provider may take.
const TIMEOUT: Duration = Duration::from_secs(15);
const USER_AGENT: &str = concat!("rexmail-sso/", env!("CARGO_PKG_VERSION"));

/// Where the provider sends the browser back to, under the panel's address.
pub const CALLBACK_PATH: &str = "/api/auth/sso/callback";

/// What the provider says about itself at
/// `.well-known/openid-configuration`.
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub token_endpoint_auth_methods_supported: Vec<String>,
}

/// One of the provider's public keys.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default, rename = "use")]
    pub use_: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub e: Option<String>,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub x: Option<String>,
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Deserialize)]
struct JwkSet {
    keys: Vec<Value>,
}

/// A sign-in that went to the provider and hasn't come back yet.
struct Flow {
    nonce: String,
    verifier: String,
    /// SHA-256 of the browser cookie's value.
    browser: Vec<u8>,
    started: Instant,
}

/// Single sign-on, when the panel has it.
pub struct Oidc {
    pub config: OidcConfig,
    client_secret: Option<String>,
    discovery: Mutex<Option<(Arc<Discovery>, Instant)>>,
    /// The keys, when they were fetched, and when they were last fetched
    /// for an unknown key id.
    keys: Mutex<Option<(Arc<Vec<Jwk>>, Instant)>>,
    last_refresh: Mutex<Option<Instant>>,
    flows: Mutex<HashMap<String, Flow>>,
}

/// Why a sign-in failed: a short code the login page turns into a
/// message, and what the log says.
#[derive(Debug)]
struct Failure {
    code: &'static str,
    why: String,
    /// Who it was, when known.
    user: String,
    /// Counted toward the per-IP limit. A provider that can't be reached
    /// isn't the visitor's doing.
    counts: bool,
}

impl Failure {
    fn new(code: &'static str, why: impl Into<String>) -> Self {
        Failure {
            code,
            why: why.into(),
            user: String::new(),
            counts: true,
        }
    }

    fn provider(why: impl Into<String>) -> Self {
        Failure {
            counts: false,
            ..Failure::new("provider", why)
        }
    }

    fn by(mut self, user: &str) -> Self {
        self.user = user.to_owned();
        self
    }
}

/// Why an ID token was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum TokenError {
    /// No key fits: the provider may have new ones.
    UnknownKey,
    Invalid(String),
}

fn invalid<T>(why: impl Into<String>) -> Result<T, TokenError> {
    Err(TokenError::Invalid(why.into()))
}

/// What an ID token must say.
pub struct Expected<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub nonce: &'a str,
    pub now: i64,
}

fn b64url(s: &str) -> Result<Vec<u8>, TokenError> {
    URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .or_else(|_| invalid("the token isn't base64url"))
}

/// A big-endian number without the leading zeros some providers add.
fn number(s: &Option<String>) -> Result<Vec<u8>, TokenError> {
    let raw = b64url(s.as_deref().unwrap_or_default())?;
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    if start == raw.len() {
        return invalid("a key has an empty number");
    }
    Ok(raw[start..].to_vec())
}

/// The signature algorithms taken, by their JOSE names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Alg {
    Rs256,
    Rs384,
    Rs512,
    Ps256,
    Es256,
    Es384,
}

impl Alg {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "RS256" => Alg::Rs256,
            "RS384" => Alg::Rs384,
            "RS512" => Alg::Rs512,
            "PS256" => Alg::Ps256,
            "ES256" => Alg::Es256,
            "ES384" => Alg::Es384,
            _ => return None,
        })
    }

    fn name(self) -> &'static str {
        match self {
            Alg::Rs256 => "RS256",
            Alg::Rs384 => "RS384",
            Alg::Rs512 => "RS512",
            Alg::Ps256 => "PS256",
            Alg::Es256 => "ES256",
            Alg::Es384 => "ES384",
        }
    }

    /// The key type and, for elliptic curves, the curve.
    fn key(self) -> (&'static str, Option<&'static str>) {
        match self {
            Alg::Es256 => ("EC", Some("P-256")),
            Alg::Es384 => ("EC", Some("P-384")),
            _ => ("RSA", None),
        }
    }

    fn fits(self, k: &Jwk) -> bool {
        let (kty, crv) = self.key();
        k.kty == kty
            && (crv.is_none() || k.crv.as_deref() == crv)
            && k.use_.as_deref().is_none_or(|u| u == "sig")
            && k.alg.as_deref().is_none_or(|a| a == self.name())
    }

    fn verify(self, k: &Jwk, message: &[u8], sig: &[u8]) -> Result<(), TokenError> {
        use aws_lc_rs::signature::{self as s, RsaPublicKeyComponents, UnparsedPublicKey};
        let ok = match self {
            Alg::Es256 | Alg::Es384 => {
                let (alg, len): (&s::EcdsaVerificationAlgorithm, usize) = if self == Alg::Es256 {
                    (&s::ECDSA_P256_SHA256_FIXED, 32)
                } else {
                    (&s::ECDSA_P384_SHA384_FIXED, 48)
                };
                let x = b64url(k.x.as_deref().unwrap_or_default())?;
                let y = b64url(k.y.as_deref().unwrap_or_default())?;
                if x.len() != len || y.len() != len {
                    return invalid("an EC key has the wrong size");
                }
                let mut point = vec![4u8];
                point.extend_from_slice(&x);
                point.extend_from_slice(&y);
                UnparsedPublicKey::new(alg, point).verify(message, sig)
            }
            _ => {
                let params = match self {
                    Alg::Rs256 => &s::RSA_PKCS1_2048_8192_SHA256,
                    Alg::Rs384 => &s::RSA_PKCS1_2048_8192_SHA384,
                    Alg::Rs512 => &s::RSA_PKCS1_2048_8192_SHA512,
                    _ => &s::RSA_PSS_2048_8192_SHA256,
                };
                let key = RsaPublicKeyComponents {
                    n: number(&k.n)?,
                    e: number(&k.e)?,
                };
                key.verify(params, message, sig)
            }
        };
        ok.or_else(|_| invalid("the token's signature isn't right"))
    }
}

/// Picks the key a token was signed with: by its id, or the only key that
/// fits when the token names none.
fn pick_key<'a>(keys: &'a [Jwk], kid: Option<&str>, alg: Alg) -> Option<&'a Jwk> {
    let mut fitting = keys.iter().filter(|k| alg.fits(k));
    match kid {
        Some(id) => fitting.find(|k| k.kid.as_deref() == Some(id)),
        None => {
            let one = fitting.next();
            if fitting.next().is_some() { None } else { one }
        }
    }
}

/// Checks an ID token and returns its claims.
pub fn verify_id_token(
    token: &str,
    keys: &[Jwk],
    want: &Expected<'_>,
) -> Result<Map<String, Value>, TokenError> {
    if token.len() > MAX_TOKEN {
        return invalid("the token is too long");
    }
    let mut parts = token.split('.');
    let (Some(h), Some(p), Some(sig), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return invalid("the token isn't a signed JWT");
    };
    let header: Map<String, Value> =
        serde_json::from_slice(&b64url(h)?).or_else(|_| invalid("the token's header is bad"))?;
    if header.contains_key("crit") {
        return invalid("the token has critical extensions");
    }
    let alg = header
        .get("alg")
        .and_then(Value::as_str)
        .and_then(Alg::parse)
        .ok_or_else(|| TokenError::Invalid("the token's algorithm isn't one taken".into()))?;
    let kid = header.get("kid").and_then(Value::as_str);
    let key = pick_key(keys, kid, alg).ok_or(TokenError::UnknownKey)?;
    let signed = &token[..h.len() + 1 + p.len()];
    alg.verify(key, signed.as_bytes(), &b64url(sig)?)?;
    // Only a token whose signature holds is read.
    let claims: Map<String, Value> =
        serde_json::from_slice(&b64url(p)?).or_else(|_| invalid("the token's claims are bad"))?;
    let text = |k: &str| claims.get(k).and_then(Value::as_str);
    let time = |k: &str| claims.get(k).and_then(Value::as_f64).map(|t| t as i64);
    if text("iss") != Some(want.issuer) {
        return invalid("the token is from another issuer");
    }
    let aud: Vec<&str> = match claims.get("aud") {
        Some(Value::String(a)) => vec![a.as_str()],
        Some(Value::Array(list)) => list.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if !aud.contains(&want.client_id) {
        return invalid("the token is for another client");
    }
    match text("azp") {
        Some(azp) if azp != want.client_id => {
            return invalid("the token was given to another client");
        }
        None if aud.len() > 1 => return invalid("the token has several audiences and no azp"),
        _ => {}
    }
    match time("exp") {
        Some(exp) if exp + SKEW >= want.now => {}
        Some(_) => return invalid("the token has expired"),
        None => return invalid("the token has no expiry"),
    }
    match time("iat") {
        Some(iat) if iat <= want.now + SKEW => {}
        Some(_) => return invalid("the token was issued in the future"),
        None => return invalid("the token has no issue time"),
    }
    if time("nbf").is_some_and(|nbf| nbf > want.now + SKEW) {
        return invalid("the token isn't valid yet");
    }
    let nonce = text("nonce").unwrap_or_default();
    if !constant_eq(nonce.as_bytes(), want.nonce.as_bytes()) {
        return invalid("the token's nonce doesn't match this sign-in");
    }
    Ok(claims)
}

/// The base64url SHA-256 of a PKCE verifier (RFC 7636, S256).
pub fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

impl Oidc {
    pub fn new(config: OidcConfig, client_secret: Option<String>) -> Self {
        Oidc {
            config,
            client_secret,
            discovery: Mutex::new(None),
            keys: Mutex::new(None),
            last_refresh: Mutex::new(None),
            flows: Mutex::new(HashMap::new()),
        }
    }

    fn private_ok(&self) -> bool {
        self.config.allow_private_issuer
    }

    async fn get_json(&self, url: &str) -> Result<Value, String> {
        let (client, url) = safe_client(url, self.private_ok(), TIMEOUT, USER_AGENT).await?;
        let res = client
            .get(url)
            .header(header::ACCEPT, "application/json")
            .send()
            .await
            .map_err(|e| format!("can't reach the provider: {e}"))?;
        if !res.status().is_success() {
            return Err(format!(
                "the provider answered HTTP {}",
                res.status().as_u16()
            ));
        }
        let body = read_limited(res, MAX_ANSWER).await?;
        serde_json::from_slice(&body).map_err(|_| "the provider's answer isn't JSON".into())
    }

    /// The provider's settings, fetched once an hour.
    async fn discovery(&self) -> Result<Arc<Discovery>, String> {
        if let Some((d, at)) = &*self.discovery.lock().unwrap_or_else(|e| e.into_inner())
            && at.elapsed() < CACHE_FOR
        {
            return Ok(d.clone());
        }
        let issuer = self.config.issuer.trim();
        let url = format!(
            "{}/.well-known/openid-configuration",
            issuer.trim_end_matches('/')
        );
        let d: Discovery = serde_json::from_value(self.get_json(&url).await?)
            .map_err(|e| format!("the provider's settings are incomplete: {e}"))?;
        // OpenID Connect Discovery 1.0, section 4.3: the same issuer.
        if d.issuer.trim_end_matches('/') != issuer.trim_end_matches('/') {
            return Err(format!(
                "the provider calls itself {:?}, not {issuer:?}",
                d.issuer
            ));
        }
        let scheme_ok =
            |u: &str| u.starts_with("https://") || (self.private_ok() && u.starts_with("http://"));
        for u in [&d.authorization_endpoint, &d.token_endpoint, &d.jwks_uri] {
            if !scheme_ok(u) || url::Url::parse(u).is_err() {
                return Err(format!("the provider's address {u:?} isn't usable"));
            }
        }
        let d = Arc::new(d);
        *self.discovery.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((d.clone(), Instant::now()));
        Ok(d)
    }

    async fn fetch_keys(&self, d: &Discovery) -> Result<Arc<Vec<Jwk>>, String> {
        let set: JwkSet = serde_json::from_value(self.get_json(&d.jwks_uri).await?)
            .map_err(|_| "the provider's keys can't be read".to_owned())?;
        // Keys of kinds not known here are skipped, not refused.
        let keys: Vec<Jwk> = set
            .keys
            .into_iter()
            .take(100)
            .filter_map(|k| serde_json::from_value(k).ok())
            .collect();
        let keys = Arc::new(keys);
        *self.keys.lock().unwrap_or_else(|e| e.into_inner()) = Some((keys.clone(), Instant::now()));
        Ok(keys)
    }

    /// The provider's keys: the kept ones, or fresh ones when they are old
    /// or `fresh` asks and they weren't just fetched.
    async fn keys(&self, d: &Discovery, fresh: bool) -> Result<Option<Arc<Vec<Jwk>>>, String> {
        let kept = self.keys.lock().unwrap_or_else(|e| e.into_inner()).clone();
        match kept {
            Some((k, at)) if at.elapsed() < CACHE_FOR && !fresh => Ok(Some(k)),
            Some(_) if fresh => {
                {
                    let mut last = self.last_refresh.lock().unwrap_or_else(|e| e.into_inner());
                    if last.is_some_and(|t| t.elapsed() < REFRESH_AT_MOST) {
                        return Ok(None);
                    }
                    *last = Some(Instant::now());
                }
                self.fetch_keys(d).await.map(Some)
            }
            _ => self.fetch_keys(d).await.map(Some),
        }
    }

    fn flows(&self) -> std::sync::MutexGuard<'_, HashMap<String, Flow>> {
        let mut f = self.flows.lock().unwrap_or_else(|e| e.into_inner());
        f.retain(|_, flow| flow.started.elapsed() < FLOW_TIMEOUT);
        f
    }

    /// Trades the code for tokens and returns the ID token.
    async fn exchange(
        &self,
        d: &Discovery,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
    ) -> Result<String, String> {
        let id = self.config.client_id.trim();
        // client_secret_basic unless the provider only takes the secret in
        // the form.
        let methods = &d.token_endpoint_auth_methods_supported;
        let in_form = methods.iter().any(|m| m == "client_secret_post")
            && !methods.iter().any(|m| m == "client_secret_basic");
        let mut basic = None;
        let body = {
            let mut form = url::form_urlencoded::Serializer::new(String::new());
            form.append_pair("grant_type", "authorization_code")
                .append_pair("code", code)
                .append_pair("redirect_uri", redirect_uri)
                .append_pair("code_verifier", verifier)
                .append_pair("client_id", id);
            if let Some(secret) = &self.client_secret {
                if in_form {
                    form.append_pair("client_secret", secret);
                } else {
                    // RFC 6749, section 2.3.1: both are form-encoded first.
                    let enc = |s: &str| {
                        url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>()
                    };
                    basic = Some(format!(
                        "Basic {}",
                        STANDARD.encode(format!("{}:{}", enc(id), enc(secret)))
                    ));
                }
            }
            form.finish()
        };
        let (client, url) =
            safe_client(&d.token_endpoint, self.private_ok(), TIMEOUT, USER_AGENT).await?;
        let mut req = client
            .post(url)
            .header(header::ACCEPT, "application/json")
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(body);
        if let Some(b) = basic {
            req = req.header(header::AUTHORIZATION, b);
        }
        let res = req
            .send()
            .await
            .map_err(|e| format!("can't reach the provider: {e}"))?;
        let status = res.status();
        let body = read_limited(res, MAX_ANSWER).await?;
        let v: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        if !status.is_success() {
            let what = v["error"].as_str().unwrap_or("no reason given");
            return Err(format!(
                "the provider refused the code (HTTP {}: {})",
                status.as_u16(),
                what.chars().take(100).collect::<String>()
            ));
        }
        v["id_token"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| "the provider sent no ID token".into())
    }

    /// Checks an ID token against the provider's keys, fetching them again
    /// once when none fits, as the provider may have rotated them.
    async fn check_token(
        &self,
        d: &Discovery,
        token: &str,
        want: &Expected<'_>,
    ) -> Result<Map<String, Value>, Failure> {
        let keys = self
            .keys(d, false)
            .await
            .map_err(Failure::provider)?
            .unwrap_or_default();
        match verify_id_token(token, &keys, want) {
            Err(TokenError::UnknownKey) => {}
            Err(TokenError::Invalid(why)) => return Err(Failure::new("token", why)),
            Ok(c) => return Ok(c),
        }
        let unknown = || Failure::new("token", "no key of the provider fits the token");
        let keys = self
            .keys(d, true)
            .await
            .map_err(Failure::provider)?
            .ok_or_else(unknown)?;
        verify_id_token(token, &keys, want).map_err(|e| match e {
            TokenError::UnknownKey => unknown(),
            TokenError::Invalid(why) => Failure::new("token", why),
        })
    }

    /// The address a token's claims show, if the settings let it in.
    fn address(&self, claims: &Map<String, Value>) -> Result<String, Failure> {
        let claim = self.config.email_claim.trim();
        let raw = claims
            .get(claim)
            .and_then(Value::as_str)
            .ok_or_else(|| Failure::new("no-email", format!("the token has no {claim} claim")))?;
        let address = normalize_address(raw)
            .map_err(|_| Failure::new("no-email", "the token's address isn't valid"))?;
        if self.config.require_verified_email {
            // Some providers send the flag as a string.
            let verified = match claims.get("email_verified") {
                Some(Value::Bool(b)) => *b,
                Some(Value::String(s)) => s == "true",
                _ => false,
            };
            if !verified {
                return Err(
                    Failure::new("unverified", "the provider hasn't checked the address")
                        .by(&address),
                );
            }
        }
        let domain = rexmail_store::domain_of(&address);
        let allowed = &self.config.allowed_domains;
        if !allowed.is_empty() && !allowed.iter().any(|d| d.eq_ignore_ascii_case(domain)) {
            return Err(
                Failure::new("domain", "the address's domain may not use single sign-on")
                    .by(&address),
            );
        }
        Ok(address)
    }
}

/// Whether the login page shows the single sign-on button, and its label.
pub async fn info(State(ctx): State<Arc<WebContext>>) -> Json<Value> {
    match &ctx.oidc {
        Some(o) => Json(json!({ "enabled": true, "label": o.config.button_label.trim() })),
        None => Json(json!({ "enabled": false })),
    }
}

fn redirect(to: &str, cookies: &[HeaderValue]) -> Response {
    let mut res = StatusCode::SEE_OTHER.into_response();
    let h = res.headers_mut();
    if let Ok(v) = HeaderValue::from_str(to) {
        h.insert(header::LOCATION, v);
    }
    for c in cookies {
        h.append(header::SET_COOKIE, c.clone());
    }
    res
}

fn flow_cookie(value: &str, max_age: u64) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{FLOW_COOKIE}={value}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age={max_age}"
    ))
    .unwrap_or_else(|_| HeaderValue::from_static("__Host-rexmail-sso=; Max-Age=0"))
}

fn browser_cookie(headers: &HeaderMap) -> Option<String> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .find_map(|kv| {
            let (k, v) = kv.trim().split_once('=')?;
            (k == FLOW_COOKIE && !v.is_empty()).then(|| v.to_owned())
        })
}

/// Sends the browser back to the login page with a short error code.
fn back_to_login(code: &str) -> Response {
    redirect(&format!("/login#sso-error={code}"), &[flow_cookie("", 0)])
}

/// Starts a sign-in: off to the provider.
pub async fn start(State(ctx): State<Arc<WebContext>>, ClientIp(ip): ClientIp) -> Response {
    let Some(oidc) = ctx.oidc.clone() else {
        return back_to_login("off");
    };
    if ctx.auth.is_blocked(ip) {
        return back_to_login("blocked");
    }
    let d = match oidc.discovery().await {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!("single sign-on: {e}");
            return back_to_login("provider");
        }
    };
    let (state, nonce, verifier, browser) = (
        random_token(),
        random_token(),
        random_token(),
        random_token(),
    );
    {
        let mut flows = oidc.flows();
        if flows.len() >= MAX_FLOWS {
            return back_to_login("busy");
        }
        flows.insert(
            state.clone(),
            Flow {
                nonce: nonce.clone(),
                verifier: verifier.clone(),
                browser: hash_token(&browser),
                started: Instant::now(),
            },
        );
    }
    let Ok(mut url) = url::Url::parse(&d.authorization_endpoint) else {
        return back_to_login("provider");
    };
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", oidc.config.client_id.trim())
        .append_pair(
            "redirect_uri",
            &format!("{}{CALLBACK_PATH}", ctx.public_url),
        )
        .append_pair("scope", oidc.config.scopes.trim())
        .append_pair("state", &state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &pkce_challenge(&verifier))
        .append_pair("code_challenge_method", "S256");
    redirect(
        url.as_str(),
        &[flow_cookie(&browser, FLOW_TIMEOUT.as_secs())],
    )
}

#[derive(Deserialize)]
pub struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// The provider sends the browser back here with a code.
pub async fn callback(
    State(ctx): State<Arc<WebContext>>,
    ClientIp(ip): ClientIp,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let Some(oidc) = ctx.oidc.clone() else {
        return back_to_login("off");
    };
    if ctx.auth.is_blocked(ip) {
        return back_to_login("blocked");
    }
    match finish(&ctx, &oidc, ip, &headers, q).await {
        Ok(res) => res,
        Err(f) => {
            if f.counts {
                ctx.auth.failure_via(ip, LoginVia::Sso, &f.user, &f.why);
            } else {
                tracing::warn!("single sign-on: {}", f.why);
                ctx.store
                    .log_login(LoginVia::Sso, &f.user, false, &f.why, &ip.to_string());
            }
            back_to_login(f.code)
        }
    }
}

async fn finish(
    ctx: &Arc<WebContext>,
    oidc: &Oidc,
    ip: std::net::IpAddr,
    headers: &HeaderMap,
    q: CallbackQuery,
) -> Result<Response, Failure> {
    let state = q.state.unwrap_or_default();
    if state.is_empty() || state.len() > 200 {
        return Err(Failure::new("expired", "the sign-in has no state"));
    }
    // Taken out at once: a state works one time only.
    let flow = oidc
        .flows()
        .remove(&state)
        .ok_or_else(|| Failure::new("expired", "the sign-in is unknown, used or too old"))?;
    let browser = browser_cookie(headers).unwrap_or_default();
    if !constant_eq(&hash_token(&browser), &flow.browser) {
        return Err(Failure::new(
            "expired",
            "the sign-in was started in another browser",
        ));
    }
    if q.error.is_some() {
        return Err(Failure::new(
            "refused",
            "the provider didn't sign the person in",
        ));
    }
    let code = q.code.unwrap_or_default();
    if code.is_empty() || code.len() > 4096 {
        return Err(Failure::new("refused", "the provider sent no code"));
    }
    let d = oidc.discovery().await.map_err(Failure::provider)?;
    let redirect_uri = format!("{}{CALLBACK_PATH}", ctx.public_url);
    let token = oidc
        .exchange(&d, &code, &flow.verifier, &redirect_uri)
        .await
        .map_err(|why| Failure::new("refused", why))?;
    let want = Expected {
        issuer: &d.issuer,
        client_id: oidc.config.client_id.trim(),
        nonce: &flow.nonce,
        now: now(),
    };
    let claims = oidc.check_token(&d, &token, &want).await?;
    let address = oidc.address(&claims)?;
    let account_id = account_for(ctx, oidc, &address, &ip.to_string()).await?;
    let info = ctx
        .store
        .account_info(account_id)
        .ok()
        .flatten()
        .ok_or_else(|| Failure::new("no-account", "the account is gone").by(&address))?;
    if info.disabled {
        return Err(Failure::new("disabled", "the account is turned off").by(&address));
    }
    if oidc.config.require_local_2fa {
        let passkey = info.passkeys > 0 && ctx.webauthn.is_some();
        if !info.totp && !passkey {
            return Err(Failure::new(
                "needs-2fa",
                "the account has no authenticator app or passkey, which single sign-on needs here",
            )
            .by(&address));
        }
        let ticket = random_token();
        ctx.pending().tickets.insert(
            ticket.clone(),
            Ticket {
                account_id,
                expires: Instant::now() + STEP_TIMEOUT,
                failures: 0,
                sso: true,
            },
        );
        let to = format!(
            "/login#sso-ticket={ticket}&totp={}&passkey={}",
            u8::from(info.totp),
            u8::from(passkey)
        );
        return Ok(redirect(&to, &[flow_cookie("", 0)]));
    }
    let (cookie, _) = complete_login(
        ctx,
        account_id,
        ip,
        headers,
        "single sign-on",
        LoginVia::Sso,
    )
    .map_err(|e| Failure::new("failed", e.message).by(&address))?;
    Ok(redirect("/", &[cookie, flow_cookie("", 0)]))
}

/// The account for a signed-in address: the one with that address, or a
/// new one when `auto_create` allows it.
async fn account_for(
    ctx: &Arc<WebContext>,
    oidc: &Oidc,
    address: &str,
    ip: &str,
) -> Result<i64, Failure> {
    let no_account = || Failure::new("no-account", "no account has this address").by(address);
    if let Some(acc) = ctx.store.account_by_address(address).ok().flatten() {
        return Ok(acc.id);
    }
    if !oidc.config.auto_create {
        return Err(no_account());
    }
    // `address` already passed allowed_domains, which auto_create needs.
    let domain = rexmail_store::domain_of(address).to_owned();
    let st = &ctx.store;
    let hosted = st.real_domain(&domain).ok().flatten().as_deref() == Some(domain.as_str());
    if !hosted || !st.domain_has_room_for_account(&domain).unwrap_or(false) {
        return Err(no_account());
    }
    // A password nobody knows: the account signs in through the provider
    // until someone sets one.
    let password = random_token();
    let hash = tokio::task::spawn_blocking(move || rexmail_auth::hash_password(&password))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or_else(|| Failure::new("failed", "can't make the account"))?;
    let acc = st
        .create_account(address, &hash)
        .map_err(|e| Failure::new("failed", format!("can't make the account: {e}")).by(address))?;
    let _ = st.set_role(acc.id, Role::User);
    if let Ok(l) = st.domain_limits(&domain)
        && l.default_quota_bytes > 0
    {
        let _ = st.set_quota(acc.id, l.default_quota_bytes);
    }
    if let Err(e) = st.audit(address, "account added", "by single sign-on", ip) {
        tracing::warn!("cannot write the audit log: {e}");
    }
    Ok(acc.id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::{
        rand::SystemRandom,
        rsa::{KeyPair, KeySize},
        signature::{self, EcdsaKeyPair, KeyPair as _, RsaPublicKeyComponents},
    };

    fn rsa_jwk(kp: &KeyPair, kid: &str) -> Jwk {
        let c: RsaPublicKeyComponents<Vec<u8>> = kp.public_key().into();
        Jwk {
            kty: "RSA".into(),
            kid: Some(kid.into()),
            use_: Some("sig".into()),
            alg: None,
            n: Some(URL_SAFE_NO_PAD.encode(c.n)),
            e: Some(URL_SAFE_NO_PAD.encode(c.e)),
            crv: None,
            x: None,
            y: None,
        }
    }

    fn jwt(alg: &str, kid: &str, claims: &Value, sign: impl Fn(&[u8]) -> Vec<u8>) -> String {
        let h = URL_SAFE_NO_PAD.encode(json!({ "alg": alg, "kid": kid }).to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{h}.{p}");
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sign(input.as_bytes())))
    }

    fn claims(now: i64) -> Value {
        json!({ "iss": "https://id.x.org", "aud": "panel", "sub": "1", "exp": now + 300,
                "iat": now, "nonce": "n1", "email": "a@x.org", "email_verified": true })
    }

    fn want(now: i64) -> Expected<'static> {
        Expected {
            issuer: "https://id.x.org",
            client_id: "panel",
            nonce: "n1",
            now,
        }
    }

    #[test]
    fn checks_rsa_and_ec_tokens() {
        let now = 1_800_000_000;
        let rng = SystemRandom::new();
        let rsa = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let sign_rsa = |m: &[u8]| {
            let mut sig = vec![0; rsa.public_modulus_len()];
            rsa.sign(&signature::RSA_PKCS1_SHA256, &rng, m, &mut sig)
                .unwrap();
            sig
        };
        let keys = vec![rsa_jwk(&rsa, "r1")];
        let t = jwt("RS256", "r1", &claims(now), sign_rsa);
        let c = verify_id_token(&t, &keys, &want(now)).unwrap();
        assert_eq!(c["email"], "a@x.org");

        let ec = EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        let point = ec.public_key().as_ref();
        let ec_key = Jwk {
            kty: "EC".into(),
            kid: Some("e1".into()),
            use_: None,
            alg: Some("ES256".into()),
            n: None,
            e: None,
            crv: Some("P-256".into()),
            x: Some(URL_SAFE_NO_PAD.encode(&point[1..33])),
            y: Some(URL_SAFE_NO_PAD.encode(&point[33..])),
        };
        let keys = vec![rsa_jwk(&rsa, "r1"), ec_key];
        let t = jwt("ES256", "e1", &claims(now), |m| {
            ec.sign(&rng, m).unwrap().as_ref().to_vec()
        });
        assert!(verify_id_token(&t, &keys, &want(now)).is_ok());

        // An unknown key id asks for fresh keys.
        let t = jwt("RS256", "r9", &claims(now), sign_rsa);
        assert_eq!(
            verify_id_token(&t, &keys, &want(now)),
            Err(TokenError::UnknownKey)
        );
        // A key for one algorithm isn't used for another.
        let t = jwt("ES256", "r1", &claims(now), sign_rsa);
        assert_eq!(
            verify_id_token(&t, &keys, &want(now)),
            Err(TokenError::UnknownKey)
        );
    }

    #[test]
    fn refuses_bad_tokens() {
        let now = 1_800_000_000;
        let rsa = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let other = KeyPair::generate(KeySize::Rsa2048).unwrap();
        fn signer(kp: &KeyPair) -> impl Fn(&[u8]) -> Vec<u8> + '_ {
            move |m: &[u8]| {
                let mut sig = vec![0; kp.public_modulus_len()];
                kp.sign(
                    &signature::RSA_PKCS1_SHA256,
                    &SystemRandom::new(),
                    m,
                    &mut sig,
                )
                .unwrap();
                sig
            }
        }
        let keys = vec![rsa_jwk(&rsa, "r1")];
        let bad = |c: Value| jwt("RS256", "r1", &c, signer(&rsa));
        let refused = |t: &str| {
            matches!(
                verify_id_token(t, &keys, &want(now)),
                Err(TokenError::Invalid(_))
            )
        };
        assert!(refused(&jwt("RS256", "r1", &claims(now), signer(&other))));
        let with = |k: &str, v: Value| {
            let mut c = claims(now);
            c[k] = v;
            bad(c)
        };
        assert!(refused(&with("iss", json!("https://evil.org"))));
        assert!(refused(&with("aud", json!("other"))));
        assert!(refused(&with("aud", json!(["panel", "other"]))));
        assert!(!refused(&{
            let mut c = claims(now);
            c["aud"] = json!(["panel", "other"]);
            c["azp"] = json!("panel");
            bad(c)
        }));
        assert!(refused(&with("azp", json!("other"))));
        assert!(refused(&with("exp", json!(now - 120))));
        assert!(
            !refused(&with("exp", json!(now - 30))),
            "a little skew is fine"
        );
        assert!(refused(&with("iat", json!(now + 600))));
        assert!(refused(&with("nonce", json!("n2"))));
        assert!(refused(&with("nbf", json!(now + 600))));
        // No signature, or an HMAC one, is never taken.
        let none = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(r#"{"alg":"none"}"#),
            URL_SAFE_NO_PAD.encode(claims(now).to_string())
        );
        assert!(refused(&none));
        assert!(refused(&jwt("HS256", "r1", &claims(now), |_| vec![1; 32])));
        assert!(refused("not a token"));
    }

    #[test]
    fn pkce_matches_the_rfc() {
        // RFC 7636, appendix B.
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }
}
