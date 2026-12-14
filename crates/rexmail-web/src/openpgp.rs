//! OpenPGP public keys: each person can publish one, found by mail apps
//! through the Web Key Directory and sent along with their mail as an
//! Autocrypt header when they ask for it.
//!
//! An uploaded key is read and its signatures checked (see `pgpkey`): it
//! must be a public key, not revoked or expired, with a self-signed user
//! ID for one of the account's own addresses. What is published is cut
//! down to those user IDs with their self-signatures and the subkeys whose
//! bindings check out: no other user IDs, photos or third-party
//! signatures, so the key says nothing about the person they didn't
//! choose to publish here.
//!
//! WKD (draft-koch-openpgp-webkey-service) is served at the direct address
//! (`https://<domain>/.well-known/openpgpkey/hu/<hash>`) and the advanced
//! one (`https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>`),
//! as `application/octet-stream` that any site may read.

use crate::pgpkey;
use crate::{
    WebContext,
    error::{ApiError, ApiResult},
    session::User,
};
use axum::{
    Json, Router,
    extract::{Path, Request, State},
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use rexmail_store::{MAX_OPENPGP_KEY, OpenPgpKey, now, wkd_hash};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::Arc;

/// A key that passed the checks, ready to publish.
#[derive(Debug)]
pub struct Checked {
    /// Upper-case hex.
    pub fingerprint: String,
    /// The binary key to publish.
    pub key: Vec<u8>,
    /// The user IDs kept, and the addresses in them.
    pub user_ids: Vec<String>,
    pub addresses: Vec<String>,
    /// Whether user IDs, photos or other signatures were left out.
    pub stripped: bool,
    pub algorithm: String,
    pub created_at: i64,
    pub expires_at: Option<i64>,
    /// Subkeys kept.
    pub subkeys: usize,
}

/// The address in a user ID: what is between `<` and `>`, or all of it.
pub fn uid_address(uid: &str) -> Option<String> {
    let inner = match (uid.rfind('<'), uid.rfind('>')) {
        (Some(a), Some(b)) if a < b => &uid[a + 1..b],
        _ => uid,
    };
    rexmail_store::normalize_address(inner.trim())
        .ok()
        .map(|a| a.to_lowercase())
}

/// Checks an uploaded key, armored or binary, and cuts it down to the
/// user IDs for addresses `owns` says are the account's.
pub fn check(input: &[u8], owns: impl Fn(&str) -> bool, t: i64) -> Result<Checked, String> {
    if input.len() > MAX_OPENPGP_KEY {
        return Err(format!(
            "the key is too big; {} KB at most",
            MAX_OPENPGP_KEY / 1024
        ));
    }
    let text = std::str::from_utf8(input).ok().map(str::trim_start);
    let binary = match text.filter(|t| t.starts_with("-----BEGIN PGP")) {
        Some(t) if t.contains("PRIVATE KEY BLOCK") => {
            return Err(
                "this is a private key: upload only the public key, and keep the private one to yourself"
                    .into(),
            );
        }
        Some(t) if t.matches("-----BEGIN PGP").count() > 1 => {
            return Err("this holds several keys; upload one".into());
        }
        Some(t) if t.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----") => pgpkey::dearmor(t)?,
        Some(_) => return Err("this isn't an OpenPGP public key".into()),
        None => input.to_vec(),
    };
    let keep = |uid: &str| uid_address(uid).is_some_and(|a| owns(&a));
    let none_kept = |seen: &[String]| {
        let addresses: Vec<String> = seen.iter().filter_map(|u| uid_address(u)).collect();
        if addresses.is_empty() {
            "the key has no signed user ID with a mail address".to_owned()
        } else {
            format!(
                "the key is for {}, which isn't one of your addresses here",
                addresses.join(", ")
            )
        }
    };
    let p = pgpkey::check_key(&binary, keep, none_kept)?;
    if p.expires_at.is_some_and(|e| e <= t) {
        return Err("this key has expired; extend it in your OpenPGP app first".into());
    }
    let mut addresses: Vec<String> = p.user_ids.iter().filter_map(|u| uid_address(u)).collect();
    addresses.sort();
    addresses.dedup();
    Ok(Checked {
        fingerprint: p.fingerprint,
        key: p.published,
        user_ids: p.user_ids,
        addresses,
        stripped: p.stripped,
        algorithm: p.algorithm,
        created_at: p.created_at,
        expires_at: p.expires_at,
        subkeys: p.subkeys,
    })
}

fn key_json(ctx: &WebContext, k: &OpenPgpKey) -> Value {
    let wkd: Vec<Value> = k
        .addresses
        .iter()
        .filter_map(|a| {
            let (local, domain) = a.rsplit_once('@')?;
            let hash = wkd_hash(local);
            Some(json!({
                "address": a,
                "direct": format!("https://{domain}/.well-known/openpgpkey/hu/{hash}?l={local}"),
                "advanced": format!(
                    "https://openpgpkey.{domain}/.well-known/openpgpkey/{domain}/hu/{hash}?l={local}"
                ),
                // Where this server answers for it today, whatever DNS says.
                "here": format!(
                    "{}/.well-known/openpgpkey/{domain}/hu/{hash}?l={local}",
                    ctx.public_url
                ),
            }))
        })
        .collect();
    json!({
        "fingerprint": k.fingerprint,
        "user_ids": k.user_ids,
        "addresses": k.addresses,
        "algorithm": k.algorithm,
        "created_at": k.created_at,
        "expires_at": k.expires_at,
        "uploaded_at": k.uploaded_at,
        "stripped": k.stripped,
        "autocrypt": k.autocrypt,
        "size": k.key.len(),
        "armored": pgpkey::armor(&k.key),
        "wkd": wkd,
    })
}

/// The signed-in person's key, if they published one.
pub async fn get_mine(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let id = user.info.id;
    let k = ctx.store.run(move |s| s.openpgp_key(id)).await?;
    Ok(Json(json!({
        "key": k.as_ref().map(|k| key_json(&ctx, k)),
        "max_size": MAX_OPENPGP_KEY,
    })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UploadBody {
    /// An ASCII-armored key.
    armored: Option<String>,
    /// A binary key, in base64.
    binary: Option<String>,
}

/// Publishes a key, in place of the one before.
pub async fn upload(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<UploadBody>,
) -> ApiResult<Json<Value>> {
    let input = match (b.armored, b.binary) {
        (Some(a), None) => a.into_bytes(),
        (None, Some(b)) => STANDARD
            .decode(b.trim())
            .map_err(|_| ApiError::bad_request("the key file couldn't be read"))?,
        _ => return Err(ApiError::bad_request("send the key as armored or binary")),
    };
    if input.len() > MAX_OPENPGP_KEY {
        return Err(ApiError::bad_request(format!(
            "the key is too big; {} KB at most",
            MAX_OPENPGP_KEY / 1024
        )));
    }
    let id = user.info.id;
    let store = ctx.store.clone();
    let checked = tokio::task::spawn_blocking(move || {
        check(
            &input,
            |a| store.owner_of(a).ok().flatten() == Some(id),
            now(),
        )
    })
    .await
    .map_err(ApiError::internal)?
    .map_err(ApiError::bad_request)?;
    let k = OpenPgpKey {
        account_id: id,
        fingerprint: checked.fingerprint,
        key: checked.key,
        user_ids: checked.user_ids,
        algorithm: checked.algorithm,
        created_at: checked.created_at,
        expires_at: checked.expires_at,
        uploaded_at: now(),
        stripped: checked.stripped,
        autocrypt: false,
        addresses: checked.addresses,
    };
    let fpr = k.fingerprint.clone();
    let saved = ctx
        .store
        .run(move |s| {
            s.set_openpgp_key(&k)?;
            s.openpgp_key(id)
        })
        .await?
        .ok_or_else(|| ApiError::internal("the key went missing"))?;
    user.audit(&ctx, "OpenPGP key published", &fpr);
    Ok(Json(json!({ "key": key_json(&ctx, &saved) })))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsBody {
    autocrypt: bool,
}

/// Turns adding the key to sent mail on or off.
pub async fn set_settings(
    State(ctx): State<Arc<WebContext>>,
    user: User,
    Json(b): Json<SettingsBody>,
) -> ApiResult<Json<Value>> {
    let id = user.info.id;
    let on = b.autocrypt;
    if !ctx
        .store
        .run(move |s| s.set_openpgp_autocrypt(id, on))
        .await?
    {
        return Err(ApiError::not_found("your key"));
    }
    user.audit(
        &ctx,
        "OpenPGP key in sent mail",
        if on { "on" } else { "off" },
    );
    Ok(Json(json!({ "ok": true })))
}

pub async fn remove(State(ctx): State<Arc<WebContext>>, user: User) -> ApiResult<Json<Value>> {
    let id = user.info.id;
    if !ctx.store.run(move |s| s.delete_openpgp_key(id)).await? {
        return Err(ApiError::not_found("your key"));
    }
    user.audit(&ctx, "OpenPGP key removed", "");
    Ok(Json(json!({ "ok": true })))
}

/// The Web Key Directory's addresses.
pub fn routes() -> Router<Arc<WebContext>> {
    Router::new()
        .route("/.well-known/openpgpkey/hu/{hash}", get(direct))
        .route("/.well-known/openpgpkey/policy", get(direct_policy))
        .route("/.well-known/openpgpkey/{domain}/hu/{hash}", get(advanced))
        .route(
            "/.well-known/openpgpkey/{domain}/policy",
            get(advanced_policy),
        )
}

/// WKD answers any site may read.
fn wkd_response(status: StatusCode, content_type: &'static str, body: Vec<u8>) -> Response {
    let mut res = (status, body).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        "cross-origin-resource-policy",
        HeaderValue::from_static("cross-origin"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=3600"),
    );
    res
}

fn not_found() -> Response {
    wkd_response(
        StatusCode::NOT_FOUND,
        "text/plain; charset=utf-8",
        b"no key for this address\n".to_vec(),
    )
}

/// The domain the browser asked for, without a port.
fn host_domain(req: &Request) -> String {
    let host = crate::request_host(req).unwrap_or_default().to_lowercase();
    match host.strip_prefix('[') {
        Some(_) => String::new(),
        None => host.split(':').next().unwrap_or_default().to_owned(),
    }
}

/// A WKD hash is 32 z-base-32 characters.
fn valid_hash(h: &str) -> bool {
    h.len() == 32
        && h.bytes()
            .all(|b| b"ybndrfg8ejkmcpqxot1uwisza345h769".contains(&b))
}

async fn key_for(ctx: Arc<WebContext>, domain: String, hash: String) -> Response {
    if !valid_hash(&hash) || domain.is_empty() || domain.len() > 253 {
        return not_found();
    }
    match ctx.store.run(move |s| s.wkd_key(&domain, &hash)).await {
        Ok(Some(key)) => wkd_response(StatusCode::OK, "application/octet-stream", key),
        Ok(None) => not_found(),
        Err(e) => {
            tracing::error!("WKD: {e}");
            wkd_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "text/plain; charset=utf-8",
                Vec::new(),
            )
        }
    }
}

/// The direct method: the domain is the host asked for.
async fn direct(
    State(ctx): State<Arc<WebContext>>,
    Path(hash): Path<String>,
    req: Request,
) -> Response {
    let domain = host_domain(&req);
    key_for(ctx, domain, hash).await
}

/// The advanced method: the domain is in the path.
async fn advanced(
    State(ctx): State<Arc<WebContext>>,
    Path((domain, hash)): Path<(String, String)>,
) -> Response {
    key_for(ctx, domain.to_lowercase(), hash).await
}

/// The policy file says this server runs a key directory for the domain;
/// it may be empty. Only for domains served here.
async fn policy(ctx: Arc<WebContext>, domain: String) -> Response {
    match ctx.store.run(move |s| s.real_domain(&domain)).await {
        Ok(Some(_)) => wkd_response(
            StatusCode::OK,
            "text/plain; charset=utf-8",
            b"# Web Key Directory of rexmail\n".to_vec(),
        ),
        _ => not_found(),
    }
}

async fn direct_policy(State(ctx): State<Arc<WebContext>>, req: Request) -> Response {
    let domain = host_domain(&req);
    policy(ctx, domain).await
}

async fn advanced_policy(
    State(ctx): State<Arc<WebContext>>,
    Path(domain): Path<String>,
) -> Response {
    policy(ctx, domain.to_lowercase()).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_in_user_ids() {
        assert_eq!(
            uid_address("Ann Example <Ann@X.org>").as_deref(),
            Some("ann@x.org")
        );
        assert_eq!(uid_address("ann@x.org").as_deref(), Some("ann@x.org"));
        assert_eq!(uid_address("Ann Example"), None);
        assert_eq!(uid_address("Ann <not an address>"), None);
    }

    #[test]
    fn wkd_hashes_are_checked() {
        assert!(valid_hash("iy9q119eutrkn8s1mk4r39qejnbu3n5q"));
        assert!(!valid_hash("iy9q119eutrkn8s1mk4r39qejnbu3n5"));
        assert!(!valid_hash("iy9q119eutrkn8s1mk4r39qejnbu3n5l"));
        assert!(!valid_hash("../../../../../../../etc/passwd!"));
    }
}

#[cfg(test)]
mod key_tests {
    use super::*;

    const ANN: &str = include_str!("../tests/openpgp/ann.asc");
    const ANN_BINARY: &[u8] = include_bytes!("../tests/openpgp/ann.pgp");
    const ANN_FPR: &str = "A807D86FF472B18E5BD506EAB95DF16974931AC3";
    const NOW: i64 = 1_797_000_000;

    fn ann_only(a: &str) -> bool {
        a == "ann@x.org"
    }

    #[test]
    fn keeps_only_the_accounts_user_ids() {
        for input in [ANN.as_bytes(), ANN_BINARY] {
            let c = check(input, ann_only, NOW).unwrap();
            assert_eq!(c.fingerprint, ANN_FPR);
            assert_eq!(c.user_ids, vec!["Ann Example <ann@x.org>"]);
            assert_eq!(c.addresses, vec!["ann@x.org"]);
            assert!(c.stripped);
            assert_eq!(c.algorithm, "Ed25519");
            // Its expiry was taken away later: the newest self-signature counts.
            assert_eq!(c.expires_at, None);
            // What is published parses again, still has the subkey, and
            // no longer mentions the other address.
            let again = check(&c.key, ann_only, NOW).unwrap();
            assert_eq!(again.fingerprint, ANN_FPR);
            assert_eq!(again.key, c.key);
            assert!(!again.stripped);
            assert!(!String::from_utf8_lossy(&c.key).contains("elsewhere"));
            // The subkey for encryption is kept.
            assert_eq!(c.subkeys, 1);
        }
        // Both addresses are the account's: nothing is left out.
        let c = check(ANN.as_bytes(), |_| true, NOW).unwrap();
        assert_eq!(c.addresses, vec!["ann@elsewhere.org", "ann@x.org"]);
        assert!(!c.stripped);
        let rsa = check(include_bytes!("../tests/openpgp/rsa.asc"), ann_only, NOW).unwrap();
        assert_eq!(rsa.algorithm, "RSA 3072");
        // ECDSA, with two signing subkeys that each sign back.
        let ec = check(include_bytes!("../tests/openpgp/p256.asc"), ann_only, NOW).unwrap();
        assert_eq!(ec.algorithm, "ECDSA P-256");
        assert_eq!(ec.subkeys, 2);
        assert!(!ec.stripped);
        assert_eq!(ec.expires_at, None);
        // Someone else's certification is left out, even with every user
        // ID kept.
        let certified = include_bytes!("../tests/openpgp/ann-certified.asc");
        let c = check(certified, |_| true, NOW).unwrap();
        assert!(c.stripped);
        let mallory = hex::decode("021B0C2D589B92674F137F084520F4C4AC153659").unwrap();
        let raw = pgpkey::dearmor(std::str::from_utf8(certified).unwrap()).unwrap();
        assert!(raw.windows(20).any(|w| w == mallory));
        assert!(!c.key.windows(20).any(|w| w == mallory));
    }

    #[test]
    fn refuses_keys_that_cant_be_published() {
        let refused = |input: &[u8]| check(input, ann_only, NOW).unwrap_err();
        let e = refused(include_bytes!("../tests/openpgp/mallory.asc"));
        assert!(e.contains("mallory@evil.org"), "{e}");
        assert!(refused(include_bytes!("../tests/openpgp/old.asc")).contains("expired"));
        assert!(refused(include_bytes!("../tests/openpgp/gone.asc")).contains("revoked"));
        assert!(refused(b"hello").contains("isn't an OpenPGP public key"));
        assert!(
            refused(b"-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n")
                .contains("isn't")
        );
        assert!(
            refused(b"-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nxx\n-----END PGP PRIVATE KEY BLOCK-----\n")
                .contains("private key")
        );
        assert!(refused(&[0x94, 1, 4]).contains("private key"));
        assert!(refused(&vec![b'a'; MAX_OPENPGP_KEY + 1]).contains("too big"));
        let two = format!("{ANN}\n{}", include_str!("../tests/openpgp/mallory.asc"));
        assert!(refused(two.as_bytes()).contains("several"));
    }
}
