//! Single sign-on against a mock OpenID Connect provider: a local HTTP
//! server with discovery, keys and a token endpoint, signing ID tokens
//! with test keys.

use aws_lc_rs::{
    rand::SystemRandom,
    rsa::{KeyPair, KeySize},
    signature::{self, KeyPair as _, RsaPublicKeyComponents},
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use rexmail_config::OidcConfig;
use rexmail_store::{LoginSearch, LoginVia, Store};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
    time::Duration,
};

const CLIENT: &str = "rexmail-panel";
const SECRET: &str = "s3cret:with/odd chars";

/// What the mock provider knows.
struct Idp {
    issuer: String,
    /// The keys it publishes.
    jwks: Value,
    /// Codes it gave out: the ID token and the PKCE challenge.
    codes: HashMap<String, (String, String)>,
    jwks_fetches: u32,
}

type Shared = Arc<Mutex<Idp>>;

async fn discovery(State(idp): State<Shared>) -> Json<Value> {
    let i = idp.lock().unwrap().issuer.clone();
    Json(json!({
        "issuer": i,
        "authorization_endpoint": format!("{i}/authorize"),
        "token_endpoint": format!("{i}/token"),
        "jwks_uri": format!("{i}/jwks"),
        "token_endpoint_auth_methods_supported": ["client_secret_basic"],
    }))
}

async fn jwks(State(idp): State<Shared>) -> Json<Value> {
    let mut i = idp.lock().unwrap();
    i.jwks_fetches += 1;
    Json(i.jwks.clone())
}

/// The token endpoint checks the client's secret and the PKCE verifier,
/// as a real provider does.
async fn token(
    State(idp): State<Shared>,
    headers: HeaderMap,
    body: String,
) -> (StatusCode, Json<Value>) {
    let form: HashMap<String, String> = url::form_urlencoded::parse(body.as_bytes())
        .into_owned()
        .collect();
    let enc = |s: &str| url::form_urlencoded::byte_serialize(s.as_bytes()).collect::<String>();
    let want = format!(
        "Basic {}",
        base64::engine::general_purpose::STANDARD.encode(format!(
            "{}:{}",
            enc(CLIENT),
            enc(SECRET)
        ))
    );
    let bad = |e: &str| (StatusCode::BAD_REQUEST, Json(json!({ "error": e })));
    if headers.get("authorization").and_then(|v| v.to_str().ok()) != Some(want.as_str()) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid_client" })),
        );
    }
    if form.get("grant_type").map(String::as_str) != Some("authorization_code") {
        return bad("unsupported_grant_type");
    }
    let code = form.get("code").cloned().unwrap_or_default();
    let Some((id_token, challenge)) = idp.lock().unwrap().codes.remove(&code) else {
        return bad("invalid_grant");
    };
    let verifier = form.get("code_verifier").cloned().unwrap_or_default();
    if URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != challenge {
        return bad("invalid_grant");
    }
    (
        StatusCode::OK,
        Json(json!({ "id_token": id_token, "access_token": "at", "token_type": "Bearer" })),
    )
}

struct Key {
    pair: KeyPair,
    kid: String,
}

impl Key {
    fn new(kid: &str) -> Key {
        Key {
            pair: KeyPair::generate(KeySize::Rsa2048).unwrap(),
            kid: kid.into(),
        }
    }

    fn jwk(&self) -> Value {
        let c: RsaPublicKeyComponents<Vec<u8>> = self.pair.public_key().into();
        json!({ "kty": "RSA", "kid": self.kid, "use": "sig", "alg": "RS256",
                "n": URL_SAFE_NO_PAD.encode(c.n), "e": URL_SAFE_NO_PAD.encode(c.e) })
    }

    /// An ID token signed by this key, named as `kid`.
    fn sign(&self, kid: &str, claims: &Value) -> String {
        let h =
            URL_SAFE_NO_PAD.encode(json!({ "alg": "RS256", "kid": kid, "typ": "JWT" }).to_string());
        let p = URL_SAFE_NO_PAD.encode(claims.to_string());
        let input = format!("{h}.{p}");
        let mut sig = vec![0; self.pair.public_modulus_len()];
        self.pair
            .sign(
                &signature::RSA_PKCS1_SHA256,
                &SystemRandom::new(),
                input.as_bytes(),
                &mut sig,
            )
            .unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig))
    }
}

struct Setup {
    url: String,
    store: Store,
    idp: Shared,
    key: Key,
    _dir: tempfile::TempDir,
}

async fn start_with(f: impl FnOnce(&mut OidcConfig)) -> Setup {
    // The provider.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let issuer = format!("http://{}", l.local_addr().unwrap());
    let key = Key::new("k1");
    let idp = Arc::new(Mutex::new(Idp {
        issuer: issuer.clone(),
        jwks: json!({ "keys": [key.jwk()] }),
        codes: HashMap::new(),
        jwks_fetches: 0,
    }));
    let app = Router::new()
        .route("/.well-known/openid-configuration", get(discovery))
        .route("/jwks", get(jwks))
        .route("/token", post(token))
        .with_state(idp.clone());
    tokio::spawn(async move { axum::serve(l, app).await });

    // The panel.
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    store.add_domain("x.org").unwrap();
    for a in ["ann@x.org", "off@x.org"] {
        store
            .create_account(a, &rexmail_auth::hash_password("a password 123").unwrap())
            .unwrap();
    }
    let off = store.account_by_address("off@x.org").unwrap().unwrap();
    store.set_disabled(off.id, true).unwrap();
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        50,
        Duration::from_secs(60),
    ));
    let live = rexmail_tls::LiveCert::new(rexmail_tls::self_signed_key("mail.x.org").unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let mut ctx = rexmail_web::WebContext::new(store.clone(), auth, "mail.x.org", &url);
    let mut config = OidcConfig {
        issuer,
        client_id: CLIENT.into(),
        client_secret_file: None,
        button_label: "Example ID".into(),
        scopes: "openid email profile".into(),
        allowed_domains: Vec::new(),
        email_claim: "email".into(),
        require_verified_email: true,
        // The mock runs on this machine over plain HTTP.
        allow_private_issuer: true,
        auto_create: false,
        require_local_2fa: false,
    };
    f(&mut config);
    config.validate().unwrap();
    ctx.oidc = Some(Arc::new(rexmail_web::oidc::Oidc::new(
        config,
        Some(SECRET.into()),
    )));
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    Setup {
        url,
        store,
        idp,
        key,
        _dir: dir,
    }
}

async fn start() -> Setup {
    start_with(|_| {}).await
}

fn browser() -> reqwest::Client {
    reqwest::Client::builder()
        .danger_accept_invalid_certs(true)
        .cookie_store(true)
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .build()
        .unwrap()
}

/// A sign-in started in a browser, as the provider sees it.
struct Started {
    state: String,
    nonce: String,
    challenge: String,
}

async fn begin(c: &reqwest::Client, s: &Setup) -> Started {
    let res = c
        .get(format!("{}/api/auth/sso/start", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 303);
    let to = res.headers()["location"].to_str().unwrap().to_owned();
    let issuer = s.idp.lock().unwrap().issuer.clone();
    assert!(to.starts_with(&format!("{issuer}/authorize?")), "{to}");
    let u = url::Url::parse(&to).unwrap();
    let q: HashMap<String, String> = u.query_pairs().into_owned().collect();
    assert_eq!(q["response_type"], "code");
    assert_eq!(q["client_id"], CLIENT);
    assert_eq!(q["scope"], "openid email profile");
    assert_eq!(q["code_challenge_method"], "S256");
    assert_eq!(
        q["redirect_uri"],
        format!("{}/api/auth/sso/callback", s.url)
    );
    Started {
        state: q["state"].clone(),
        nonce: q["nonce"].clone(),
        challenge: q["code_challenge"].clone(),
    }
}

fn claims(s: &Setup, nonce: &str, email: &str) -> Value {
    let now = rexmail_store::now();
    json!({
        "iss": s.idp.lock().unwrap().issuer,
        "sub": "user-1",
        "aud": CLIENT,
        "exp": now + 300,
        "iat": now,
        "nonce": nonce,
        "email": email,
        "email_verified": true,
    })
}

/// The provider sends the browser back with a code for `id_token`.
/// Returns where the panel sends the browser next.
async fn back(c: &reqwest::Client, s: &Setup, st: &Started, id_token: String) -> String {
    let code = format!("code-{}", st.state);
    s.idp
        .lock()
        .unwrap()
        .codes
        .insert(code.clone(), (id_token, st.challenge.clone()));
    callback(c, s, &code, &st.state).await
}

fn callback_url(s: &Setup, code: &str, state: &str) -> String {
    let mut u = url::Url::parse(&format!("{}/api/auth/sso/callback", s.url)).unwrap();
    u.query_pairs_mut()
        .append_pair("code", code)
        .append_pair("state", state);
    u.into()
}

async fn callback(c: &reqwest::Client, s: &Setup, code: &str, state: &str) -> String {
    let res = c.get(callback_url(s, code, state)).send().await.unwrap();
    assert_eq!(res.status(), 303);
    res.headers()["location"].to_str().unwrap().to_owned()
}

async fn me(c: &reqwest::Client, s: &Setup) -> (u16, Value) {
    let res = c.get(format!("{}/api/me", s.url)).send().await.unwrap();
    let status = res.status().as_u16();
    (status, res.json().await.unwrap_or(Value::Null))
}

/// One sign-in with the claims `change` makes; returns where it ended.
async fn sign_in(s: &Setup, change: impl FnOnce(&mut Value)) -> (reqwest::Client, String) {
    let c = browser();
    let st = begin(&c, s).await;
    let mut cl = claims(s, &st.nonce, "ann@x.org");
    change(&mut cl);
    let token = s.key.sign(&s.key.kid, &cl);
    let to = back(&c, s, &st, token).await;
    (c, to)
}

fn sso_logins(s: &Setup, ok: bool) -> Vec<String> {
    s.store
        .logins(&LoginSearch {
            via: Some(LoginVia::Sso),
            ok: Some(ok),
            ..Default::default()
        })
        .unwrap()
        .into_iter()
        .map(|l| format!("{} {}", l.address, l.detail))
        .collect()
}

#[tokio::test]
async fn the_login_page_learns_whether_sso_is_on() {
    let s = start().await;
    let v: Value = browser()
        .get(format!("{}/api/auth/sso", s.url))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v, json!({ "enabled": true, "label": "Example ID" }));
}

#[tokio::test]
async fn a_good_sign_in_makes_a_session() {
    let s = start().await;
    let (c, to) = sign_in(&s, |_| {}).await;
    assert_eq!(to, "/");
    let (status, v) = me(&c, &s).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["address"], "ann@x.org");
    assert_eq!(sso_logins(&s, true), vec!["ann@x.org single sign-on"]);
    let audit = s.store.audit_log(10).unwrap();
    assert!(
        audit
            .iter()
            .any(|a| a.action == "login" && a.detail == "single sign-on" && a.actor == "ann@x.org")
    );
    // Logging out works as for any session.
    let res = c
        .post(format!("{}/api/auth/logout", s.url))
        .header("x-rexmail", "1")
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(me(&c, &s).await.0, 401);
}

#[tokio::test]
async fn the_session_cookie_has_the_usual_flags() {
    let s = start().await;
    let c = browser();
    let st = begin(&c, &s).await;
    let token = s.key.sign("k1", &claims(&s, &st.nonce, "ann@x.org"));
    let code = "c1";
    s.idp
        .lock()
        .unwrap()
        .codes
        .insert(code.into(), (token, st.challenge.clone()));
    let res = c
        .get(callback_url(&s, code, &st.state))
        .send()
        .await
        .unwrap();
    let cookies: Vec<String> = res
        .headers()
        .get_all("set-cookie")
        .iter()
        .map(|v| v.to_str().unwrap().to_owned())
        .collect();
    let session = cookies
        .iter()
        .find(|c| c.starts_with("__Host-rexmail="))
        .expect("a session cookie");
    for flag in ["Path=/", "Secure", "HttpOnly", "SameSite=Strict"] {
        assert!(session.contains(flag), "{session}");
    }
    // The cookie that tied the sign-in to the browser is cleared.
    assert!(
        cookies
            .iter()
            .any(|c| c.starts_with("__Host-rexmail-sso=;") && c.contains("Max-Age=0"))
    );
}

/// Makes the ID token for one sign-in.
type MakeToken<'a> = Box<dyn FnOnce(&Setup, &Started) -> String + 'a>;

/// Each way a token or account can be wrong ends at the login page with
/// an error and no session.
#[tokio::test]
async fn bad_tokens_and_accounts_are_refused() {
    let s = start().await;
    let other = Key::new("k1");
    let cases: Vec<(&str, MakeToken)> = vec![
        (
            "token",
            Box::new(|s, st| other.sign("k1", &claims(s, &st.nonce, "ann@x.org"))),
        ),
        (
            "token",
            Box::new(|s, st| {
                let mut c = claims(s, &st.nonce, "ann@x.org");
                c["aud"] = json!("someone-else");
                s.key.sign("k1", &c)
            }),
        ),
        (
            "token",
            Box::new(|s, _| s.key.sign("k1", &claims(s, "another nonce", "ann@x.org"))),
        ),
        (
            "token",
            Box::new(|s, st| {
                let mut c = claims(s, &st.nonce, "ann@x.org");
                c["exp"] = json!(rexmail_store::now() - 600);
                c["iat"] = json!(rexmail_store::now() - 900);
                s.key.sign("k1", &c)
            }),
        ),
        (
            "token",
            Box::new(|s, st| {
                let mut c = claims(s, &st.nonce, "ann@x.org");
                c["iss"] = json!("https://evil.example");
                s.key.sign("k1", &c)
            }),
        ),
        (
            "no-account",
            Box::new(|s, st| s.key.sign("k1", &claims(s, &st.nonce, "nobody@x.org"))),
        ),
        (
            "disabled",
            Box::new(|s, st| s.key.sign("k1", &claims(s, &st.nonce, "off@x.org"))),
        ),
        (
            "unverified",
            Box::new(|s, st| {
                let mut c = claims(s, &st.nonce, "ann@x.org");
                c["email_verified"] = json!(false);
                s.key.sign("k1", &c)
            }),
        ),
        (
            "no-email",
            Box::new(|s, st| {
                let mut c = claims(s, &st.nonce, "ann@x.org");
                c.as_object_mut().unwrap().remove("email");
                s.key.sign("k1", &c)
            }),
        ),
    ];
    let n = cases.len();
    for (want, make) in cases {
        let c = browser();
        let st = begin(&c, &s).await;
        let token = make(&s, &st);
        let to = back(&c, &s, &st, token).await;
        assert_eq!(to, format!("/login#sso-error={want}"));
        assert_eq!(me(&c, &s).await.0, 401, "{want}");
    }
    let failed = sso_logins(&s, false);
    assert_eq!(failed.len(), n, "{failed:?}");
    assert!(
        failed.iter().any(|f| f.starts_with("off@x.org ")),
        "{failed:?}"
    );
    assert!(sso_logins(&s, true).is_empty());
}

#[tokio::test]
async fn a_state_works_once_and_only_in_its_browser() {
    let s = start().await;
    let c = browser();
    let st = begin(&c, &s).await;
    let token = s.key.sign("k1", &claims(&s, &st.nonce, "ann@x.org"));
    // Another browser can't finish this sign-in: it lacks the cookie.
    let thief = browser();
    s.idp
        .lock()
        .unwrap()
        .codes
        .insert("stolen".into(), (token.clone(), st.challenge.clone()));
    assert_eq!(
        callback(&thief, &s, "stolen", &st.state).await,
        "/login#sso-error=expired"
    );
    assert_eq!(me(&thief, &s).await.0, 401);
    // That used the state up, so the real browser starts again.
    assert_eq!(
        callback(&c, &s, "stolen", &st.state).await,
        "/login#sso-error=expired"
    );

    let st = begin(&c, &s).await;
    let token = s.key.sign("k1", &claims(&s, &st.nonce, "ann@x.org"));
    assert_eq!(back(&c, &s, &st, token.clone()).await, "/");
    // Played again, the same state is refused.
    let replay = browser();
    let _ = begin(&replay, &s).await;
    assert_eq!(
        back(&replay, &s, &st, token).await,
        "/login#sso-error=expired"
    );
    // An unknown state too.
    assert_eq!(
        callback(&c, &s, "x", "made-up").await,
        "/login#sso-error=expired"
    );
}

#[tokio::test]
async fn new_keys_are_fetched_for_an_unknown_key_id() {
    let s = start().await;
    assert_eq!(sign_in(&s, |_| {}).await.1, "/");
    assert_eq!(s.idp.lock().unwrap().jwks_fetches, 1);
    // The provider rotates its key; the panel still has the old one.
    let new = Key::new("k2");
    s.idp.lock().unwrap().jwks = json!({ "keys": [new.jwk()] });
    let c = browser();
    let st = begin(&c, &s).await;
    let token = new.sign("k2", &claims(&s, &st.nonce, "ann@x.org"));
    assert_eq!(back(&c, &s, &st, token).await, "/");
    assert_eq!(s.idp.lock().unwrap().jwks_fetches, 2);
    // A key id nobody has doesn't make it fetch again and again.
    let c = browser();
    let st = begin(&c, &s).await;
    let token = new.sign("k9", &claims(&s, &st.nonce, "ann@x.org"));
    assert_eq!(back(&c, &s, &st, token).await, "/login#sso-error=token");
    assert_eq!(s.idp.lock().unwrap().jwks_fetches, 2);
}

#[tokio::test]
async fn allowed_domains_limit_who_signs_in() {
    let s = start_with(|c| c.allowed_domains = vec!["y.org".into()]).await;
    assert_eq!(sign_in(&s, |_| {}).await.1, "/login#sso-error=domain");
}

#[tokio::test]
async fn unverified_addresses_may_be_allowed() {
    let s = start_with(|c| c.require_verified_email = false).await;
    let (_, to) = sign_in(&s, |c| {
        c.as_object_mut().unwrap().remove("email_verified");
    })
    .await;
    assert_eq!(to, "/");
}

#[tokio::test]
async fn auto_create_makes_accounts_in_allowed_domains() {
    let s = start_with(|c| {
        c.auto_create = true;
        c.allowed_domains = vec!["x.org".into()];
    })
    .await;
    let (c, to) = sign_in(&s, |c| c["email"] = json!("New.Person@x.org")).await;
    assert_eq!(to, "/");
    let (status, v) = me(&c, &s).await;
    assert_eq!(status, 200);
    assert_eq!(v["address"], "new.person@x.org");
    assert_eq!(v["role"], "user");
    // Never for a domain this server doesn't have.
    let s = start_with(|c| {
        c.auto_create = true;
        c.allowed_domains = vec!["elsewhere.org".into()];
    })
    .await;
    assert_eq!(
        sign_in(&s, |c| c["email"] = json!("a@elsewhere.org"))
            .await
            .1,
        "/login#sso-error=no-account"
    );
}

#[tokio::test]
async fn local_second_factor_on_top_when_asked() {
    let s = start_with(|c| c.require_local_2fa = true).await;
    // Without an authenticator app or passkey, single sign-on is refused.
    assert_eq!(sign_in(&s, |_| {}).await.1, "/login#sso-error=needs-2fa");
    let ann = s.store.account_by_address("ann@x.org").unwrap().unwrap();
    let secret = b"12345678901234567890";
    s.store.set_totp_secret(ann.id, Some(secret)).unwrap();
    let (c, to) = sign_in(&s, |_| {}).await;
    let ticket = to
        .strip_prefix("/login#sso-ticket=")
        .and_then(|t| t.split('&').next())
        .unwrap_or_else(|| panic!("{to}"))
        .to_owned();
    assert!(to.ends_with("&totp=1&passkey=0"), "{to}");
    // No session yet.
    assert_eq!(me(&c, &s).await.0, 401);
    let res = c
        .post(format!("{}/api/auth/totp", s.url))
        .header("x-rexmail", "1")
        .json(&json!({ "ticket": ticket, "code": "000000" }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 401);
    let code = totp_rs::Builder::new()
        .with_algorithm(totp_rs::Algorithm::SHA1)
        .with_digits(6)
        .with_step_duration(30)
        .with_secret(secret.to_vec())
        .build_noncompliant()
        .generate(rexmail_store::now() as u64)
        .to_string();
    let res = c
        .post(format!("{}/api/auth/totp", s.url))
        .header("x-rexmail", "1")
        .json(&json!({ "ticket": ticket, "code": code }))
        .send()
        .await
        .unwrap();
    assert_eq!(res.status(), 200);
    assert_eq!(me(&c, &s).await.0, 200);
    let ok = sso_logins(&s, true);
    assert_eq!(ok, vec!["ann@x.org single sign-on and authenticator app"]);
}

#[tokio::test]
async fn sso_is_off_unless_set_up() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(dir.path()).unwrap();
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        20,
        Duration::from_secs(60),
    ));
    let live = rexmail_tls::LiveCert::new(rexmail_tls::self_signed_key("mail.x.org").unwrap());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "https://127.0.0.1:{}",
        listener.local_addr().unwrap().port()
    );
    let ctx = rexmail_web::WebContext::new(store, auth, "mail.x.org", &url);
    let app = rexmail_web::router(Arc::new(ctx));
    let tls = rexmail_web::https_config(rexmail_acme::HttpsCerts {
        live,
        challenges: None,
    })
    .unwrap();
    tokio::spawn(rexmail_web::serve_https(listener, tls, app));
    let c = browser();
    let v: Value = c
        .get(format!("{url}/api/auth/sso"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(v, json!({ "enabled": false }));
    let res = c
        .get(format!("{url}/api/auth/sso/start"))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["location"], "/login#sso-error=off");
}

#[tokio::test]
async fn a_private_issuer_needs_the_admins_say_so() {
    let s = start_with(|c| {
        c.issuer = format!("https://{}", c.issuer.trim_start_matches("http://"));
        c.allow_private_issuer = false;
    })
    .await;
    let res = browser()
        .get(format!("{}/api/auth/sso/start", s.url))
        .send()
        .await
        .unwrap();
    assert_eq!(res.headers()["location"], "/login#sso-error=provider");
    assert_eq!(s.idp.lock().unwrap().jwks_fetches, 0);
}
