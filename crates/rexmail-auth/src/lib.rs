//! Password hashing and brute-force protection.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use rexmail_store::LoginVia;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("could not hash password: {0}")]
    Hash(String),
    #[error("password must be at least {MIN_PASSWORD_LEN} characters")]
    TooShort,
    #[error("no randomness available: {0}")]
    Random(String),
}

pub const MIN_PASSWORD_LEN: usize = 10;

/// Hashes a password with Argon2id and a random salt (PHC string format).
pub fn hash_password(password: &str) -> Result<String, AuthError> {
    if password.chars().count() < MIN_PASSWORD_LEN {
        return Err(AuthError::TooShort);
    }
    Argon2::default()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Hash(e.to_string()))
}

/// Checks a password against a stored PHC hash.
/// A new random password: 24 characters from a 59-letter alphabet without
/// look-alikes (no 0/O, 1/l/I), about 141 bits of randomness.
pub fn generate_password() -> Result<String, AuthError> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_";
    // Rejection sampling keeps every letter equally likely.
    let limit = 256 - (256 % ALPHABET.len());
    let mut out = String::with_capacity(24);
    while out.len() < 24 {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| AuthError::Random(e.to_string()))?;
        for x in b {
            if (x as usize) < limit && out.len() < 24 {
                out.push(ALPHABET[x as usize % ALPHABET.len()] as char);
            }
        }
    }
    Ok(out)
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    match PasswordHash::new(hash) {
        Ok(parsed) => Argon2::default()
            .verify_password(password.as_bytes(), &parsed)
            .is_ok(),
        Err(_) => false,
    }
}

/// Spends the same time as a real check, for logins to accounts that do not
/// exist, so response time does not reveal which addresses are real.
pub fn verify_dummy(password: &str) {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let hash = DUMMY.get_or_init(|| hash_password("rexmail-dummy-password").expect("dummy hash"));
    let _ = verify_password(password, hash);
}

/// Counts failed logins per IP address and blocks addresses that fail too
/// often, for a while. Shared by SMTP, IMAP and the web panel.
pub struct RateLimiter {
    max_failures: u32,
    window: Duration,
    state: Mutex<HashMap<IpAddr, Entry>>,
}

struct Entry {
    failures: u32,
    first: Instant,
    blocked_until: Option<Instant>,
}

impl RateLimiter {
    pub fn new(max_failures: u32, block_for: Duration) -> Self {
        Self {
            max_failures: max_failures.max(1),
            window: block_for,
            state: Mutex::new(HashMap::new()),
        }
    }

    /// The key failures count under: the address itself for IPv4, and its
    /// /64 network for IPv6, where one machine can use any of 2^64
    /// addresses.
    fn key(ip: IpAddr) -> IpAddr {
        match ip {
            IpAddr::V4(_) => ip,
            IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
                Some(v4) => IpAddr::V4(v4),
                None => {
                    let s = v6.segments();
                    IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
                }
            },
        }
    }

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Entry>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// True when this IP address may try to log in now.
    pub fn allowed(&self, ip: IpAddr) -> bool {
        let ip = Self::key(ip);
        let now = Instant::now();
        let mut map = self.map();
        match map.get(&ip) {
            Some(e) => match e.blocked_until {
                Some(until) if until > now => false,
                Some(_) => {
                    map.remove(&ip);
                    true
                }
                None => true,
            },
            None => true,
        }
    }

    /// Counts a failure. True when it is the one that gets `ip` blocked.
    pub fn record_failure(&self, ip: IpAddr) -> bool {
        let ip = Self::key(ip);
        let now = Instant::now();
        let mut map = self.map();
        if map.len() > 100_000 {
            // Keep memory bounded under a wide attack: drop expired entries.
            map.retain(|_, e| {
                e.blocked_until.is_some_and(|u| u > now) || now - e.first < self.window
            });
        }
        let e = map.entry(ip).or_insert(Entry {
            failures: 0,
            first: now,
            blocked_until: None,
        });
        if now - e.first > self.window {
            e.failures = 0;
            e.first = now;
        }
        e.failures += 1;
        let blocked = e.failures >= self.max_failures;
        if blocked {
            e.blocked_until = Some(now + self.window);
        }
        blocked
    }

    /// A good login doesn't wipe earlier failures: someone with an account
    /// of their own could otherwise guess at other accounts forever,
    /// logging in to their own between guesses. Failures still age out.
    pub fn record_success(&self, _ip: IpAddr) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generated_passwords_are_long_and_different() {
        let a = super::generate_password().unwrap();
        let b = super::generate_password().unwrap();
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
        assert!(a.len() >= super::MIN_PASSWORD_LEN);
    }

    #[test]
    fn hash_and_verify() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(h.starts_with("$argon2id$"));
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong password!!", &h));
        assert!(!verify_password("x", "not a hash"));
        assert!(matches!(hash_password("short"), Err(AuthError::TooShort)));
    }

    #[test]
    fn limiter_blocks_after_failures() {
        let l = RateLimiter::new(3, Duration::from_secs(60));
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let other: IpAddr = "192.0.2.2".parse().unwrap();
        let mut blocked = false;
        for _ in 0..3 {
            assert!(!blocked && l.allowed(ip));
            blocked = l.record_failure(ip);
        }
        assert!(blocked, "the last failure blocks the address");
        assert!(!l.allowed(ip));
        assert!(l.allowed(other));
        // A good login elsewhere doesn't lift the block.
        l.record_success(ip);
        assert!(!l.allowed(ip));
    }

    #[test]
    fn ipv6_counts_per_network() {
        let l = RateLimiter::new(2, Duration::from_secs(60));
        let a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let b: IpAddr = "2001:db8:1:2:ffff::9".parse().unwrap();
        let elsewhere: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        l.record_failure(a);
        assert!(l.record_failure(b));
        assert!(!l.allowed(a));
        assert!(l.allowed(elsewhere));
        let mapped: IpAddr = "::ffff:192.0.2.7".parse().unwrap();
        l.record_failure(mapped);
        assert!(l.record_failure("192.0.2.7".parse().unwrap()));
    }
}

/// Decodes a SASL PLAIN response (RFC 4616): `authzid NUL authcid NUL passwd`,
/// base64 encoded. Returns `(user, password)`. A non-empty authzid that
/// differs from the user is refused: rexmail has no "log in as someone else".
pub fn decode_sasl_plain(b64: &[u8]) -> Option<(String, String)> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let raw = STANDARD.decode(trim_ascii(b64)).ok()?;
    let mut parts = raw.split(|&b| b == 0);
    let authz = parts.next()?;
    let user = std::str::from_utf8(parts.next()?).ok()?;
    let pass = std::str::from_utf8(parts.next()?).ok()?;
    if parts.next().is_some() || user.is_empty() {
        return None;
    }
    if !authz.is_empty() && authz != user.as_bytes() {
        return None;
    }
    Some((user.to_owned(), pass.to_owned()))
}

/// Decodes one base64 line (used by AUTH LOGIN).
pub fn decode_b64_line(b64: &[u8]) -> Option<String> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    String::from_utf8(STANDARD.decode(trim_ascii(b64)).ok()?).ok()
}

fn trim_ascii(b: &[u8]) -> &[u8] {
    let start = b
        .iter()
        .position(|c| !c.is_ascii_whitespace())
        .unwrap_or(b.len());
    let end = b
        .iter()
        .rposition(|c| !c.is_ascii_whitespace())
        .map_or(start, |e| e + 1);
    &b[start..end]
}

/// The result of a login attempt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoginResult {
    Ok(rexmail_store::Account),
    BadCredentials,
    /// The account password was right, but the account has a second factor
    /// on, so mail apps must use an app password.
    NeedsAppPassword,
    /// Too many failures from this IP address; try again later.
    Blocked,
}

/// Checks logins for every protocol in one place: rate limits per IP,
/// constant-ish timing for unknown users, and Argon2 work kept off the async
/// threads.
pub struct Authenticator {
    store: rexmail_store::Store,
    limiter: RateLimiter,
}

impl Authenticator {
    pub fn new(store: rexmail_store::Store, max_failures: u32, block_for: Duration) -> Self {
        Self {
            store,
            limiter: RateLimiter::new(max_failures, block_for),
        }
    }

    pub fn is_blocked(&self, ip: IpAddr) -> bool {
        !self.limiter.allowed(ip)
    }

    /// Counts a failed check that isn't a password, like a wrong
    /// authenticator code, toward the same per-IP limit.
    pub fn note_failure(&self, ip: IpAddr) {
        self.limiter.record_failure(ip);
    }

    /// Counts a failed panel sign-in toward the per-IP limit and writes it
    /// to the log. `user` may be empty when nobody knows who it was.
    pub fn panel_failure(&self, ip: IpAddr, user: &str, why: &str) {
        self.failure_via(ip, LoginVia::Panel, user, why);
    }

    /// `panel_failure` for a sign-in that came another way, like single
    /// sign-on.
    pub fn failure_via(&self, ip: IpAddr, via: LoginVia, user: &str, why: &str) {
        let why = self.count_failure(ip, why);
        self.store
            .log_login(via, user, false, &why, &ip.to_string());
    }

    /// Counts a failure and returns what to write in the log about it.
    fn count_failure(&self, ip: IpAddr, why: &str) -> String {
        if self.limiter.record_failure(ip) {
            format!("{why}; the address is blocked for now")
        } else {
            why.to_owned()
        }
    }

    /// Writes a checked login to the log.
    async fn log(&self, ip: IpAddr, via: LoginVia, user: &str, ok: bool, detail: String) {
        let user = user.to_owned();
        self.store
            .run(move |s| s.log_login(via, &user, ok, &detail, &ip.to_string()))
            .await;
    }

    /// Why a login found no account it may use.
    fn no_account(store: &rexmail_store::Store, user: &str) -> &'static str {
        match store.account_by_address(user) {
            Ok(Some(_)) => "the account is turned off",
            Ok(None) => "no such account",
            Err(_) => "the accounts can't be read",
        }
    }

    /// The store logins are checked against.
    pub fn store(&self) -> &rexmail_store::Store {
        &self.store
    }

    /// Checks the account password alone, for the web panel, which asks
    /// for its own second factor afterwards and logs the sign-in once it is
    /// complete. App passwords don't work here.
    pub async fn login_panel(&self, ip: IpAddr, user: &str, password: &str) -> LoginResult {
        if !self.limiter.allowed(ip) {
            rexmail_metrics::LOGINS.inc([LoginVia::Panel.as_str(), "blocked"]);
            return LoginResult::Blocked;
        }
        let typed = user;
        let user = user.to_owned();
        let password = password.to_owned();
        let store = self.store.clone();
        let (result, why) = tokio::task::spawn_blocking(move || match store.login_account(&user) {
            Ok(Some(acc)) if verify_password(&password, &acc.password_hash) => {
                (LoginResult::Ok(acc), "")
            }
            Ok(Some(_)) => (LoginResult::BadCredentials, "wrong password"),
            _ => {
                verify_dummy(&password);
                (LoginResult::BadCredentials, Self::no_account(&store, &user))
            }
        })
        .await
        .unwrap_or((LoginResult::BadCredentials, "the check failed"));
        if result == LoginResult::BadCredentials {
            let why = self.count_failure(ip, why);
            self.log(ip, LoginVia::Panel, typed, false, why).await;
        }
        result
    }

    /// Checks a mail app's login for `protocol`. App passwords are tried
    /// first; the account password works only while the account has no
    /// second factor.
    pub async fn login(
        &self,
        ip: IpAddr,
        user: &str,
        password: &str,
        protocol: rexmail_store::Protocol,
    ) -> LoginResult {
        let via = LoginVia::App(protocol);
        if !self.limiter.allowed(ip) {
            rexmail_metrics::LOGINS.inc([via.as_str(), "blocked"]);
            return LoginResult::Blocked;
        }
        let typed = user;
        let user = user.to_owned();
        let password = password.to_owned();
        let store = self.store.clone();
        let ip_text = ip.to_string();
        let (result, how) = tokio::task::spawn_blocking(move || {
            let acc = match store.login_account(&user) {
                Ok(Some(acc)) => acc,
                _ => {
                    verify_dummy(&password);
                    return (LoginResult::BadCredentials, Self::no_account(&store, &user));
                }
            };
            if let Ok(Some(_)) = store.use_app_password(acc.id, &password, protocol, &ip_text) {
                return (LoginResult::Ok(acc), "app password");
            }
            if !verify_password(&password, &acc.password_hash) {
                return (LoginResult::BadCredentials, "wrong password");
            }
            match store.has_second_factor(acc.id) {
                Ok(false) => (LoginResult::Ok(acc), "password"),
                Ok(true) => (
                    LoginResult::NeedsAppPassword,
                    "right password, but this account needs an app password",
                ),
                Err(_) => (LoginResult::BadCredentials, "the account can't be read"),
            }
        })
        .await
        .unwrap_or((LoginResult::BadCredentials, "the check failed"));
        let detail = match result {
            LoginResult::BadCredentials => self.count_failure(ip, how),
            _ => how.to_owned(),
        };
        let ok = matches!(result, LoginResult::Ok(_));
        self.log(ip, via, typed, ok, detail).await;
        result
    }
}

#[cfg(test)]
mod sasl_tests {
    use super::*;
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    #[test]
    fn plain() {
        let b = STANDARD.encode(b"\0alice@example.com\0secret password");
        assert_eq!(
            decode_sasl_plain(b.as_bytes()),
            Some(("alice@example.com".into(), "secret password".into()))
        );
        let other = STANDARD.encode(b"bob@example.com\0alice@example.com\0pw");
        assert_eq!(decode_sasl_plain(other.as_bytes()), None);
        assert_eq!(decode_sasl_plain(b"!!!"), None);
    }

    const P: rexmail_store::Protocol = rexmail_store::Protocol::Imap;

    #[tokio::test]
    async fn app_passwords_and_second_factor() {
        let dir = tempfile::tempdir().unwrap();
        let store = rexmail_store::Store::open(dir.path()).unwrap();
        store.add_domain("example.com").unwrap();
        let acc = store
            .create_account(
                "bob@example.com",
                &hash_password("account password").unwrap(),
            )
            .unwrap();
        store
            .add_app_password(acc.id, "Laptop", "aaaa bbbb cccc dddd", &[P])
            .unwrap();
        let auth = Authenticator::new(store.clone(), 10, Duration::from_secs(60));
        let ip: IpAddr = "192.0.2.10".parse().unwrap();
        let ok = |r: LoginResult| matches!(r, LoginResult::Ok(_));
        assert!(ok(auth
            .login(ip, "bob@example.com", "account password", P)
            .await));
        assert!(ok(auth
            .login(ip, "bob@example.com", "AAAA-BBBB-CCCC-DDDD", P)
            .await));
        assert_eq!(
            auth.login(
                ip,
                "bob@example.com",
                "aaaabbbbccccdddd",
                rexmail_store::Protocol::Smtp
            )
            .await,
            LoginResult::BadCredentials
        );
        store.set_totp_secret(acc.id, Some(b"0123456789")).unwrap();
        assert_eq!(
            auth.login(ip, "bob@example.com", "account password", P)
                .await,
            LoginResult::NeedsAppPassword
        );
        assert!(ok(auth
            .login(ip, "bob@example.com", "aaaabbbbccccdddd", P)
            .await));
        let log = store.logins(&Default::default()).unwrap();
        assert_eq!(log[0].detail, "app password");
        assert!(!log[1].ok && log[1].detail.contains("needs an app password"));
        assert_eq!(log[2].protocol, "smtp");
    }

    #[tokio::test]
    async fn the_panel_logs_failures_but_leaves_success_to_the_caller() {
        let dir = tempfile::tempdir().unwrap();
        let store = rexmail_store::Store::open(dir.path()).unwrap();
        store.add_domain("example.com").unwrap();
        let hash = hash_password("account password").unwrap();
        let acc = store.create_account("bob@example.com", &hash).unwrap();
        let auth = Authenticator::new(store.clone(), 10, Duration::from_secs(60));
        let ip: IpAddr = "192.0.2.11".parse().unwrap();
        let try_login = |pw: &'static str| auth.login_panel(ip, "bob@example.com", pw);
        assert!(matches!(
            try_login("account password").await,
            LoginResult::Ok(_)
        ));
        assert!(store.logins(&Default::default()).unwrap().is_empty());
        try_login("not the password").await;
        store.set_disabled(acc.id, true).unwrap();
        try_login("account password").await;
        auth.panel_failure(ip, "bob@example.com", "wrong authenticator code");
        let why: Vec<String> = store
            .logins(&Default::default())
            .unwrap()
            .into_iter()
            .map(|e| e.detail)
            .collect();
        assert_eq!(
            why,
            [
                "wrong authenticator code",
                "the account is turned off",
                "wrong password"
            ]
        );
    }

    #[tokio::test]
    async fn authenticator() {
        let dir = tempfile::tempdir().unwrap();
        let store = rexmail_store::Store::open(dir.path()).unwrap();
        store.add_domain("example.com").unwrap();
        store
            .create_account(
                "alice@example.com",
                &hash_password("correct horse battery").unwrap(),
            )
            .unwrap();
        let auth = Authenticator::new(store, 2, Duration::from_secs(60));
        let ip: IpAddr = "192.0.2.9".parse().unwrap();
        assert!(matches!(
            auth.login(ip, "alice@example.com", "correct horse battery", P)
                .await,
            LoginResult::Ok(_)
        ));
        assert_eq!(
            auth.login(ip, "alice@example.com", "nope nope nope", P)
                .await,
            LoginResult::BadCredentials
        );
        assert_eq!(
            auth.login(ip, "ghost@example.com", "nope nope nope", P)
                .await,
            LoginResult::BadCredentials
        );
        assert_eq!(
            auth.login(ip, "alice@example.com", "correct horse battery", P)
                .await,
            LoginResult::Blocked
        );
        // Newest first; the blocked try isn't written down.
        let log = auth.store().logins(&Default::default()).unwrap();
        let seen: Vec<(bool, &str, &str)> = log
            .iter()
            .map(|e| (e.ok, e.address.as_str(), e.detail.as_str()))
            .collect();
        assert_eq!(
            seen,
            [
                (
                    false,
                    "ghost@example.com",
                    "no such account; the address is blocked for now"
                ),
                (false, "alice@example.com", "wrong password"),
                (true, "alice@example.com", "password"),
            ]
        );
        assert!(
            log.iter()
                .all(|e| e.protocol == "imap" && e.ip == "192.0.2.9")
        );
    }
}

/// Caps how many connections one client holds open at once, so a single
/// machine can't take every slot of a listener. IPv6 clients count per
/// /64, like failed logins.
pub struct ConnLimiter {
    max: usize,
    open: std::sync::Arc<Mutex<HashMap<IpAddr, usize>>>,
}

/// One open connection; dropping it frees the slot.
pub struct ConnSlot {
    key: IpAddr,
    open: std::sync::Arc<Mutex<HashMap<IpAddr, usize>>>,
}

impl ConnLimiter {
    pub fn new(max_per_client: usize) -> Self {
        Self {
            max: max_per_client.max(1),
            open: Default::default(),
        }
    }

    /// A slot for `ip`, or `None` when it already holds the most allowed.
    pub fn acquire(&self, ip: IpAddr) -> Option<ConnSlot> {
        let key = RateLimiter::key(ip);
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        let n = open.entry(key).or_insert(0);
        if *n >= self.max {
            return None;
        }
        *n += 1;
        Some(ConnSlot {
            key,
            open: self.open.clone(),
        })
    }
}

impl Drop for ConnSlot {
    fn drop(&mut self) {
        let mut open = self.open.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = open.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                open.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod conn_tests {
    use super::*;

    #[test]
    fn one_client_gets_only_its_share() {
        let l = ConnLimiter::new(2);
        let a: IpAddr = "2001:db8::1".parse().unwrap();
        let b: IpAddr = "2001:db8::2".parse().unwrap();
        let s1 = l.acquire(a).unwrap();
        let _s2 = l.acquire(b).unwrap();
        assert!(l.acquire(a).is_none(), "same /64");
        assert!(l.acquire("192.0.2.1".parse().unwrap()).is_some());
        drop(s1);
        assert!(l.acquire(a).is_some());
    }
}
