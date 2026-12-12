//! Password hashing and brute-force protection.

use argon2::{
    Argon2,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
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

    fn map(&self) -> std::sync::MutexGuard<'_, HashMap<IpAddr, Entry>> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// True when this IP address may try to log in now.
    pub fn allowed(&self, ip: IpAddr) -> bool {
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

    pub fn record_failure(&self, ip: IpAddr) {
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
        if e.failures >= self.max_failures {
            e.blocked_until = Some(now + self.window);
        }
    }

    pub fn record_success(&self, ip: IpAddr) {
        self.map().remove(&ip);
    }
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
        for _ in 0..3 {
            assert!(l.allowed(ip));
            l.record_failure(ip);
        }
        assert!(!l.allowed(ip));
        assert!(l.allowed(other));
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

    /// The store logins are checked against.
    pub fn store(&self) -> &rexmail_store::Store {
        &self.store
    }

    /// Checks the account password alone, for the web panel, which asks
    /// for its own second factor afterwards. App passwords don't work here.
    pub async fn login_panel(&self, ip: IpAddr, user: &str, password: &str) -> LoginResult {
        if !self.limiter.allowed(ip) {
            return LoginResult::Blocked;
        }
        let user = user.to_owned();
        let password = password.to_owned();
        let store = self.store.clone();
        let result = tokio::task::spawn_blocking(move || match store.login_account(&user) {
            Ok(Some(acc)) if verify_password(&password, &acc.password_hash) => {
                LoginResult::Ok(acc)
            }
            Ok(Some(_)) => LoginResult::BadCredentials,
            _ => {
                verify_dummy(&password);
                LoginResult::BadCredentials
            }
        })
        .await
        .unwrap_or(LoginResult::BadCredentials);
        match result {
            LoginResult::BadCredentials => self.limiter.record_failure(ip),
            _ => self.limiter.record_success(ip),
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
        if !self.limiter.allowed(ip) {
            return LoginResult::Blocked;
        }
        let user = user.to_owned();
        let password = password.to_owned();
        let store = self.store.clone();
        let ip_text = ip.to_string();
        let result = tokio::task::spawn_blocking(move || {
            let acc = match store.login_account(&user) {
                Ok(Some(acc)) => acc,
                _ => {
                    verify_dummy(&password);
                    return LoginResult::BadCredentials;
                }
            };
            if let Ok(Some(_)) = store.use_app_password(acc.id, &password, protocol, &ip_text) {
                return LoginResult::Ok(acc);
            }
            if !verify_password(&password, &acc.password_hash) {
                return LoginResult::BadCredentials;
            }
            match store.has_second_factor(acc.id) {
                Ok(false) => LoginResult::Ok(acc),
                Ok(true) => LoginResult::NeedsAppPassword,
                Err(_) => LoginResult::BadCredentials,
            }
        })
        .await
        .unwrap_or(LoginResult::BadCredentials);
        match result {
            LoginResult::BadCredentials => self.limiter.record_failure(ip),
            _ => self.limiter.record_success(ip),
        }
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
    }
}
