//! Web Push: a short notification to each browser and phone a person
//! turned notifications on in, when new mail lands in their INBOX.
//!
//! - The body is encrypted for the browser with the `aes128gcm` content
//!   coding of RFC 8291 (ECDH on P-256 with a fresh key each time, HKDF
//!   and AES-128-GCM), so the push service can't read it.
//! - Each request carries a VAPID header (RFC 8292): a short-lived ES256
//!   JWT for the push service's origin, signed with the server's key,
//!   which browsers were told when they subscribed.
//! - Push services are reached under the webhooks' rules: https only,
//!   every address public and pinned, no redirects.
//!
//! The body only says who wrote, the subject and where the message is;
//! a person can ask for just "New mail" instead.

use crate::{Delivery, webhooks};
use aes_gcm::{Aes128Gcm, KeyInit, aead::Aead};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use hmac::{Hmac, Mac};
use mail_parser::MessageParser;
use p256::{
    PublicKey, SecretKey,
    ecdsa::{Signature, SigningKey, signature::Signer},
    elliptic_curve::sec1::ToSec1Point,
};
use rexmail_store::{PushJob, Store, StoreError, now};
use serde_json::json;
use sha2::Sha256;
use std::{sync::Arc, time::Duration};
use tracing::{debug, info, warn};

/// How long a push service keeps a notification for a browser that is
/// offline, in seconds. Older news about mail isn't worth showing.
const TTL: u32 = 24 * 3600;
/// How long a VAPID token is good for (RFC 8292 allows up to a day).
const TOKEN_LIFE: i64 = 12 * 3600;
/// Record size announced in the header; one record holds any payload
/// sent here.
const RECORD_SIZE: u32 = 4096;
/// Largest payload, so the encrypted record fits in 4096 bytes
/// (RFC 8291 section 4: 4096 - 86 header - 16 tag - 1 delimiter).
pub const MAX_PAYLOAD: usize = 3993;
/// Waits before trying again after a busy or failing push service; past
/// the last one the notification is dropped.
const RETRY_AFTER: [i64; 3] = [30, 120, 600];
/// How long a worker holds a notification while it sends it.
const LEASE: i64 = 60;
/// Notifications sent at once.
const BATCH: usize = 32;
/// Longest sender name and subject put in a notification, in characters.
const MAX_FROM: usize = 80;
const MAX_SUBJECT: usize = 160;

type HmacSha256 = Hmac<Sha256>;

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m =
        <HmacSha256 as hmac::KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// The server's VAPID key pair.
pub struct Vapid {
    key: SigningKey,
    public: Vec<u8>,
}

impl Vapid {
    fn from_secret(secret: &SecretKey) -> Self {
        Vapid {
            key: SigningKey::from(secret),
            public: secret.public_key().to_sec1_point(false).as_bytes().to_vec(),
        }
    }

    /// Loads the server's key, making and keeping one the first time.
    pub fn load(st: &Store) -> Result<Vapid, StoreError> {
        if let Some((private, _)) = st.vapid_key()? {
            let secret = SecretKey::from_slice(&private)
                .map_err(|_| StoreError::Invalid("the stored VAPID key is broken".into()))?;
            return Ok(Self::from_secret(&secret));
        }
        let secret = random_secret();
        let made = Self::from_secret(&secret);
        let (kept, _) = st.keep_vapid_key(&secret.to_bytes(), &made.public)?;
        let secret = SecretKey::from_slice(&kept)
            .map_err(|_| StoreError::Invalid("the stored VAPID key is broken".into()))?;
        Ok(Self::from_secret(&secret))
    }

    /// The public key as browsers want it for `applicationServerKey`:
    /// the uncompressed point, base64url without padding.
    pub fn public_key(&self) -> String {
        B64.encode(&self.public)
    }

    /// An ES256 JWT (RFC 8292 section 2) for one push service.
    pub fn token(&self, audience: &str, subject: &str, expires: i64) -> String {
        let header = B64.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
        let claims = B64.encode(
            json!({ "aud": audience, "exp": expires, "sub": subject })
                .to_string()
                .as_bytes(),
        );
        let signed = format!("{header}.{claims}");
        let sig: Signature = self.key.sign(signed.as_bytes());
        format!("{signed}.{}", B64.encode(sig.to_bytes()))
    }

    /// The `Authorization` header for a push service at `audience`.
    pub fn authorization(&self, audience: &str, subject: &str) -> String {
        format!(
            "vapid t={}, k={}",
            self.token(audience, subject, now() + TOKEN_LIFE),
            self.public_key()
        )
    }
}

/// A fresh random P-256 private key.
fn random_secret() -> SecretKey {
    loop {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).expect("the system has no randomness");
        // Nearly every 32 bytes are a valid key; the rest are tried again.
        if let Ok(k) = SecretKey::from_slice(&b) {
            return k;
        }
    }
}

/// Decodes base64url, with or without padding, as browsers give it.
fn b64(s: &str) -> Option<Vec<u8>> {
    B64.decode(s.trim().trim_end_matches('=')).ok()
}

/// Checks the keys a browser gave when it subscribed: a P-256 point and a
/// 16-byte secret.
pub fn check_keys(p256dh: &str, auth: &str) -> Result<(), String> {
    let key = b64(p256dh).ok_or("the browser's key isn't base64url")?;
    if key.len() != 65 || PublicKey::from_sec1_bytes(&key).is_err() {
        return Err("the browser's key isn't a P-256 public key".into());
    }
    match b64(auth) {
        Some(a) if a.len() == 16 => Ok(()),
        _ => Err("the browser's secret must be 16 bytes".into()),
    }
}

/// Checks a push service's address: https, and public unless
/// `private_ok` (only for tests).
pub async fn check_endpoint(endpoint: &str, private_ok: bool) -> Result<(), String> {
    webhooks::target(endpoint, private_ok).await.map(|_| ())
}

/// Encrypts `plaintext` for one browser (RFC 8291) with the server's
/// one-time key `secret` and `salt`: the header, then one record.
pub fn encrypt_with(
    plaintext: &[u8],
    ua_public: &[u8],
    auth: &[u8],
    secret: &SecretKey,
    salt: &[u8; 16],
) -> Result<Vec<u8>, String> {
    if plaintext.len() > MAX_PAYLOAD {
        return Err("the notification is too big".into());
    }
    let ua = PublicKey::from_sec1_bytes(ua_public).map_err(|_| "bad browser key")?;
    let as_public = secret.public_key().to_sec1_point(false);
    let as_public = as_public.as_bytes();
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), ua.as_affine());
    // Section 3.3: combine the shared secret with the browser's secret.
    let prk_key = hmac(auth, &[shared.raw_secret_bytes()]);
    let ikm = hmac(&prk_key, &[b"WebPush: info\0", ua_public, as_public, &[1]]);
    // RFC 8188 section 2.2: the content key and nonce.
    let prk = hmac(salt, &[&ikm]);
    let cek = hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
    let nonce = hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]]);
    let cipher = Aes128Gcm::new_from_slice(&cek[..16]).map_err(|_| "bad key")?;
    let nonce: [u8; 12] = nonce[..12].try_into().expect("12 bytes");
    // One record, the last: the text, then the 0x02 delimiter.
    let mut record = Vec::with_capacity(plaintext.len() + 1);
    record.extend_from_slice(plaintext);
    record.push(2);
    let sealed = cipher
        .encrypt(&nonce.into(), record.as_slice())
        .map_err(|_| "encryption failed")?;
    let mut out = Vec::with_capacity(86 + sealed.len());
    out.extend_from_slice(salt);
    out.extend_from_slice(&RECORD_SIZE.to_be_bytes());
    out.push(as_public.len() as u8);
    out.extend_from_slice(as_public);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Encrypts for a browser with a fresh key and salt.
pub fn encrypt(plaintext: &[u8], p256dh: &str, auth: &str) -> Result<Vec<u8>, String> {
    let ua = b64(p256dh).ok_or("the browser's key isn't base64url")?;
    let auth = b64(auth).ok_or("the browser's secret isn't base64url")?;
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).expect("the system has no randomness");
    encrypt_with(plaintext, &ua, &auth, &random_secret(), &salt)
}

/// What a push service did with a notification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sent {
    /// Taken (2xx).
    Ok(String),
    /// The browser unsubscribed or the subscription expired (404, 410):
    /// forget it.
    Gone(String),
    /// Busy or failing (429, 5xx, timeouts): try again soon.
    Retry(String),
    /// Refused for good.
    Failed(String),
}

/// Sends one encrypted notification.
pub async fn send(
    vapid: &Vapid,
    subject: &str,
    endpoint: &str,
    p256dh: &str,
    auth: &str,
    payload: &str,
    private_ok: bool,
) -> Sent {
    let target = match webhooks::target(endpoint, private_ok).await {
        Ok(t) => t,
        Err(e) => return Sent::Failed(e),
    };
    let body = match encrypt(payload.as_bytes(), p256dh, auth) {
        Ok(b) => b,
        Err(e) => return Sent::Failed(e),
    };
    let audience = target.url.origin().ascii_serialization();
    let client = match target.client(concat!("rexmail/", env!("CARGO_PKG_VERSION"))) {
        Ok(c) => c,
        Err(e) => return Sent::Failed(e),
    };
    let res = client
        .post(target.url.clone())
        .header("ttl", TTL.to_string())
        .header("urgency", "normal")
        .header("content-encoding", "aes128gcm")
        .header("content-type", "application/octet-stream")
        .header("authorization", vapid.authorization(&audience, subject))
        .body(body)
        .send()
        .await;
    let res = match res {
        Ok(r) => r,
        Err(e) if e.is_timeout() => return Sent::Retry("timed out".into()),
        Err(e) if e.is_connect() => return Sent::Retry("couldn't connect".into()),
        Err(e) => return Sent::Retry(format!("failed: {e}")),
    };
    let status = res.status().as_u16();
    let said = format!("HTTP {status}");
    match status {
        200..=299 => Sent::Ok(said),
        404 | 410 => Sent::Gone(said),
        429 | 500..=599 => Sent::Retry(said),
        300..=399 => Sent::Failed(format!("{said} (redirects aren't followed)")),
        _ => Sent::Failed(said),
    }
}

fn cut(s: &str, max: usize) -> String {
    let s = s.trim();
    if s.chars().count() <= max {
        return s.to_owned();
    }
    let mut out: String = s.chars().take(max - 1).collect();
    out.push('…');
    out
}

/// The notification for a new message: who wrote and the subject, or
/// nothing about it when the person asked for that, and where it is.
pub fn new_mail_payload(message: &[u8], mailbox_id: i64, uid: u32, hide: bool) -> String {
    if hide {
        return json!({ "mailbox_id": mailbox_id, "uid": uid }).to_string();
    }
    let (from, subject) = MessageParser::default()
        .parse_headers(message)
        .map(|m| {
            let r = m.root();
            let from = r
                .from()
                .and_then(|l| l.first())
                .map(|a| {
                    a.name()
                        .filter(|n| !n.trim().is_empty())
                        .or(a.address())
                        .unwrap_or_default()
                        .to_owned()
                })
                .unwrap_or_default();
            (from, r.subject().unwrap_or_default().to_owned())
        })
        .unwrap_or_default();
    json!({
        "from": cut(&from, MAX_FROM),
        "subject": cut(&subject, MAX_SUBJECT),
        "mailbox_id": mailbox_id,
        "uid": uid,
    })
    .to_string()
}

/// When to try a notification again after `tries` failed tries.
fn retry_at(tries: u32, t: i64) -> Option<i64> {
    RETRY_AFTER.get(tries as usize).map(|w| t + w)
}

/// How one test notification went.
#[derive(Debug, Clone)]
pub struct TestResult {
    pub subscription_id: i64,
    pub device: String,
    pub ok: bool,
    pub status: String,
}

impl Delivery {
    /// Queues a notification about a message just filed in the account's
    /// INBOX. Whatever goes wrong here, the message is already kept.
    pub(crate) fn queue_push(
        &self,
        st: &Store,
        account_id: i64,
        message: &[u8],
        mailbox_id: i64,
        uid: u32,
    ) {
        let queued = st
            .push_hide_content(account_id)
            .map(|hide| new_mail_payload(message, mailbox_id, uid, hide))
            .and_then(|payload| st.queue_push(account_id, &payload));
        match queued {
            Ok(0) => {}
            Ok(_) => self.push_wake.notify_one(),
            Err(e) => warn!(account_id, "can't queue a notification: {e}"),
        }
    }

    /// Sends the notifications that are due, all at once. Returns how
    /// many it tried.
    pub async fn run_push_once(&self) -> rexmail_store::Result<usize> {
        let (vapid, jobs) = self
            .store
            .run(|st| {
                let jobs = st.due_push_jobs(BATCH)?;
                if jobs.is_empty() {
                    return Ok::<_, StoreError>((None, jobs));
                }
                let until = now() + LEASE;
                for j in &jobs {
                    st.lease_push_job(j.id, until)?;
                }
                Ok((Some(Vapid::load(st)?), jobs))
            })
            .await?;
        let Some(vapid) = vapid else { return Ok(0) };
        let vapid = Arc::new(vapid);
        let n = jobs.len();
        let mut set = tokio::task::JoinSet::new();
        for job in jobs {
            let vapid = vapid.clone();
            let subject = self.push_contact.clone();
            let private_ok = self.push_private_ok;
            set.spawn(async move {
                let r = send(
                    &vapid,
                    &subject,
                    &job.endpoint,
                    &job.p256dh,
                    &job.auth,
                    &job.payload,
                    private_ok,
                )
                .await;
                (job, r)
            });
        }
        while let Some(done) = set.join_next().await {
            let Ok((job, r)) = done else { continue };
            let recorded = self.store.run(move |st| record(st, &job, r)).await;
            if let Err(e) = recorded {
                warn!("can't record a notification: {e}");
            }
        }
        Ok(n)
    }

    /// Sends notifications as they come due, for as long as the server
    /// runs.
    pub async fn push_loop(self: Arc<Self>) {
        loop {
            match self.run_push_once().await {
                Ok(n) if n > 0 => continue,
                Ok(_) => {}
                Err(e) => warn!("notifications: {e}"),
            }
            let next = self.store.run(|st| st.next_push_job()).await.ok().flatten();
            let wait = next.map_or(60, |t| (t - now()).clamp(1, 60));
            tokio::select! {
                _ = self.push_wake.notified() => {}
                _ = tokio::time::sleep(Duration::from_secs(wait as u64)) => {}
            }
        }
    }

    /// The server's VAPID public key, for browsers to subscribe with.
    pub async fn vapid_public_key(&self) -> rexmail_store::Result<String> {
        self.store
            .run(|st| Vapid::load(st).map(|v| v.public_key()))
            .await
    }

    /// Sends a test notification to each of the account's browsers now
    /// and says how each went.
    pub async fn push_test(&self, account_id: i64) -> rexmail_store::Result<Vec<TestResult>> {
        let (vapid, subs) = self
            .store
            .run(move |st| {
                Ok::<_, StoreError>((Vapid::load(st)?, st.push_subscriptions(account_id)?))
            })
            .await?;
        let payload = json!({ "test": true }).to_string();
        let mut out = Vec::with_capacity(subs.len());
        for s in subs {
            let r = send(
                &vapid,
                &self.push_contact,
                &s.endpoint,
                &s.p256dh,
                &s.auth,
                &payload,
                self.push_private_ok,
            )
            .await;
            let (ok, status) = match &r {
                Sent::Ok(m) => (true, m.clone()),
                Sent::Gone(m) => (false, format!("{m}: this browser turned notifications off")),
                Sent::Retry(m) | Sent::Failed(m) => (false, m.clone()),
            };
            let id = s.id;
            let st_status = status.clone();
            self.store
                .run(move |st| {
                    if matches!(r, Sent::Gone(_)) {
                        st.forget_push_subscription(id)
                    } else {
                        st.record_push_result(id, ok, &st_status)
                    }
                })
                .await?;
            out.push(TestResult {
                subscription_id: s.id,
                device: s.device,
                ok,
                status,
            });
        }
        Ok(out)
    }
}

/// Records how one notification went.
fn record(st: &Store, job: &PushJob, r: Sent) -> rexmail_store::Result<()> {
    match r {
        Sent::Ok(status) => {
            debug!(subscription = job.subscription_id, "notification sent");
            st.record_push_result(job.subscription_id, true, &status)?;
            st.push_job_done(job.id)
        }
        Sent::Gone(status) => {
            info!(
                account_id = job.account_id,
                subscription = job.subscription_id,
                "push subscription gone ({status}), forgotten"
            );
            st.forget_push_subscription(job.subscription_id)
        }
        Sent::Retry(error) => {
            st.record_push_result(job.subscription_id, false, &error)?;
            match retry_at(job.tries, now()) {
                Some(at) => st.push_job_retry(job.id, at),
                None => {
                    info!(
                        subscription = job.subscription_id,
                        "notification not sent ({error}), given up"
                    );
                    st.push_job_done(job.id)
                }
            }
        }
        Sent::Failed(error) => {
            info!(
                subscription = job.subscription_id,
                "notification refused ({error})"
            );
            st.record_push_result(job.subscription_id, false, &error)?;
            st.push_job_done(job.id)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{VerifyingKey, signature::Verifier};
    use serde_json::Value;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
        sync::mpsc,
    };

    fn d(s: &str) -> Vec<u8> {
        b64(s).unwrap()
    }

    /// RFC 8291 section 5, the example.
    #[test]
    fn encryption_matches_rfc_8291() {
        let plaintext = d("V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24");
        let as_private = d("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw");
        let as_public = d(
            "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
        );
        let ua_public = d(
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
        );
        let salt: [u8; 16] = d("DGv6ra1nlYgDCS1FRnbzlw").try_into().unwrap();
        let auth = d("BTBZMqHH6r4Tts7J_aSIgg");
        let secret = SecretKey::from_slice(&as_private).unwrap();
        assert_eq!(
            secret.public_key().to_sec1_point(false).as_bytes(),
            as_public.as_slice()
        );
        let out = encrypt_with(&plaintext, &ua_public, &auth, &secret, &salt).unwrap();
        assert_eq!(
            B64.encode(&out),
            "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN"
        );
    }

    /// Undoes [`encrypt_with`] as a browser would, with its private key.
    fn decrypt(body: &[u8], ua_private: &SecretKey, auth: &[u8]) -> Vec<u8> {
        let salt = &body[..16];
        assert_eq!(&body[16..20], &RECORD_SIZE.to_be_bytes());
        let idlen = body[20] as usize;
        let as_public = &body[21..21 + idlen];
        let ua_public = ua_private.public_key().to_sec1_point(false);
        let server = PublicKey::from_sec1_bytes(as_public).unwrap();
        let shared = p256::ecdh::diffie_hellman(ua_private.to_nonzero_scalar(), server.as_affine());
        let prk_key = hmac(auth, &[shared.raw_secret_bytes()]);
        let ikm = hmac(
            &prk_key,
            &[b"WebPush: info\0", ua_public.as_bytes(), as_public, &[1]],
        );
        let prk = hmac(salt, &[&ikm]);
        let cek = hmac(&prk, &[b"Content-Encoding: aes128gcm\0", &[1]]);
        let nonce = hmac(&prk, &[b"Content-Encoding: nonce\0", &[1]]);
        let nonce: [u8; 12] = nonce[..12].try_into().unwrap();
        let mut plain = Aes128Gcm::new_from_slice(&cek[..16])
            .unwrap()
            .decrypt(&nonce.into(), &body[21 + idlen..])
            .unwrap();
        assert_eq!(plain.pop(), Some(2), "the last record's delimiter");
        plain
    }

    #[test]
    fn each_notification_gets_its_own_key_and_salt() {
        let ua = random_secret();
        let ua_public = B64.encode(ua.public_key().to_sec1_point(false).as_bytes());
        let auth = [7u8; 16];
        let a = encrypt(b"hello", &ua_public, &B64.encode(auth)).unwrap();
        let b = encrypt(b"hello", &ua_public, &B64.encode(auth)).unwrap();
        assert_ne!(a[..16], b[..16]);
        assert_ne!(a[21..86], b[21..86]);
        assert_eq!(decrypt(&a, &ua, &auth), b"hello");
        assert!(encrypt(&[b'x'; MAX_PAYLOAD + 1], &ua_public, &B64.encode(auth)).is_err());
    }

    #[test]
    fn browser_keys_are_checked() {
        let ua = random_secret();
        let key = B64.encode(ua.public_key().to_sec1_point(false).as_bytes());
        let auth = B64.encode([1u8; 16]);
        check_keys(&key, &auth).unwrap();
        // Padding, as some browsers send it, is fine.
        check_keys(&format!("{key}="), &format!("{auth}==")).unwrap();
        assert!(check_keys("not a key", &auth).is_err());
        assert!(check_keys(&B64.encode([4u8; 65]), &auth).is_err());
        assert!(check_keys(&key, &B64.encode([1u8; 8])).is_err());
    }

    #[test]
    fn vapid_tokens_are_es256_jwts_for_one_origin() {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        let v = Vapid::load(&st).unwrap();
        // Made once, then the same.
        assert_eq!(Vapid::load(&st).unwrap().public_key(), v.public_key());
        let public = d(&v.public_key());
        assert_eq!((public.len(), public[0]), (65, 4));

        let t = now();
        let header = v.authorization("https://push.example.net", "mailto:postmaster@example.com");
        let (token, k) = header
            .strip_prefix("vapid t=")
            .unwrap()
            .split_once(", k=")
            .unwrap();
        assert_eq!(k, v.public_key());
        let parts: Vec<&str> = token.split('.').collect();
        assert_eq!(parts.len(), 3);
        let head: Value = serde_json::from_slice(&d(parts[0])).unwrap();
        assert_eq!(head, json!({ "typ": "JWT", "alg": "ES256" }));
        let claims: Value = serde_json::from_slice(&d(parts[1])).unwrap();
        assert_eq!(claims["aud"], "https://push.example.net");
        assert_eq!(claims["sub"], "mailto:postmaster@example.com");
        let exp = claims["exp"].as_i64().unwrap();
        assert!(exp > t && exp <= t + 12 * 3600 + 5, "at most 12 hours");
        let sig = Signature::from_slice(&d(parts[2])).unwrap();
        let key = VerifyingKey::from_sec1_bytes(&public).unwrap();
        key.verify(format!("{}.{}", parts[0], parts[1]).as_bytes(), &sig)
            .unwrap();
        assert!(key.verify(b"something else", &sig).is_err());
    }

    #[test]
    fn payloads_are_small_and_can_say_nothing() {
        let m = b"From: \"Ana Pop\" <ana@example.org>\r\nSubject: Lunch on Friday?\r\n\r\nHi\r\n";
        let v: Value = serde_json::from_str(&new_mail_payload(m, 3, 42, false)).unwrap();
        assert_eq!(
            v,
            json!({ "from": "Ana Pop", "subject": "Lunch on Friday?", "mailbox_id": 3, "uid": 42 })
        );
        let v: Value = serde_json::from_str(&new_mail_payload(m, 3, 42, true)).unwrap();
        assert_eq!(v, json!({ "mailbox_id": 3, "uid": 42 }));
        let long = format!(
            "From: {}@example.org\r\nSubject: {}\r\n\r\n",
            "a".repeat(60),
            "é".repeat(5000)
        );
        let p = new_mail_payload(long.as_bytes(), 1, 1, false);
        assert!(p.len() < 1000, "{}", p.len());
        let v: Value = serde_json::from_str(&p).unwrap();
        assert_eq!(v["from"], format!("{}@example.org", "a".repeat(60)));
    }

    /// An HTTP server answering each request with the next status, sending
    /// each request's head and body down the channel.
    async fn push_service(
        statuses: Vec<u16>,
    ) -> (String, mpsc::UnboundedReceiver<(String, Vec<u8>)>) {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/push/abc", l.local_addr().unwrap());
        let (tx, rx) = mpsc::unbounded_channel();
        tokio::spawn(async move {
            let mut statuses = statuses.into_iter();
            while let Ok((mut s, _)) = l.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                let (head, body) = loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break (String::new(), Vec::new());
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        let len = head
                            .lines()
                            .find_map(|l| {
                                l.strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break (head, buf[end + 4..end + 4 + len].to_vec());
                        }
                    }
                };
                tx.send((head, body)).ok();
                let status = statuses.next().unwrap_or(201);
                let reply = format!(
                    "HTTP/1.1 {status} X\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                );
                s.write_all(reply.as_bytes()).await.ok();
            }
        });
        (url, rx)
    }

    struct Browser {
        key: SecretKey,
        auth: [u8; 16],
    }

    impl Browser {
        fn new() -> Self {
            Browser {
                key: random_secret(),
                auth: [9u8; 16],
            }
        }

        fn subscribe(&self, st: &Store, account: i64, endpoint: &str) -> i64 {
            st.add_push_subscription(
                account,
                endpoint,
                &B64.encode(self.key.public_key().to_sec1_point(false).as_bytes()),
                &B64.encode(self.auth),
                "Test browser",
            )
            .unwrap()
            .id
        }
    }

    const MAIL: &[u8] = b"From: Ana <ana@example.org>\r\nTo: bob@example.com\r\n\
Subject: Hello there\r\nMessage-ID: <m1@example.org>\r\n\r\nHi Bob\r\n";

    fn setup() -> (tempfile::TempDir, Arc<Delivery>, i64) {
        let dir = tempfile::tempdir().unwrap();
        let st = Store::open(dir.path()).unwrap();
        st.add_domain("example.com").unwrap();
        let b = st.create_account("bob@example.com", "x").unwrap().id;
        let dl = Delivery {
            push_private_ok: true,
            ..Delivery::new(st, "mail.example.com")
        };
        (dir, Arc::new(dl), b)
    }

    fn deliver(dl: &Delivery, account: i64, spam: Option<&rexmail_store::SpamCheck>) {
        dl.deliver(
            &dl.store,
            "ana@example.org",
            &[crate::Recipient::Local(account)],
            MAIL,
            MAIL,
            spam,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn new_mail_in_the_inbox_is_pushed_encrypted() {
        let (_d, dl, bob) = setup();
        let (url, mut rx) = push_service(vec![201]).await;
        let browser = Browser::new();
        let sub = browser.subscribe(&dl.store, bob, &url);
        deliver(&dl, bob, None);
        assert_eq!(dl.run_push_once().await.unwrap(), 1);
        let (head, body) = rx.recv().await.unwrap();
        assert!(head.starts_with("post /push/abc http/1.1"), "{head}");
        assert!(head.contains("content-encoding: aes128gcm"));
        assert!(head.contains("ttl: 86400"));
        assert!(head.contains("urgency: normal"));
        let vapid = Vapid::load(&dl.store).unwrap();
        assert!(head.contains(&format!(", k={}", vapid.public_key().to_ascii_lowercase())));
        let v: Value =
            serde_json::from_slice(&decrypt(&body, &browser.key, &browser.auth)).unwrap();
        let inbox = dl.store.mailbox(bob, "INBOX").unwrap().unwrap();
        assert_eq!(
            v,
            json!({ "from": "Ana", "subject": "Hello there", "mailbox_id": inbox.id, "uid": 1 })
        );
        let s = &dl.store.push_subscriptions(bob).unwrap()[0];
        assert_eq!(
            (s.id, s.last_ok, s.last_status.as_str()),
            (sub, Some(true), "HTTP 201")
        );
        assert_eq!(dl.store.next_push_job().unwrap(), None);
    }

    #[tokio::test]
    async fn hidden_content_says_nothing_about_the_mail() {
        let (_d, dl, bob) = setup();
        let (url, mut rx) = push_service(vec![201]).await;
        let browser = Browser::new();
        browser.subscribe(&dl.store, bob, &url);
        dl.store.set_push_hide_content(bob, true).unwrap();
        deliver(&dl, bob, None);
        dl.run_push_once().await.unwrap();
        let (_, body) = rx.recv().await.unwrap();
        let plain = decrypt(&body, &browser.key, &browser.auth);
        let text = String::from_utf8(plain).unwrap();
        assert!(!text.contains("Ana") && !text.contains("Hello"), "{text}");
    }

    #[tokio::test]
    async fn junk_is_not_pushed() {
        let (_d, dl, bob) = setup();
        let browser = Browser::new();
        browser.subscribe(&dl.store, bob, "http://127.0.0.1:9/x");
        let check = rexmail_store::SpamCheck {
            score: 8.0,
            sender: "ana@example.org".into(),
            mail_from: "ana@example.org".into(),
            subject: "Hello there".into(),
        };
        deliver(&dl, bob, Some(&check));
        assert_eq!(dl.store.next_push_job().unwrap(), None);
    }

    #[tokio::test]
    async fn gone_browsers_are_forgotten_and_busy_ones_tried_again() {
        let (_d, dl, bob) = setup();
        let (gone_url, _gone) = push_service(vec![410]).await;
        let (busy_url, mut busy) = push_service(vec![503, 201]).await;
        Browser::new().subscribe(&dl.store, bob, &gone_url);
        let busy_id = Browser::new().subscribe(&dl.store, bob, &busy_url);
        deliver(&dl, bob, None);
        assert_eq!(dl.run_push_once().await.unwrap(), 2);
        let left = dl.store.push_subscriptions(bob).unwrap();
        assert_eq!(left.len(), 1, "the gone browser is forgotten");
        assert_eq!(left[0].id, busy_id);
        assert_eq!(left[0].last_status, "HTTP 503");
        busy.recv().await.unwrap();
        // Waiting a little, not given up.
        let next = dl.store.next_push_job().unwrap().unwrap();
        assert!(next > now() + 20 && next <= now() + 31);
        assert_eq!(dl.run_push_once().await.unwrap(), 0);
    }

    #[tokio::test]
    async fn push_services_must_be_public_https() {
        let (_d, dl, bob) = setup();
        let dl = Delivery {
            push_private_ok: false,
            ..Delivery::new(dl.store.clone(), "mail.example.com")
        };
        let (url, mut rx) = push_service(vec![201]).await;
        Browser::new().subscribe(&dl.store, bob, &url);
        Browser::new().subscribe(&dl.store, bob, &url.replace("http://", "https://"));
        deliver(&dl, bob, None);
        assert_eq!(dl.run_push_once().await.unwrap(), 2);
        assert!(rx.try_recv().is_err(), "nothing reached the server");
        assert!(
            dl.store
                .push_subscriptions(bob)
                .unwrap()
                .iter()
                .all(|s| s.last_ok == Some(false))
        );
        assert_eq!(dl.store.next_push_job().unwrap(), None, "not tried again");
        assert!(check_endpoint(&url, false).await.is_err());
        assert!(check_endpoint("https://127.0.0.1/x", false).await.is_err());
        check_endpoint(&url, true).await.unwrap();
    }

    #[tokio::test]
    async fn the_test_reaches_every_browser() {
        let (_d, dl, bob) = setup();
        let (url, mut rx) = push_service(vec![201]).await;
        let browser = Browser::new();
        browser.subscribe(&dl.store, bob, &url);
        let r = dl.push_test(bob).await.unwrap();
        assert_eq!(r.len(), 1);
        assert!(r[0].ok, "{}", r[0].status);
        let (_, body) = rx.recv().await.unwrap();
        let v: Value =
            serde_json::from_slice(&decrypt(&body, &browser.key, &browser.auth)).unwrap();
        assert_eq!(v, json!({ "test": true }));
    }
}
