//! Configuration for rexmail.
//!
//! The whole server is configured from one short TOML file. Every field has a
//! safe default so a minimal file only needs the server hostname.

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    path::PathBuf,
};

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("cannot read config file {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("invalid config: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid config: {0}")]
    Invalid(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub server: ServerConfig,
    #[serde(default)]
    pub listen: ListenConfig,
    #[serde(default)]
    pub tls: TlsConfig,
    #[serde(default)]
    pub limits: LimitsConfig,
    #[serde(default)]
    pub web: WebConfig,
    #[serde(default)]
    pub filter: FilterConfig,
    #[serde(default)]
    pub logs: LogsConfig,
    #[serde(default)]
    pub ai: AiConfig,
    #[serde(default)]
    pub lists: ListsConfig,
}

/// Mailing lists: how fast and how much they may send. List mail doesn't
/// count toward the owner's own sending limits; these are its limits.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListsConfig {
    /// Messages each list sends a minute while a post goes out.
    #[serde(default = "default_list_per_minute")]
    pub per_minute: u32,
    /// Messages each list may send in an hour.
    #[serde(default = "default_list_per_hour")]
    pub max_per_hour: u32,
    /// Subscribers (confirmed or waiting) one list may have.
    #[serde(default = "default_list_subscribers")]
    pub max_subscribers: u32,
    /// Lists one account may own.
    #[serde(default = "default_lists_per_account")]
    pub max_per_account: u32,
}

impl Default for ListsConfig {
    fn default() -> Self {
        ListsConfig {
            per_minute: default_list_per_minute(),
            max_per_hour: default_list_per_hour(),
            max_subscribers: default_list_subscribers(),
            max_per_account: default_lists_per_account(),
        }
    }
}

fn default_list_per_minute() -> u32 {
    60
}
fn default_list_per_hour() -> u32 {
    1000
}
fn default_list_subscribers() -> u32 {
    10_000
}
fn default_lists_per_account() -> u32 {
    5
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Public host name of this server, for example `mail.example.com`.
    pub hostname: String,
    /// Where the database and message files live.
    #[serde(default = "default_data_dir")]
    pub data_dir: PathBuf,
}

/// Addresses to listen on. Leave a field out to disable that listener.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    /// SMTP for mail from other servers (port 25).
    pub smtp: Option<SocketAddr>,
    /// Submission with STARTTLS (port 587).
    pub submission: Option<SocketAddr>,
    /// Submission over implicit TLS (port 465).
    pub submissions: Option<SocketAddr>,
    /// IMAP with STARTTLS (port 143).
    pub imap: Option<SocketAddr>,
    /// IMAP over implicit TLS (port 993).
    pub imaps: Option<SocketAddr>,
    /// ManageSieve with STARTTLS (port 4190), for editing filter scripts
    /// from mail apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub managesieve: Option<SocketAddr>,
    /// The web panel and webmail over HTTPS (port 443).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub https: Option<SocketAddr>,
    /// Plain HTTP, which only sends browsers on to HTTPS (port 80).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub http: Option<SocketAddr>,
    /// Health check and Prometheus metrics over plain HTTP, without a
    /// login. Off by default; keep it on an address only your monitoring
    /// can reach, such as `127.0.0.1:9464`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics: Option<SocketAddr>,
}

impl Default for ListenConfig {
    fn default() -> Self {
        Self {
            smtp: Some(([0, 0, 0, 0], 25).into()),
            submission: Some(([0, 0, 0, 0], 587).into()),
            submissions: Some(([0, 0, 0, 0], 465).into()),
            imap: Some(([0, 0, 0, 0], 143).into()),
            imaps: Some(([0, 0, 0, 0], 993).into()),
            managesieve: Some(([0, 0, 0, 0], 4190).into()),
            https: Some(([0, 0, 0, 0], 443).into()),
            http: Some(([0, 0, 0, 0], 80).into()),
            metrics: None,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    /// PEM certificate chain. When both `cert` and `key` are missing, a
    /// self-signed certificate is generated (only for testing).
    pub cert: Option<PathBuf>,
    /// PEM private key.
    pub key: Option<PathBuf>,
    /// Get and renew certificates automatically over ACME (Let's Encrypt
    /// by default). Turned on by `rexmail setup` after the server's owner
    /// agrees to the certificate authority's terms.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub acme: bool,
    /// ACME directory URL. Let's Encrypt when left out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_directory: Option<String>,
    /// Where to answer the TLS-ALPN-01 challenge (port 443 by default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acme_challenge: Option<SocketAddr>,
    /// When sending to other servers, honor their DNSSEC-signed TLSA
    /// records (DANE, RFC 7672): mail then goes only over TLS with a
    /// certificate those records name. Off unless turned on; the server
    /// checks DNSSEC signatures itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub dane: bool,
    /// Count how TLS went with other domains' servers and send each domain
    /// that publishes a `_smtp._tls` record a daily report (RFC 8460).
    /// Off unless turned on.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reports: bool,
}

/// Checks on mail from other servers.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FilterConfig {
    /// Check SPF, DKIM, DMARC and ARC and record the results in an
    /// `Authentication-Results` header.
    #[serde(default = "yes")]
    pub check_senders: bool,
    /// Refuse mail that fails DMARC when the sender's domain publishes
    /// `p=reject`.
    #[serde(default = "yes")]
    pub honor_dmarc_reject: bool,
    /// Score incoming mail for spam. Each account's thresholds then pick
    /// the inbox, Junk or the quarantine.
    #[serde(default = "yes")]
    pub spam: bool,
    /// Refuse mail scoring this much or more during the SMTP transaction,
    /// unless a recipient allows the sender.
    #[serde(default = "default_reject_score")]
    pub reject_score: f64,
    /// DNS blocklists to check senders against, such as `bl.example.net`.
    /// None by default: read each list's terms first, many don't allow
    /// queries through public resolvers or from commercial use.
    #[serde(default)]
    pub blocklists: Vec<String>,
    /// Points added for each blocklist that lists the sender.
    #[serde(default = "default_blocklist_points")]
    pub blocklist_points: f64,
    /// Days held mail stays in the quarantine.
    #[serde(default = "default_quarantine_days")]
    pub quarantine_days: i64,
    /// Ask senders seen for the first time to try again later. Off by
    /// default: it delays first mail from every new sender by minutes.
    #[serde(default)]
    pub greylist: GreylistConfig,
    /// Scan mail for viruses through a ClamAV daemon. Off by default.
    #[serde(default)]
    pub antivirus: AntivirusConfig,
}

/// Virus scanning settings, under `[filter.antivirus]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntivirusConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Where clamd listens: `host:port` or a Unix socket path.
    #[serde(default = "default_clamd")]
    pub clamd: String,
    /// Seconds to wait for a scan.
    #[serde(default = "default_clamd_timeout")]
    pub timeout_seconds: u64,
    /// When clamd is down or can't scan a message: `"retry"` asks the
    /// sender to try later (mail waits, nothing unscanned gets in),
    /// `"accept"` takes it unscanned.
    #[serde(default = "default_on_scan_error")]
    pub on_error: String,
}

impl Default for AntivirusConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            clamd: default_clamd(),
            timeout_seconds: default_clamd_timeout(),
            on_error: default_on_scan_error(),
        }
    }
}

fn default_clamd() -> String {
    "127.0.0.1:3310".into()
}

fn default_clamd_timeout() -> u64 {
    60
}

fn default_on_scan_error() -> String {
    "retry".into()
}

/// Greylisting settings, under `[filter.greylist]`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GreylistConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Minutes before a retry is taken.
    #[serde(default = "default_greylist_delay")]
    pub delay_minutes: u64,
    /// Hours a first try waits for its retry.
    #[serde(default = "default_greylist_window")]
    pub retry_window_hours: u64,
    /// Days a sender that came back passes without waiting again.
    #[serde(default = "default_greylist_remember")]
    pub remember_days: u64,
}

impl Default for GreylistConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            delay_minutes: default_greylist_delay(),
            retry_window_hours: default_greylist_window(),
            remember_days: default_greylist_remember(),
        }
    }
}

fn default_greylist_delay() -> u64 {
    5
}

fn default_greylist_window() -> u64 {
    48
}

fn default_greylist_remember() -> u64 {
    35
}

impl Default for FilterConfig {
    fn default() -> Self {
        Self {
            check_senders: true,
            honor_dmarc_reject: true,
            spam: true,
            reject_score: default_reject_score(),
            blocklists: Vec::new(),
            blocklist_points: default_blocklist_points(),
            quarantine_days: default_quarantine_days(),
            greylist: GreylistConfig::default(),
            antivirus: AntivirusConfig::default(),
        }
    }
}

/// Help from Claude in the webmail (summaries and reply drafts), under
/// `[ai]`. Off unless asked; each person must also turn it on for
/// themselves, and nothing is sent to Anthropic until they click.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AiConfig {
    #[serde(default)]
    pub enabled: bool,
    /// A file holding the Anthropic API key. Without it, the key comes
    /// from the `ANTHROPIC_API_KEY` environment variable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_key_file: Option<PathBuf>,
    /// The Claude model to use.
    #[serde(default = "default_ai_model")]
    pub model: String,
    /// How hard the model thinks: `low`, `medium`, `high`, `xhigh` or
    /// `max`; empty sends none, for models that don't take it.
    #[serde(default = "default_ai_effort")]
    pub effort: String,
    /// Most bytes of a message sent along; the rest is cut.
    #[serde(default = "default_ai_max_input")]
    pub max_input_bytes: usize,
    /// Most requests one person may make in a day (UTC).
    #[serde(default = "default_ai_daily_limit")]
    pub daily_limit: u32,
    /// Where the API is. Only tests change it, to a server of their own;
    /// it can't be set in the file.
    #[serde(skip)]
    pub base_url: Option<String>,
}

impl Default for AiConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            api_key_file: None,
            model: default_ai_model(),
            effort: default_ai_effort(),
            max_input_bytes: default_ai_max_input(),
            daily_limit: default_ai_daily_limit(),
            base_url: None,
        }
    }
}

fn default_ai_model() -> String {
    "claude-opus-5-5".into()
}

fn default_ai_effort() -> String {
    "low".into()
}

fn default_ai_max_input() -> usize {
    48 * 1024
}

fn default_ai_daily_limit() -> u32 {
    50
}

/// How many days the logs in the panel are kept. 0 keeps them for good.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsConfig {
    /// Deliveries: mail sent, received, put off and refused.
    #[serde(default = "default_delivery_days")]
    pub delivery_days: u32,
    /// Sign-ins, the failed ones too.
    #[serde(default = "default_login_days")]
    pub login_days: u32,
    /// Changes made in the panel or from the command line.
    #[serde(default = "default_audit_days")]
    pub audit_days: u32,
    /// DMARC reports other providers sent about the domains, counted from
    /// the end of the time each covers.
    #[serde(default = "default_dmarc_report_days")]
    pub dmarc_report_days: u32,
}

impl Default for LogsConfig {
    fn default() -> Self {
        Self {
            delivery_days: default_delivery_days(),
            login_days: default_login_days(),
            audit_days: default_audit_days(),
            dmarc_report_days: default_dmarc_report_days(),
        }
    }
}

fn default_delivery_days() -> u32 {
    30
}

fn default_login_days() -> u32 {
    90
}

/// The record of admin changes is small and is what tells who changed
/// what, so it is kept unless an admin sets a limit.
fn default_audit_days() -> u32 {
    0
}

/// Half a year shows trends without keeping every report for good.
fn default_dmarc_report_days() -> u32 {
    180
}

fn default_reject_score() -> f64 {
    20.0
}

fn default_blocklist_points() -> f64 {
    3.0
}

fn default_quarantine_days() -> i64 {
    30
}

fn yes() -> bool {
    true
}

/// The web panel.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebConfig {
    /// The address people type to reach the panel, for example
    /// `https://mail.example.com`. Passkeys are tied to it. Defaults to
    /// `https://` and the server host name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// Proxies in front of the panel, such as a tunnel: addresses or
    /// networks. Only for connections from these, the visitor's address is
    /// taken from `client_ip_header`, so that login limits count per
    /// visitor. Empty: the header is never believed.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "proxy_nets"
    )]
    pub trusted_proxies: Vec<IpNet>,
    /// The header those proxies put the visitor's address in. Defaults to
    /// `x-forwarded-for`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_ip_header: Option<String>,
    /// Single sign-on to the panel with OpenID Connect. Off unless the
    /// section is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oidc: Option<OidcConfig>,
}

/// Signing in to the panel through an OpenID Connect provider, such as
/// Keycloak, Authentik or Google. The provider's email claim is matched
/// to an account here; nobody gets in who doesn't already have one,
/// unless `auto_create` is on.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcConfig {
    /// The provider's issuer, like `https://id.example.com/realms/main`.
    /// Its settings are read from `<issuer>/.well-known/openid-configuration`.
    pub issuer: String,
    pub client_id: String,
    /// A file with the client secret. Without one, the secret is taken
    /// from the `REXMAIL_OIDC_CLIENT_SECRET` environment variable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_file: Option<PathBuf>,
    /// What the login page's button says after "Sign in with".
    #[serde(default = "default_oidc_label")]
    pub button_label: String,
    #[serde(default = "default_oidc_scopes")]
    pub scopes: String,
    /// Only addresses in these domains may sign in this way. Empty: any
    /// account here.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_domains: Vec<String>,
    /// The ID token claim that holds the mail address.
    #[serde(default = "default_oidc_email_claim")]
    pub email_claim: String,
    /// Refuse addresses the provider hasn't checked (`email_verified`).
    #[serde(default = "yes")]
    pub require_verified_email: bool,
    /// Let the issuer be on this machine or the local network, and use
    /// plain http://. Off: every address its name points to must be
    /// public.
    #[serde(default)]
    pub allow_private_issuer: bool,
    /// Make an account for a verified address in `allowed_domains` that
    /// has none yet. Off: only existing accounts can sign in.
    #[serde(default)]
    pub auto_create: bool,
    /// Also ask for the account's own authenticator code or passkey after
    /// the provider. Off: the provider's sign-in is a full sign-in, as the
    /// provider is trusted to run its own second factor.
    #[serde(default)]
    pub require_local_2fa: bool,
}

fn default_oidc_label() -> String {
    "single sign-on".into()
}
fn default_oidc_scopes() -> String {
    "openid email profile".into()
}
fn default_oidc_email_claim() -> String {
    "email".into()
}

impl OidcConfig {
    /// Checks the settings that can be checked without the provider.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let bad = |m: &str| Err(ConfigError::Invalid(format!("web.oidc: {m}")));
        let i = self.issuer.trim();
        let http_ok = self.allow_private_issuer && i.starts_with("http://");
        if !(i.starts_with("https://") || http_ok) || i.len() > 500 || i.contains(['?', '#']) {
            return bad(
                "issuer must be an https:// address (http:// only with allow_private_issuer)",
            );
        }
        if self.client_id.trim().is_empty() || self.client_id.len() > 500 {
            return bad("client_id must be set");
        }
        if !self.scopes.split_whitespace().any(|s| s == "openid") {
            return bad("scopes must include openid");
        }
        if self
            .scopes
            .chars()
            .any(|c| c.is_control() || c == '"' || c == '\\')
        {
            return bad("scopes has characters that can't be in a scope");
        }
        if self.email_claim.trim().is_empty() {
            return bad("email_claim must be set");
        }
        let label = self.button_label.trim();
        if label.is_empty() || label.chars().count() > 60 {
            return bad("button_label must be 1 to 60 characters");
        }
        if self
            .allowed_domains
            .iter()
            .any(|d| d.is_empty() || d.contains(['@', ' ', '/']))
        {
            return bad("allowed_domains must be plain domain names");
        }
        if self.auto_create && self.allowed_domains.is_empty() {
            return bad(
                "auto_create needs allowed_domains, so not everyone at the provider gets an account",
            );
        }
        Ok(())
    }

    /// The client secret, from its file or the environment. `None` when
    /// neither has one.
    pub fn client_secret(&self) -> std::io::Result<Option<String>> {
        let secret = match &self.client_secret_file {
            Some(path) => std::fs::read_to_string(path)?,
            None => std::env::var("REXMAIL_OIDC_CLIENT_SECRET").unwrap_or_default(),
        };
        let secret = secret.trim();
        Ok((!secret.is_empty()).then(|| secret.to_owned()))
    }
}

/// Reads networks (`10.0.0.0/24`) and single addresses (`10.0.0.1`).
fn proxy_nets<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<IpNet>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| {
                    serde::de::Error::custom(format!("{s:?} is not an IP address or network"))
                })
        })
        .collect()
}

impl WebConfig {
    /// The name of the header with the visitor's address, in lower case.
    pub fn client_ip_header(&self) -> String {
        self.client_ip_header
            .as_deref()
            .unwrap_or("x-forwarded-for")
            .to_ascii_lowercase()
    }

    /// The panel's address without a trailing slash.
    pub fn url(&self, hostname: &str) -> String {
        match &self.public_url {
            Some(u) => u.trim_end_matches('/').to_owned(),
            None => format!("https://{hostname}"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LimitsConfig {
    /// Largest accepted message, in bytes.
    #[serde(default = "default_max_message_size")]
    pub max_message_size: usize,
    /// Most recipients per message.
    #[serde(default = "default_max_recipients")]
    pub max_recipients: usize,
    /// Failed logins allowed per IP address before it is blocked for a while.
    #[serde(default = "default_auth_failures")]
    pub auth_failures_per_ip: u32,
    /// How long an IP address stays blocked, in seconds.
    #[serde(default = "default_block_seconds")]
    pub auth_block_seconds: u64,
    /// Seconds of silence before an SMTP connection is closed.
    #[serde(default = "default_smtp_timeout")]
    pub smtp_timeout_seconds: u64,
    /// Seconds of silence before an IMAP connection is closed (RFC 9051 asks
    /// for at least 30 minutes).
    #[serde(default = "default_imap_timeout")]
    pub imap_timeout_seconds: u64,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_message_size: default_max_message_size(),
            max_recipients: default_max_recipients(),
            auth_failures_per_ip: default_auth_failures(),
            auth_block_seconds: default_block_seconds(),
            smtp_timeout_seconds: default_smtp_timeout(),
            imap_timeout_seconds: default_imap_timeout(),
        }
    }
}

fn default_data_dir() -> PathBuf {
    PathBuf::from("/var/lib/rexmail")
}
fn default_max_message_size() -> usize {
    50 * 1024 * 1024
}
fn default_max_recipients() -> usize {
    100
}
fn default_auth_failures() -> u32 {
    10
}
fn default_block_seconds() -> u64 {
    15 * 60
}
fn default_smtp_timeout() -> u64 {
    300
}
fn default_imap_timeout() -> u64 {
    30 * 60
}

impl Config {
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let cfg: Config = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn load(path: &std::path::Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::from_toml(&text)
    }

    pub fn to_toml(&self) -> String {
        toml::to_string_pretty(self).expect("config always serializes")
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let h = &self.server.hostname;
        if h.is_empty() || h.len() > 253 || !h.contains('.') {
            return Err(ConfigError::Invalid(format!(
                "server.hostname must be a full host name like mail.example.com, got {h:?}"
            )));
        }
        if !h
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
        {
            return Err(ConfigError::Invalid(format!(
                "server.hostname has invalid characters: {h:?}"
            )));
        }
        if self.tls.cert.is_some() != self.tls.key.is_some() {
            return Err(ConfigError::Invalid(
                "tls.cert and tls.key must be set together".into(),
            ));
        }
        if self.tls.acme && self.tls.cert.is_some() {
            return Err(ConfigError::Invalid(
                "use either tls.acme or tls.cert and tls.key, not both".into(),
            ));
        }
        if let Some(d) = &self.tls.acme_directory
            && !d.starts_with("https://")
        {
            return Err(ConfigError::Invalid(
                "tls.acme_directory must be an https:// address".into(),
            ));
        }
        if let Some(u) = &self.web.public_url {
            let rest = u.strip_prefix("https://").ok_or_else(|| {
                ConfigError::Invalid("web.public_url must be an https:// address".into())
            })?;
            let host = rest.trim_end_matches('/');
            if host.is_empty() || host.contains(['/', '?', '#', '@']) {
                return Err(ConfigError::Invalid(
                    "web.public_url must be just https:// and a host name, with an optional port"
                        .into(),
                ));
            }
        }
        if self.web.trusted_proxies.iter().any(|n| n.prefix_len() == 0) {
            return Err(ConfigError::Invalid(
                "web.trusted_proxies can't be every address: anyone could fake theirs".into(),
            ));
        }
        if let Some(h) = &self.web.client_ip_header
            && (h.is_empty() || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
        {
            return Err(ConfigError::Invalid(
                "web.client_ip_header must be a header name like x-forwarded-for".into(),
            ));
        }
        if let Some(o) = &self.web.oidc {
            o.validate()?;
        }
        let l = &self.lists;
        if !(1..=10_000).contains(&l.per_minute) {
            return Err(ConfigError::Invalid(
                "lists.per_minute must be between 1 and 10000".into(),
            ));
        }
        if l.max_per_hour == 0 || l.max_subscribers == 0 || l.max_per_account == 0 {
            return Err(ConfigError::Invalid(
                "lists.max_per_hour, max_subscribers and max_per_account can't be 0".into(),
            ));
        }
        if self.limits.max_message_size < 1024 {
            return Err(ConfigError::Invalid(
                "limits.max_message_size is too small".into(),
            ));
        }
        let av = &self.filter.antivirus;
        if av.enabled {
            if !matches!(av.on_error.as_str(), "retry" | "accept") {
                return Err(ConfigError::Invalid(
                    "filter.antivirus.on_error must be \"retry\" or \"accept\"".into(),
                ));
            }
            if av.timeout_seconds == 0 || av.timeout_seconds > 600 {
                return Err(ConfigError::Invalid(
                    "filter.antivirus.timeout_seconds must be between 1 and 600".into(),
                ));
            }
            let c = av.clamd.trim();
            let tcp = c
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
            if !c.starts_with('/') && !tcp {
                return Err(ConfigError::Invalid(
                    "filter.antivirus.clamd must be host:port or a Unix socket path".into(),
                ));
            }
        }
        let ai = &self.ai;
        if ai.model.is_empty()
            || ai.model.len() > 100
            || !ai
                .model
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._@:".contains(&b))
        {
            return Err(ConfigError::Invalid(
                "ai.model must be a model id like claude-opus-5-5".into(),
            ));
        }
        if !matches!(
            ai.effort.as_str(),
            "" | "low" | "medium" | "high" | "xhigh" | "max"
        ) {
            return Err(ConfigError::Invalid(
                "ai.effort must be low, medium, high, xhigh, max or empty".into(),
            ));
        }
        if !(1024..=1024 * 1024).contains(&ai.max_input_bytes) {
            return Err(ConfigError::Invalid(
                "ai.max_input_bytes must be between 1024 and 1048576".into(),
            ));
        }
        if ai.daily_limit == 0 || ai.daily_limit > 10_000 {
            return Err(ConfigError::Invalid(
                "ai.daily_limit must be between 1 and 10000".into(),
            ));
        }
        let g = &self.filter.greylist;
        if g.enabled {
            if g.delay_minutes == 0 || g.delay_minutes > 60 {
                return Err(ConfigError::Invalid(
                    "filter.greylist.delay_minutes must be between 1 and 60".into(),
                ));
            }
            if g.retry_window_hours.saturating_mul(60) <= g.delay_minutes.saturating_mul(2)
                || g.retry_window_hours > 24 * 14
            {
                return Err(ConfigError::Invalid(
                    "filter.greylist.retry_window_hours must be well over the delay and at most two weeks"
                        .into(),
                ));
            }
            if g.remember_days == 0 || g.remember_days > 365 {
                return Err(ConfigError::Invalid(
                    "filter.greylist.remember_days must be between 1 and 365".into(),
                ));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn greylisting_is_off_unless_asked() {
        let base = "[server]\nhostname = \"mail.example.com\"\n";
        let cfg = Config::from_toml(base).unwrap();
        assert!(!cfg.filter.greylist.enabled);
        assert!(!cfg.tls.dane, "DANE is off unless asked");
        assert!(!cfg.tls.reports, "TLS reports are off unless asked");
        assert!(
            Config::from_toml(&format!("{base}[tls]\ndane = true\n"))
                .unwrap()
                .tls
                .dane
        );
        let on = Config::from_toml(&format!("{base}[filter.greylist]\nenabled = true\n")).unwrap();
        assert!(on.filter.greylist.enabled);
        assert_eq!(on.filter.greylist.delay_minutes, 5);
        let never = format!(
            "{base}[filter.greylist]\nenabled = true\ndelay_minutes = 60\nretry_window_hours = 1\n"
        );
        assert!(Config::from_toml(&never).is_err());
    }

    #[test]
    fn antivirus_is_off_unless_asked() {
        let base = "[server]\nhostname = \"mail.example.com\"\n";
        assert!(!Config::from_toml(base).unwrap().filter.antivirus.enabled);
        let on = format!(
            "{base}[filter.antivirus]\nenabled = true\nclamd = \"/run/clamav/clamd.ctl\"\n"
        );
        let cfg = Config::from_toml(&on).unwrap();
        assert_eq!(cfg.filter.antivirus.on_error, "retry");
        let bad = format!("{base}[filter.antivirus]\nenabled = true\non_error = \"maybe\"\n");
        assert!(Config::from_toml(&bad).is_err());
        let bad = format!("{base}[filter.antivirus]\nenabled = true\nclamd = \"clamav\"\n");
        assert!(Config::from_toml(&bad).is_err());
    }

    #[test]
    fn ai_is_off_unless_asked() {
        let base = "[server]\nhostname = \"mail.example.com\"\n";
        let cfg = Config::from_toml(base).unwrap();
        assert!(!cfg.ai.enabled);
        assert_eq!(cfg.ai.model, "claude-opus-5-5");
        let on = format!(
            "{base}[ai]\nenabled = true\napi_key_file = \"/etc/rexmail/anthropic.key\"\nmodel = \"claude-haiku-5-5\"\ndaily_limit = 20\n"
        );
        let cfg = Config::from_toml(&on).unwrap();
        assert!(cfg.ai.enabled);
        assert_eq!(
            (cfg.ai.model.as_str(), cfg.ai.daily_limit),
            ("claude-haiku-5-5", 20)
        );
        for bad in [
            "model = \"\"",
            "model = \"a b\"",
            "effort = \"huge\"",
            "max_input_bytes = 10",
            "daily_limit = 0",
            // Only tests point it elsewhere.
            "base_url = \"http://127.0.0.1\"",
        ] {
            assert!(
                Config::from_toml(&format!("{base}[ai]\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn acme_settings() {
        let base = "[server]\nhostname = \"mail.example.com\"\n[tls]\n";
        let cfg = Config::from_toml(&format!("{base}acme = true\n")).unwrap();
        assert!(cfg.tls.acme);
        assert!(cfg.to_toml().contains("acme = true"));
        let both = format!("{base}acme = true\ncert = \"a\"\nkey = \"b\"\n");
        assert!(Config::from_toml(&both).is_err());
        let http = format!("{base}acme = true\nacme_directory = \"http://ca\"\n");
        assert!(Config::from_toml(&http).is_err());
        let plain = Config::from_toml("[server]\nhostname = \"mail.example.com\"\n").unwrap();
        assert!(!plain.to_toml().contains("acme"));
    }

    #[test]
    fn minimal_config_gets_defaults() {
        let cfg = Config::from_toml("[server]\nhostname = \"mail.example.com\"\n").unwrap();
        assert_eq!(cfg.limits.max_recipients, 100);
        assert_eq!(cfg.listen.smtp.unwrap().port(), 25);
        assert!(cfg.tls.cert.is_none());
    }

    #[test]
    fn rejects_bad_hostname() {
        assert!(Config::from_toml("[server]\nhostname = \"localhost\"\n").is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(
            Config::from_toml("[server]\nhostname = \"mail.example.com\"\ntypo = 1\n").is_err()
        );
    }

    #[test]
    fn roundtrip() {
        let cfg = Config::from_toml("[server]\nhostname = \"mail.example.com\"\n").unwrap();
        let again = Config::from_toml(&cfg.to_toml()).unwrap();
        assert_eq!(again.server.hostname, "mail.example.com");
    }

    #[test]
    fn logs_and_metrics() {
        let base = "[server]\nhostname = \"mail.example.com\"\n";
        let cfg = Config::from_toml(base).unwrap();
        assert_eq!(
            (cfg.logs.delivery_days, cfg.logs.login_days),
            (30, 90),
            "kept for a limited time unless told otherwise"
        );
        assert_eq!(cfg.logs.audit_days, 0, "admin changes are kept");
        assert_eq!(cfg.logs.dmarc_report_days, 180);
        assert!(cfg.listen.metrics.is_none());
        let cfg = Config::from_toml(&format!(
            "{base}[listen]\nmetrics = \"127.0.0.1:9464\"\n[logs]\ndelivery_days = 7\naudit_days = 0\n"
        ))
        .unwrap();
        assert_eq!(cfg.listen.metrics.unwrap().port(), 9464);
        assert_eq!((cfg.logs.delivery_days, cfg.logs.audit_days), (7, 0));
        assert_eq!(cfg.logs.login_days, 90);
        assert!(Config::from_toml(&format!("{base}[logs]\nlogin_days = -1\n")).is_err());
    }

    #[test]
    fn web_settings() {
        let base = "[server]\nhostname = \"mail.x.org\"\n";
        let cfg = Config::from_toml(base).unwrap();
        assert_eq!(cfg.web.url("mail.x.org"), "https://mail.x.org");
        assert_eq!(cfg.listen.https, Some(([0, 0, 0, 0], 443).into()));
        let cfg = Config::from_toml(&format!(
            "{base}[web]\npublic_url = \"https://panel.x.org:8443/\"\n"
        ))
        .unwrap();
        assert_eq!(cfg.web.url("mail.x.org"), "https://panel.x.org:8443");
        for bad in ["http://x.org", "https://x.org/panel", "https://"] {
            let text = format!("{base}[web]\npublic_url = \"{bad}\"\n");
            assert!(Config::from_toml(&text).is_err(), "{bad}");
        }
    }

    #[test]
    fn list_limits() {
        let base = "[server]\nhostname = \"mail.x.org\"\n";
        let cfg = Config::from_toml(base).unwrap();
        assert_eq!((cfg.lists.per_minute, cfg.lists.max_per_hour), (60, 1000));
        let cfg = Config::from_toml(&format!("{base}[lists]\nper_minute = 5\n")).unwrap();
        assert_eq!(cfg.lists.per_minute, 5);
        assert_eq!(cfg.lists.max_subscribers, 10_000);
        assert!(Config::from_toml(&format!("{base}[lists]\nper_minute = 0\n")).is_err());
        assert!(Config::from_toml(&format!("{base}[lists]\nmax_per_hour = 0\n")).is_err());
    }

    #[test]
    fn oidc_settings() {
        let base = "[server]\nhostname = \"mail.x.org\"\n";
        assert!(Config::from_toml(base).unwrap().web.oidc.is_none());
        let on = format!(
            "{base}[web.oidc]\nissuer = \"https://id.x.org/realms/x\"\nclient_id = \"rexmail\"\n"
        );
        let cfg = Config::from_toml(&on).unwrap();
        let o = cfg.web.oidc.as_ref().unwrap();
        assert_eq!(o.scopes, "openid email profile");
        assert_eq!(o.email_claim, "email");
        assert!(o.require_verified_email);
        assert!(!o.allow_private_issuer && !o.auto_create && !o.require_local_2fa);
        assert!(
            Config::from_toml(&cfg.to_toml())
                .unwrap()
                .web
                .oidc
                .is_some()
        );
        for bad in [
            "issuer = \"http://id.x.org\"\nclient_id = \"a\"",
            "issuer = \"https://id.x.org\"\nclient_id = \"\"",
            "issuer = \"https://id.x.org\"\nclient_id = \"a\"\nscopes = \"email\"",
            "issuer = \"https://id.x.org\"\nclient_id = \"a\"\nauto_create = true",
            "issuer = \"https://id.x.org\"\nclient_id = \"a\"\ntypo = 1",
        ] {
            let text = format!("{base}[web.oidc]\n{bad}\n");
            assert!(Config::from_toml(&text).is_err(), "{bad}");
        }
        let private = format!(
            "{base}[web.oidc]\nissuer = \"http://10.0.0.5:8080\"\nclient_id = \"a\"\nallow_private_issuer = true\n"
        );
        assert!(Config::from_toml(&private).is_ok());
    }

    #[test]
    fn trusted_proxies() {
        let base = "[server]\nhostname = \"mail.x.org\"\n[web]\n";
        let cfg = Config::from_toml(base).unwrap();
        assert!(cfg.web.trusted_proxies.is_empty());
        assert_eq!(cfg.web.client_ip_header(), "x-forwarded-for");
        let cfg = Config::from_toml(&format!(
            "{base}trusted_proxies = [\"10.0.0.1\", \"fd00::/8\"]\nclient_ip_header = \"CF-Connecting-IP\"\n"
        ))
        .unwrap();
        assert_eq!(cfg.web.trusted_proxies[0].to_string(), "10.0.0.1/32");
        assert_eq!(cfg.web.client_ip_header(), "cf-connecting-ip");
        assert_eq!(
            Config::from_toml(&cfg.to_toml())
                .unwrap()
                .web
                .trusted_proxies,
            cfg.web.trusted_proxies
        );
        for bad in [
            "trusted_proxies = [\"0.0.0.0/0\"]",
            "trusted_proxies = [\"::/0\"]",
            "trusted_proxies = [\"localhost\"]",
            "client_ip_header = \"a b\"",
            "client_ip_header = \"\"",
        ] {
            assert!(
                Config::from_toml(&format!("{base}{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }
}
