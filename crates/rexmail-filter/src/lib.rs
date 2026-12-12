//! Checks on mail that arrives from other servers: who sent it (SPF, DKIM,
//! DMARC, ARC, reverse DNS) and, built on that, how likely it is to be spam.

pub mod auth;
pub mod bayes;
pub mod content;
pub mod spam;
pub mod testdns;

pub use auth::{AuthFacts, Check, Dmarc, DmarcPolicy, Spf};
pub use mail_auth::MessageAuthenticator;
pub use spam::Score;

use rexmail_store::Store;
use std::net::IpAddr;

/// How the filter treats incoming mail.
#[derive(Debug, Clone)]
pub struct FilterConfig {
    /// The name in our `Authentication-Results` headers.
    pub hostname: String,
    /// Refuse mail that fails DMARC when its domain asks for `p=reject`.
    pub honor_dmarc_reject: bool,
    /// Score messages for spam.
    pub spam: bool,
    /// Refuse messages scoring this much or more outright, unless a
    /// recipient allows the sender.
    pub reject_score: f64,
    /// DNS blocklists to ask about the sending server, such as
    /// `bl.example.net`. Empty by default: most lists have terms of use.
    pub blocklists: Vec<String>,
    /// Points for each blocklist that lists the sender.
    pub blocklist_points: f64,
}

impl FilterConfig {
    pub fn new(hostname: &str) -> Self {
        Self {
            hostname: hostname.to_owned(),
            honor_dmarc_reject: true,
            spam: true,
            reject_score: 20.0,
            blocklists: Vec::new(),
            blocklist_points: 3.0,
        }
    }
}

/// Why a message is refused during the SMTP transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    pub code: u16,
    pub enhanced: &'static str,
    pub text: String,
    /// A recipient's allow list can let the message in anyway.
    pub allow_list_overrides: bool,
}

impl Reject {
    pub fn reply(&self) -> String {
        format!("{} {} {}", self.code, self.enhanced, self.text)
    }
}

/// The checks' findings and the decision.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub auth: AuthFacts,
    pub spam: Option<Score>,
    /// Header lines to put at the top of the message.
    pub headers: String,
    pub reject: Option<Reject>,
    pub subject: String,
    /// The From header's address, for allow and block lists.
    pub sender: String,
}

/// Runs the checks; one per server, shared by all connections.
pub struct Filter {
    resolver: MessageAuthenticator,
    config: FilterConfig,
    /// Where Bayes keeps its counts; without it Bayes is skipped.
    store: Option<Store>,
}

impl Filter {
    pub fn new(resolver: MessageAuthenticator, config: FilterConfig) -> Self {
        Self {
            resolver,
            config,
            store: None,
        }
    }

    /// Uses the system's DNS settings.
    pub fn with_system_dns(config: FilterConfig) -> std::io::Result<Self> {
        let resolver = MessageAuthenticator::new_system_conf()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Self::new(resolver, config))
    }

    /// Lets Bayes read its counts from `store`.
    pub fn with_store(mut self, store: Store) -> Self {
        self.store = Some(store);
        self
    }

    pub fn config(&self) -> &FilterConfig {
        &self.config
    }

    /// Checks one message from `ip`, after the DATA command.
    pub async fn check(&self, ip: IpAddr, helo: &str, mail_from: &str, raw: &[u8]) -> Verdict {
        let auth = auth::authenticate(
            &self.resolver,
            &self.config.hostname,
            ip,
            helo,
            mail_from,
            raw,
        )
        .await;
        let content = content::read(raw, rexmail_store::now());
        let mut reject = None;
        if self.config.honor_dmarc_reject
            && auth.dmarc == Dmarc::Fail
            && auth.dmarc_policy == DmarcPolicy::Reject
            && !auth.arc_pass
        {
            reject = Some(Reject {
                code: 550,
                enhanced: "5.7.1",
                text: format!(
                    "the domain {} asks that mail failing its DMARC checks be refused",
                    auth.from_domain
                ),
                allow_list_overrides: false,
            });
        }

        let spam = if self.config.spam {
            Some(self.score(ip, &auth, &content).await)
        } else {
            None
        };
        if reject.is_none()
            && let Some(s) = &spam
            && s.total >= self.config.reject_score
        {
            reject = Some(Reject {
                code: 550,
                enhanced: "5.7.1",
                text: format!("this message looks like spam (score {:.1})", s.total),
                allow_list_overrides: true,
            });
        }

        let mut headers = auth.header.clone();
        if let Some(s) = &spam {
            headers.push_str(&s.headers());
        }
        Verdict {
            sender: if content.from_address.is_empty() {
                mail_from.to_ascii_lowercase()
            } else {
                content.from_address.clone()
            },
            subject: content.subject,
            auth,
            spam,
            headers,
            reject,
        }
    }

    async fn score(&self, ip: IpAddr, auth: &AuthFacts, content: &content::Content) -> Score {
        let mut rules = spam::rules(auth, content);
        for zone in spam::blocklisted(&self.resolver, ip, &self.config.blocklists).await {
            rules.push((spam::blocklist_rule(&zone), self.config.blocklist_points));
        }
        if let Some(store) = &self.store {
            let tokens = content.tokens.clone();
            let looked = store
                .run(move |st| {
                    Ok::<_, rexmail_store::StoreError>((
                        st.bayes_lookup(&tokens)?,
                        st.bayes_totals()?,
                    ))
                })
                .await;
            match looked {
                Ok((counts, totals)) => {
                    if let Some((name, points)) =
                        bayes::classify(&content.tokens, &counts, totals).and_then(bayes::points)
                    {
                        rules.push((name.to_owned(), points));
                    }
                }
                Err(e) => tracing::warn!("Bayes lookup failed: {e}"),
            }
        }
        Score::from_rules(rules)
    }

    /// The message without `Authentication-Results` headers that claim to
    /// be ours and without spam verdict headers.
    pub fn strip_forged(&self, raw: &[u8]) -> Vec<u8> {
        auth::strip_forged(raw, &self.config.hostname)
    }
}

/// Learns from Junk and read mail every hour and drops quarantined mail
/// after `quarantine_days`. Runs until the process ends.
pub async fn housekeeping(store: Store, quarantine_days: i64) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let res = store
            .run(move |st| {
                let mut learned = 0;
                // In rounds, so a big backlog doesn't hold the database.
                for _ in 0..20 {
                    let n = bayes::train(st, 500)?;
                    learned += n;
                    if n < 500 {
                        break;
                    }
                }
                let expired = st.quarantine_expire(quarantine_days * 86_400)?;
                Ok::<_, rexmail_store::StoreError>((learned, expired))
            })
            .await;
        match res {
            Ok((learned, expired)) if learned + expired > 0 => {
                tracing::info!(learned, expired, "spam filter housekeeping");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!("spam filter housekeeping failed: {e}"),
        }
    }
}
