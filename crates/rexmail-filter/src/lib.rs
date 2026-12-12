//! Checks on mail that arrives from other servers: who sent it (SPF, DKIM,
//! DMARC, ARC, reverse DNS) and, built on that, how likely it is to be spam.

pub mod auth;
pub mod testdns;

pub use auth::{AuthFacts, Check, Dmarc, DmarcPolicy, Spf};
pub use mail_auth::MessageAuthenticator;

use std::net::IpAddr;

/// How the filter treats incoming mail.
#[derive(Debug, Clone)]
pub struct FilterConfig {
    /// The name in our `Authentication-Results` headers.
    pub hostname: String,
    /// Refuse mail that fails DMARC when its domain asks for `p=reject`.
    pub honor_dmarc_reject: bool,
}

/// What to do with a message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// Deliver it, with these header lines added at the top.
    Accept { headers: String },
    /// Refuse it during the SMTP transaction with this reply.
    Reject {
        code: u16,
        enhanced: &'static str,
        text: String,
    },
}

/// The checks' findings and the decision.
#[derive(Debug, Clone)]
pub struct Verdict {
    pub auth: AuthFacts,
    pub action: Action,
}

/// Runs the checks; one per server, shared by all connections.
pub struct Filter {
    resolver: MessageAuthenticator,
    config: FilterConfig,
}

impl Filter {
    pub fn new(resolver: MessageAuthenticator, config: FilterConfig) -> Self {
        Self { resolver, config }
    }

    /// Uses the system's DNS settings.
    pub fn with_system_dns(config: FilterConfig) -> std::io::Result<Self> {
        let resolver = MessageAuthenticator::new_system_conf()
            .map_err(|e| std::io::Error::other(e.to_string()))?;
        Ok(Self::new(resolver, config))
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
        let action = if self.config.honor_dmarc_reject
            && auth.dmarc == Dmarc::Fail
            && auth.dmarc_policy == DmarcPolicy::Reject
            && !auth.arc_pass
        {
            Action::Reject {
                code: 550,
                enhanced: "5.7.1",
                text: format!(
                    "the domain {} asks that mail failing its DMARC checks be refused",
                    auth.from_domain
                ),
            }
        } else {
            Action::Accept {
                headers: auth.header.clone(),
            }
        };
        Verdict { auth, action }
    }

    /// The message without `Authentication-Results` headers that claim to
    /// be ours.
    pub fn strip_forged(&self, raw: &[u8]) -> Vec<u8> {
        auth::strip_forged(raw, &self.config.hostname)
    }
}
