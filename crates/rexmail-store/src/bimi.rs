//! BIMI (Brand Indicators for Message Identification): the logo mail apps
//! may show next to a domain's mail, and the mark certificate (VMC or CMC)
//! some of them ask for. The logo is either an SVG kept here and served
//! by the panel, or an address elsewhere. Checking the SVG lives in
//! rexmail-web; this only keeps what was checked.

use crate::{Result, Store, StoreError, now};
use rusqlite::{OptionalExtension, params};

pub(crate) const MIGRATION: &str = r#"
    CREATE TABLE bimi_settings (
        domain TEXT PRIMARY KEY REFERENCES domains(name) ON DELETE CASCADE,
        svg TEXT,
        logo_url TEXT NOT NULL DEFAULT '',
        vmc_url TEXT NOT NULL DEFAULT '',
        updated_at INTEGER NOT NULL
    );
"#;

/// Largest SVG logo kept, as BIMI asks.
pub const MAX_BIMI_SVG: usize = 32 * 1024;
/// Longest logo or certificate address.
pub const MAX_BIMI_URL: usize = 1000;

/// A domain's BIMI settings: one logo, uploaded or elsewhere, and an
/// optional certificate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Bimi {
    /// The uploaded logo, already checked.
    pub svg: Option<String>,
    /// The logo's address elsewhere, when it isn't uploaded.
    pub logo_url: String,
    /// The mark certificate's address; empty for none.
    pub vmc_url: String,
    pub updated_at: i64,
}

/// Checks an address that goes into the BIMI record: HTTPS, and nothing
/// that would break the record's `tag=value;` text.
pub fn check_bimi_url(url: &str, what: &str) -> Result<()> {
    let bad = |why: String| Err(StoreError::Invalid(why));
    if url.len() > MAX_BIMI_URL {
        return bad(format!("the {what} address is too long"));
    }
    if !url.to_ascii_lowercase().starts_with("https://") {
        return bad(format!("the {what} address must start with https://"));
    }
    if url
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || matches!(c, ';' | ',' | '"' | '\\'))
    {
        return bad(format!(
            "the {what} address can't have spaces, quotes, commas or semicolons in it"
        ));
    }
    let host = url[8..].split(['/', '?', '#']).next().unwrap_or_default();
    if host.is_empty() || host.contains('@') {
        return bad(format!("the {what} address has no server name"));
    }
    Ok(())
}

impl Bimi {
    /// Checks the settings: exactly one logo, and addresses that fit the
    /// record. The SVG itself must have been checked already.
    pub fn validate(&mut self) -> Result<()> {
        self.logo_url = self.logo_url.trim().to_owned();
        self.vmc_url = self.vmc_url.trim().to_owned();
        match (&self.svg, self.logo_url.is_empty()) {
            (Some(_), false) => {
                return Err(StoreError::Invalid(
                    "give an uploaded logo or a logo address, not both".into(),
                ));
            }
            (None, true) => return Err(StoreError::Invalid("a logo is needed".into())),
            (Some(svg), true) if svg.len() > MAX_BIMI_SVG => {
                return Err(StoreError::Invalid("the logo is larger than 32 KB".into()));
            }
            (Some(_), true) => {}
            (None, false) => check_bimi_url(&self.logo_url, "logo")?,
        }
        if !self.vmc_url.is_empty() {
            check_bimi_url(&self.vmc_url, "certificate")?;
        }
        Ok(())
    }
}

impl Store {
    /// A domain's BIMI settings, if it has any.
    pub fn bimi(&self, domain: &str) -> Result<Option<Bimi>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT svg, logo_url, vmc_url, updated_at FROM bimi_settings WHERE domain = ?1",
                [domain.to_lowercase()],
                |r| {
                    Ok(Bimi {
                        svg: r.get(0)?,
                        logo_url: r.get(1)?,
                        vmc_url: r.get(2)?,
                        updated_at: r.get(3)?,
                    })
                },
            )
            .optional()?)
    }

    /// Sets a domain's BIMI settings, checking them first.
    pub fn set_bimi(&self, domain: &str, b: &Bimi) -> Result<Bimi> {
        let domain = domain.trim().to_lowercase();
        if !self.is_local_domain(&domain)? {
            return Err(StoreError::NotFound(domain));
        }
        let mut b = b.clone();
        b.validate()?;
        b.updated_at = now();
        self.conn().execute(
            "INSERT INTO bimi_settings(domain, svg, logo_url, vmc_url, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(domain) DO UPDATE SET svg = excluded.svg,
                 logo_url = excluded.logo_url, vmc_url = excluded.vmc_url,
                 updated_at = excluded.updated_at",
            params![domain, b.svg, b.logo_url, b.vmc_url, b.updated_at],
        )?;
        Ok(b)
    }

    /// Removes a domain's BIMI settings. Returns whether it had any.
    pub fn delete_bimi(&self, domain: &str) -> Result<bool> {
        Ok(self.conn().execute(
            "DELETE FROM bimi_settings WHERE domain = ?1",
            [domain.to_lowercase()],
        )? > 0)
    }

    /// A domain's uploaded logo, for serving it.
    pub fn bimi_svg(&self, domain: &str) -> Result<Option<String>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT svg FROM bimi_settings WHERE domain = ?1",
                [domain.to_lowercase()],
                |r| r.get::<_, Option<String>>(0),
            )
            .optional()?
            .flatten())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn store() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let st = Store::open(d.path()).unwrap();
        st.add_domain("example.com").unwrap();
        (d, st)
    }

    #[test]
    fn urls_are_checked() {
        for ok in [
            "https://example.com/logo.svg",
            "https://cdn.example.com:8443/b/logo.svg?v=2",
        ] {
            check_bimi_url(ok, "logo").unwrap();
        }
        for bad in [
            "http://example.com/logo.svg",
            "https://",
            "https://example.com/a;b.svg",
            "https://example.com/a,b.svg",
            "https://example.com/a b.svg",
            "https://example.com/\"x",
            "https://u@example.com/x.svg",
            "ftp://example.com/x.svg",
        ] {
            assert!(check_bimi_url(bad, "logo").is_err(), "{bad}");
        }
        let long = format!("https://example.com/{}", "a".repeat(MAX_BIMI_URL));
        assert!(check_bimi_url(&long, "logo").is_err());
    }

    #[test]
    fn one_logo_is_needed() {
        let svg = Some("<svg/>".to_owned());
        let url = "https://example.com/l.svg".to_owned();
        assert!(Bimi::default().validate().is_err());
        assert!(
            Bimi {
                svg: svg.clone(),
                logo_url: url.clone(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Bimi {
                svg: Some("x".repeat(MAX_BIMI_SVG + 1)),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        assert!(
            Bimi {
                svg: svg.clone(),
                vmc_url: "http://example.com/vmc.pem".into(),
                ..Default::default()
            }
            .validate()
            .is_err()
        );
        Bimi {
            svg,
            vmc_url: " https://example.com/vmc.pem ".into(),
            ..Default::default()
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn settings_round_trip() {
        let (_d, st) = store();
        assert_eq!(st.bimi("example.com").unwrap(), None);
        let svg = Bimi {
            svg: Some("<svg><title>X</title></svg>".into()),
            ..Default::default()
        };
        assert!(st.set_bimi("other.org", &svg).is_err());
        let kept = st.set_bimi("Example.com", &svg).unwrap();
        assert!(kept.updated_at > 0);
        assert_eq!(st.bimi("example.com").unwrap(), Some(kept));
        assert_eq!(
            st.bimi_svg("example.com").unwrap().as_deref(),
            Some("<svg><title>X</title></svg>")
        );

        // Moving to a logo elsewhere drops the uploaded one.
        let url = Bimi {
            logo_url: "https://cdn.example.com/l.svg".into(),
            vmc_url: "https://cdn.example.com/vmc.pem".into(),
            ..Default::default()
        };
        st.set_bimi("example.com", &url).unwrap();
        assert_eq!(st.bimi_svg("example.com").unwrap(), None);
        assert_eq!(
            st.bimi("example.com").unwrap().unwrap().vmc_url,
            "https://cdn.example.com/vmc.pem"
        );

        assert!(st.delete_bimi("example.com").unwrap());
        assert!(!st.delete_bimi("example.com").unwrap());
        st.set_bimi("example.com", &svg).unwrap();
        st.delete_domain("example.com").unwrap();
        assert_eq!(st.bimi_svg("example.com").unwrap(), None);
    }
}
