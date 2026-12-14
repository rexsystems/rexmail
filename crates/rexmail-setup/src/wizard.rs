//! `rexmail setup`: the questions, in order, and what happens after each.

use crate::checks::{self, Provider, Status};
use crate::cloudflare::{self, Cloudflare};
use crate::plan::{self, Change, ChangeKind, Wanted};
use crate::records::Record;
use anyhow::{Context, Result, bail};
use console::style;
use dialoguer::{Confirm, Input, Password, theme::ColorfulTheme};
use rexmail_autoconfig::Services;
use rexmail_config::Config;
use rexmail_store::{Store, StoreError};
use std::io::IsTerminal;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum DnsMode {
    /// Find out from the domain's name servers.
    Auto,
    /// Set the records through the Cloudflare API.
    Cloudflare,
    /// Only print the records, to add by hand.
    Manual,
}

/// Options for `rexmail setup`. Anything left out is asked for, or found
/// automatically.
#[derive(Debug, Clone, clap::Args)]
pub struct SetupArgs {
    /// The domain to receive mail for, for example example.com.
    #[arg(long)]
    pub domain: Option<String>,
    /// Public name of this server [default: mail.<domain>].
    #[arg(long)]
    pub hostname: Option<String>,
    /// The first account; it also gets the DMARC reports
    /// [default: admin@<domain>].
    #[arg(long)]
    pub admin: Option<String>,
    /// Where mail and the database are kept.
    #[arg(long, env = "REXMAIL_DATA_DIR")]
    pub data_dir: Option<PathBuf>,
    /// How to publish the DNS records.
    #[arg(long, value_enum, default_value_t = DnsMode::Auto)]
    pub dns: DnsMode,
    /// Cloudflare API token limited to the domain's zone. Prefer the
    /// environment variable, so it doesn't end up in shell history.
    #[arg(long, env = "REXMAIL_CLOUDFLARE_TOKEN", hide_env_values = true)]
    pub cloudflare_token: Option<String>,
    /// This server's public IPv4 address [default: found automatically].
    #[arg(long)]
    pub ipv4: Option<Ipv4Addr>,
    /// This server's public IPv6 address [default: found automatically].
    #[arg(long)]
    pub ipv6: Option<Ipv6Addr>,
    /// Don't publish an IPv6 address even if the server has one.
    #[arg(long)]
    pub no_ipv6: bool,
    /// Skip the checks on this server.
    #[arg(long)]
    pub skip_checks: bool,
    /// Apply the DNS changes without asking. Records that point somewhere
    /// else are still left alone unless --replace-existing is given too.
    #[arg(short, long)]
    pub yes: bool,
    /// Also replace DNS records that point somewhere else, such as an MX
    /// record for another mail provider.
    #[arg(long)]
    pub replace_existing: bool,
    /// Never ask; use the options and defaults.
    #[arg(long)]
    pub non_interactive: bool,
    /// Cloudflare API address (for tests).
    #[arg(long, hide = true)]
    pub cloudflare_api: Option<String>,
    /// You have read Let's Encrypt's Subscriber Agreement and agree to it.
    /// Needed to get certificates when setup runs without questions.
    #[arg(long)]
    pub agree_letsencrypt_terms: bool,
    /// Don't set up automatic certificates.
    #[arg(long)]
    pub no_certificate: bool,
    /// ACME directory (for tests and other certificate authorities).
    #[arg(long, hide = true)]
    pub acme_directory: Option<String>,
    /// Extra root certificate to trust for the ACME directory (for tests).
    #[arg(long, hide = true)]
    pub acme_root: Option<PathBuf>,
    /// Where to answer the certificate challenge (for tests).
    #[arg(long, hide = true)]
    pub acme_challenge: Option<std::net::SocketAddr>,
}

struct Ui {
    interactive: bool,
    theme: ColorfulTheme,
}

impl Ui {
    fn ask(
        &self,
        prompt: &str,
        given: Option<String>,
        default: Option<String>,
        check: fn(&str) -> Result<String, String>,
    ) -> Result<String> {
        if let Some(v) = given {
            return check(&v).map_err(anyhow::Error::msg);
        }
        if !self.interactive {
            let Some(d) = default else {
                bail!("{prompt}: missing; pass it as an option");
            };
            return check(&d).map_err(anyhow::Error::msg);
        }
        let mut input = Input::<String>::with_theme(&self.theme)
            .with_prompt(prompt)
            .validate_with(|s: &String| check(s).map(|_| ()));
        if let Some(d) = default {
            input = input.default(d);
        }
        let v = input.interact_text()?;
        check(&v).map_err(anyhow::Error::msg)
    }

    fn confirm(&self, prompt: &str, default: bool) -> Result<bool> {
        if !self.interactive {
            return Ok(default);
        }
        Ok(Confirm::with_theme(&self.theme)
            .with_prompt(prompt)
            .default(default)
            .interact()?)
    }

    fn secret(&self, prompt: &str) -> Result<Option<String>> {
        if !self.interactive {
            return Ok(None);
        }
        let v = Password::with_theme(&self.theme)
            .with_prompt(prompt)
            .allow_empty_password(true)
            .interact()?;
        Ok(Some(v).filter(|s| !s.trim().is_empty()))
    }
}

fn heading(n: u32, text: &str) {
    println!();
    println!(
        "{} {}",
        style(format!("{n}.")).cyan().bold(),
        style(text).bold()
    );
}

fn line(mark: &str, text: impl std::fmt::Display) {
    println!("   {mark} {text}");
}

fn ok() -> String {
    style("✓").green().to_string()
}

fn warn() -> String {
    style("!").yellow().bold().to_string()
}

fn fail() -> String {
    style("✗").red().bold().to_string()
}

/// A domain name made of plain letters, digits and hyphens (IDNs in their
/// xn-- form), with at least two labels.
pub fn check_domain(s: &str) -> Result<String, String> {
    let d = s.trim().trim_end_matches('.').to_lowercase();
    let labels: Vec<&str> = d.split('.').collect();
    let good = d.len() <= 253
        && labels.len() >= 2
        && labels.iter().all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
        && !labels
            .last()
            .is_some_and(|l| l.bytes().all(|b| b.is_ascii_digit()));
    if good {
        Ok(d)
    } else {
        Err(format!("{s:?} is not a domain name like example.com"))
    }
}

fn check_address(s: &str) -> Result<String, String> {
    let s = s.trim().to_lowercase();
    match s.rsplit_once('@') {
        Some((local, domain))
            if !local.is_empty()
                && local.len() <= 64
                && local
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_+".contains(&b))
                && check_domain(domain).is_ok() =>
        {
            Ok(s)
        }
        _ => Err(format!("{s:?} is not an address like admin@example.com")),
    }
}

pub async fn run(args: SetupArgs, config_path: &Path) -> Result<()> {
    let interactive =
        !args.non_interactive && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let ui = Ui {
        interactive,
        theme: ColorfulTheme::default(),
    };

    println!();
    println!("{}", style("  rexmail setup  ").black().on_cyan().bold());
    println!("  Your own mail server, step by step. Nothing changes until you say yes.");

    // 1. The domain.
    heading(1, "Your domain");
    let domain = ui.ask("Mail domain", args.domain.clone(), None, check_domain)?;
    let hostname = ui.ask(
        "Name of this server",
        args.hostname.clone(),
        Some(format!("mail.{domain}")),
        check_domain,
    )?;
    let admin = ui.ask(
        "First account",
        args.admin.clone(),
        Some(format!("admin@{domain}")),
        check_address,
    )?;
    if rexmail_store::domain_of(&admin) != domain {
        bail!("the first account must be an address at {domain}");
    }

    // 2. Checks.
    let resolver = checks::resolver().context("cannot set up a DNS resolver")?;
    let mut outside = if args.skip_checks && args.ipv4.is_some() {
        checks::Outside::default()
    } else {
        checks::look_from_outside().await
    };
    if args.ipv4.is_some() {
        outside.ipv4 = args.ipv4;
    }
    if args.ipv6.is_some() {
        outside.ipv6 = args.ipv6;
    }
    if args.no_ipv6 {
        outside.ipv6 = None;
    }
    if !args.skip_checks {
        heading(2, "Checking this server");
        let results = checks::run(&resolver, &hostname, &outside).await;
        let mut failed = false;
        for c in &results {
            let mark = match c.status {
                Status::Ok => ok(),
                Status::Warn => warn(),
                Status::Fail => {
                    failed = true;
                    fail()
                }
                Status::Unknown => style("?").dim().to_string(),
            };
            line(&mark, format!("{}: {}", c.name, style(&c.detail).dim()));
            if let Some(fix) = &c.fix {
                for (i, l) in wrap(fix, 84).iter().enumerate() {
                    let label = if i == 0 { "fix:" } else { "    " };
                    println!("       {} {l}", style(label).yellow());
                }
            }
        }
        if failed && !ui.confirm("Some checks failed. Go on anyway?", false)? && interactive {
            bail!("stopped so you can fix the checks first; run rexmail setup again after");
        }
    }

    // 3. Config, domain, first account and keys.
    heading(3, "Config and first account");
    let config = write_config(&ui, config_path, &hostname, args.data_dir.as_deref())?;
    line(&ok(), format!("config in {}", config_path.display()));
    let store = Store::open(&config.server.data_dir)
        .with_context(|| format!("opening {}", config.server.data_dir.display()))?;
    match store.add_domain(&domain) {
        Ok(()) | Err(StoreError::Exists(_)) => {}
        Err(e) => return Err(e.into()),
    }
    let password = if store.account_by_address(&admin)?.is_some() {
        line(
            &ok(),
            format!("{admin} already exists; its password stays the same"),
        );
        None
    } else {
        let pw = rexmail_auth::generate_password()?;
        store.create_account(&admin, &rexmail_auth::hash_password(&pw)?)?;
        line(&ok(), format!("created {admin}"));
        Some(pw)
    };
    // The first account runs the web panel.
    if let Some(acc) = store.account_by_address(&admin)? {
        store.set_role(acc.id, rexmail_store::Role::Admin)?;
    }
    let keys = rexmail_mailauth::ensure_keys(&store, &domain, rexmail_store::now())?;
    let selectors: Vec<_> = keys
        .iter()
        .map(|k| format!("{} ({})", k.selector, k.algorithm))
        .collect();
    line(&ok(), format!("DKIM keys: {}", selectors.join(", ")));

    // 4. DNS.
    heading(4, "DNS records");
    // Reports go where the panel says the domain collects them, or else
    // to the admin.
    let reports = store
        .dmarc_report_address(&domain)?
        .unwrap_or_else(|| admin.clone());
    // A logo set in the panel is published too.
    let bimi = match store.bimi(&domain)? {
        Some(b) => plan::bimi_logo_url(&b, &config.web.url(&hostname), &domain)
            .map(|logo| (logo, b.vmc_url)),
        None => None,
    };
    let wanted = plan::wanted_records(&Wanted {
        domain: &domain,
        hostname: &hostname,
        keys: &keys,
        dmarc_reports: Some(&reports),
        ipv4: outside.ipv4,
        ipv6: outside.ipv6,
        services: &Services::from_config(&config),
        bimi: bimi
            .as_ref()
            .map(|(logo, certificate)| (logo.as_str(), certificate.as_str())),
    });
    let mode = match args.dns {
        DnsMode::Auto => {
            let ns = checks::name_servers(&resolver, &domain).await;
            match checks::provider_from_ns(&ns) {
                Provider::Cloudflare => {
                    line(&ok(), "the domain's DNS is at Cloudflare");
                    DnsMode::Cloudflare
                }
                Provider::Other(name) => {
                    line(
                        &warn(),
                        format!("the domain's DNS is at {name}; rexmail can't change it there yet"),
                    );
                    DnsMode::Manual
                }
                Provider::Unknown => DnsMode::Manual,
            }
        }
        m => m,
    };
    let mut dns_done = false;
    if mode == DnsMode::Cloudflare {
        dns_done = cloudflare_dns(&ui, &args, &domain, &wanted).await?;
    }
    if !dns_done {
        print_manual(&wanted);
    }

    // 5. Certificate.
    heading(5, "Certificate");
    let cert_ready = certificate(&ui, &args, config_path, &config, &hostname, &admin).await?;

    // 6. Done.
    heading(6, "Ready");
    if let Some(pw) = password {
        line(&ok(), format!("{} {admin}", style("account:").bold()));
        line(
            &ok(),
            format!(
                "{} {}",
                style("password:").bold(),
                style(&pw).yellow().bold()
            ),
        );
        println!("       shown only once; put it in your password manager now");
    }
    println!();
    println!("   Start the server:  {}", style("rexmail serve").cyan());
    println!(
        "   In a mail app use {hostname}, IMAP port 993 and SMTP port 465, both with SSL/TLS."
    );
    println!(
        "   Most apps find these on their own from your address, once the DNS records are live."
    );
    println!("   For an iPhone, iPad or Mac there is a ready-made profile in the web panel.");
    if !cert_ready && config.tls.cert.is_none() {
        println!(
            "   Until there is a real certificate, mail apps will warn about the\n   \
             self-signed one. Run rexmail setup again to set one up."
        );
    }
    println!();
    Ok(())
}

/// Sets up automatic certificates. Returns true when the server will have a
/// real certificate (now, or as soon as `rexmail serve` gets one).
async fn certificate(
    ui: &Ui,
    args: &SetupArgs,
    config_path: &Path,
    config: &Config,
    hostname: &str,
    admin: &str,
) -> Result<bool> {
    if config.tls.cert.is_some() {
        line(&ok(), "using the certificate set in [tls]");
        return Ok(true);
    }
    if args.no_certificate {
        line(
            &warn(),
            "skipped; mail apps will warn about the self-signed one",
        );
        return Ok(false);
    }
    let directory = args
        .acme_directory
        .clone()
        .or_else(|| config.tls.acme_directory.clone())
        .unwrap_or_else(|| rexmail_acme::LETS_ENCRYPT.to_owned());
    let challenge = args
        .acme_challenge
        .or(config.tls.acme_challenge)
        .unwrap_or(rexmail_acme::CHALLENGE_PORT_443);
    let mut acme = rexmail_acme::Acme::new(&config.server.data_dir, &directory, challenge);
    acme.extra_root = args.acme_root.clone();
    let ca = if directory == rexmail_acme::LETS_ENCRYPT {
        "Let's Encrypt".to_owned()
    } else {
        let host = directory
            .trim_start_matches("https://")
            .split(['/', ':'])
            .next()
            .unwrap_or(&directory);
        format!("the certificate authority at {host}")
    };

    if !acme.has_account() {
        if !ui.interactive && !args.agree_letsencrypt_terms {
            line(
                &warn(),
                "no certificate yet: run setup in a terminal, or pass --agree-letsencrypt-terms",
            );
            return Ok(false);
        }
        let terms = match acme.terms_of_service().await {
            Ok(t) => t,
            Err(e) => {
                line(&fail(), format!("cannot reach {ca}: {e:#}"));
                return Ok(false);
            }
        };
        let mut lead = ca.clone();
        if let Some(first) = lead.get_mut(..1) {
            first.make_ascii_uppercase();
        }
        println!("   {lead} gives out free certificates that mail apps trust.");
        if let Some(t) = &terms {
            println!(
                "   To get them, you as this server's owner have to agree to its terms:\n   {}",
                style(t).cyan()
            );
        }
        let agreed = if args.agree_letsencrypt_terms {
            line(&ok(), "you agreed with --agree-letsencrypt-terms");
            true
        } else {
            ui.confirm(
                "Have you read these terms, and do you agree to them?",
                false,
            )?
        };
        if !agreed {
            line(
                &warn(),
                "no certificate; mail apps will warn until you add one or run setup again",
            );
            return Ok(false);
        }
        acme.create_account_after_owner_agreed(Some(admin))
            .await
            .with_context(|| format!("creating the account at {ca}"))?;
        line(&ok(), format!("account at {ca} created for {admin}"));
    }

    enable_acme(
        config_path,
        (directory != rexmail_acme::LETS_ENCRYPT).then_some(directory.as_str()),
        args.acme_challenge,
    )?;
    line(&ok(), "automatic certificates turned on in the config");

    if acme.has_certificate() && !acme.needs_renewal(rexmail_acme::now_unix()) {
        line(&ok(), format!("the certificate for {hostname} is current"));
        return Ok(true);
    }
    println!("   getting a certificate for {hostname}, this can take a minute…");
    match acme.issue(hostname).await {
        Ok(()) => {
            line(
                &ok(),
                format!("certificate for {hostname} saved; it renews by itself"),
            );
        }
        Err(e) => {
            line(&warn(), format!("not yet: {e:#}"));
            for l in wrap(
                "rexmail serve tries again every hour, so this fixes itself once the DNS \
                 records are live and port 443 is reachable.",
                84,
            ) {
                println!("       {l}");
            }
        }
    }
    Ok(true)
}

/// Turns on `tls.acme` in the config file, keeping its comments.
fn enable_acme(
    path: &Path,
    directory: Option<&str>,
    challenge: Option<std::net::SocketAddr>,
) -> Result<()> {
    let text = std::fs::read_to_string(path)?;
    let cfg = Config::from_toml(&text)?;
    if cfg.tls.acme
        && cfg.tls.acme_directory.as_deref() == directory
        && (challenge.is_none() || cfg.tls.acme_challenge == challenge)
    {
        return Ok(());
    }
    let mut add = String::new();
    if !cfg.tls.acme {
        add.push_str("acme = true                    # automatic certificates (ACME)\n");
    }
    if let Some(d) = directory.filter(|_| cfg.tls.acme_directory.is_none()) {
        add.push_str(&format!("acme_directory = {}\n", serde_json::to_string(d)?));
    }
    if let Some(c) = challenge.filter(|_| cfg.tls.acme_challenge.is_none()) {
        add.push_str(&format!("acme_challenge = \"{c}\"\n"));
    }
    let mut lines: Vec<&str> = text.lines().collect();
    let new = match lines.iter().position(|l| l.trim() == "[tls]") {
        Some(i) => {
            lines.insert(i + 1, add.trim_end());
            lines.join("\n") + "\n"
        }
        None => format!("{}\n[tls]\n{add}", text.trim_end()),
    };
    Config::from_toml(&new).context("could not turn on automatic certificates")?;
    std::fs::write(path, new).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Writes a new config, or reuses the one that's there when it is for the
/// same server.
fn write_config(ui: &Ui, path: &Path, hostname: &str, data_dir: Option<&Path>) -> Result<Config> {
    if path.exists() {
        let existing = Config::load(path)?;
        if existing.server.hostname == hostname {
            return Ok(existing);
        }
        let question = format!(
            "{} is set up for {}. Replace it with a config for {hostname}?",
            path.display(),
            existing.server.hostname
        );
        if !ui.interactive || !ui.confirm(&question, false)? {
            bail!(
                "{} is already set up for {}; move it away to start over",
                path.display(),
                existing.server.hostname
            );
        }
    }
    let data_dir = match data_dir {
        Some(d) => d.to_path_buf(),
        None => {
            Config::from_toml(&format!("[server]\nhostname = \"{hostname}\"\n"))?
                .server
                .data_dir
        }
    };
    let text = config_text(hostname, &data_dir)?;
    let config = Config::from_toml(&text)?;
    config.validate()?;
    if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    std::fs::write(path, text).with_context(|| format!("writing {}", path.display()))?;
    Ok(config)
}

pub fn config_text(hostname: &str, data_dir: &Path) -> Result<String> {
    let dir = data_dir
        .to_str()
        .context("the data directory must be a UTF-8 path")?;
    // A JSON string is also a valid TOML basic string.
    let dir = serde_json::to_string(dir)?;
    Ok(format!(
        "# rexmail configuration, written by `rexmail setup`.\n\
         # Only server.hostname is required; everything else has a safe default.\n\
         \n\
         [server]\n\
         hostname = \"{hostname}\"\n\
         data_dir = {dir}\n\
         \n\
         [listen]\n\
         smtp = \"0.0.0.0:25\"          # mail from other servers\n\
         submission = \"0.0.0.0:587\"   # your apps and mail clients (STARTTLS)\n\
         submissions = \"0.0.0.0:465\"  # same, implicit TLS\n\
         imap = \"0.0.0.0:143\"\n\
         imaps = \"0.0.0.0:993\"\n\
         managesieve = \"0.0.0.0:4190\"  # filter scripts from mail apps\n\
         https = \"0.0.0.0:443\"       # web panel and webmail\n\
         http = \"0.0.0.0:80\"          # only sends browsers on to https\n\
         \n\
         [tls]\n\
         # Leave both out to use a self-signed certificate (testing only).\n\
         # cert = \"/etc/rexmail/fullchain.pem\"\n\
         # key = \"/etc/rexmail/privkey.pem\"\n"
    ))
}

/// Returns true when the records were handled through Cloudflare.
async fn cloudflare_dns(
    ui: &Ui,
    args: &SetupArgs,
    domain: &str,
    wanted: &[Record],
) -> Result<bool> {
    let token = match &args.cloudflare_token {
        Some(t) => t.clone(),
        None => {
            if !ui.interactive {
                line(
                    &warn(),
                    "no Cloudflare token given, so here are the records to add by hand",
                );
                return Ok(false);
            }
            println!();
            for l in cloudflare::token_instructions(domain).lines() {
                println!("   {l}");
            }
            println!();
            match ui.secret("Cloudflare API token (leave empty to add the records by hand)")? {
                Some(t) => t,
                None => return Ok(false),
            }
        }
    };
    let cf = Cloudflare::new(&token, args.cloudflare_api.as_deref())?;
    let zone = cf.find_zone(domain).await?;
    let existing = cf.records(&zone).await?;
    line(
        &ok(),
        format!(
            "read {} records from the {} zone",
            existing.len(),
            zone.name
        ),
    );

    let in_zone = |r: &Record| r.name == zone.name || r.name.ends_with(&format!(".{}", zone.name));
    let (inside, outside): (Vec<Record>, Vec<Record>) = wanted.iter().cloned().partition(in_zone);
    let changes = plan::plan(&inside, &existing);
    print_changes(&changes);
    if !outside.is_empty() {
        println!();
        line(
            &warn(),
            "these are outside the zone; add them where that name's DNS is:",
        );
        for r in &outside {
            println!("       {r}");
        }
    }

    let pending: Vec<&Change> = changes
        .iter()
        .filter(|c| c.kind != ChangeKind::Keep)
        .collect();
    if pending.is_empty() {
        line(&ok(), "DNS is already right; nothing to change");
        return Ok(true);
    }
    println!();
    if !args.yes && !ui.confirm("Apply these changes at Cloudflare?", true)? {
        line(
            &warn(),
            "nothing changed; here are the records to add by hand",
        );
        return Ok(false);
    }
    let mut changes = changes;
    for c in changes.iter_mut() {
        if c.kind == ChangeKind::Keep || !c.needs_confirmation {
            continue;
        }
        let yes = args.replace_existing || {
            if ui.interactive {
                println!();
                line(&warn(), capitalize(&c.why));
            }
            ui.interactive
                && ui.confirm(
                    &format!("Replace the {} record of {}?", c.new.kind, c.new.name),
                    false,
                )?
        };
        // A yes here is the owner's answer for this one record.
        c.needs_confirmation = !yes;
    }
    let applied = cf.apply(&zone, &changes, |_| false).await?;
    line(
        &ok(),
        format!(
            "Cloudflare updated: {} added, {} changed, {} removed",
            applied.created, applied.updated, applied.removed
        ),
    );
    for r in &applied.skipped {
        line(&warn(), format!("left as it was, so not set: {r}"));
    }
    Ok(true)
}

/// Splits text into lines of at most `width` characters, at spaces.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = vec![String::new()];
    for word in text.split_whitespace() {
        let cur = lines.last_mut().expect("never empty");
        if !cur.is_empty() && cur.chars().count() + 1 + word.chars().count() > width {
            lines.push(word.to_owned());
        } else {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(word);
        }
    }
    lines
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().chain(c).collect(),
        None => String::new(),
    }
}

fn print_changes(changes: &[Change]) {
    println!();
    for c in changes {
        let (mark, label) = match (c.kind, c.needs_confirmation) {
            (ChangeKind::Keep, _) => (style("=").dim().to_string(), style("keep").dim()),
            (ChangeKind::Create, _) => {
                (style("+").green().bold().to_string(), style("add").green())
            }
            (ChangeKind::Update, false) => {
                (style("~").cyan().bold().to_string(), style("change").cyan())
            }
            (ChangeKind::Update, true) => (warn(), style("replace").yellow()),
        };
        println!("   {mark} {:<8} {}", label, c.new);
        for old in &c.old {
            println!("     {:<8} {}", style("was").dim(), style(old).dim());
        }
        if !c.why.is_empty() {
            println!("     {:<8} {}", "", style(&c.why).dim().italic());
        }
    }
}

fn print_manual(wanted: &[Record]) {
    println!();
    println!("   Add these records at your DNS provider:");
    println!();
    for r in wanted {
        let value = match r.priority {
            Some(p) => format!("{p} {}", r.content),
            None if r.kind == "TXT" => format!("\"{}\"", r.content),
            None => r.content.clone(),
        };
        println!("   {:<5} {}", style(&r.kind).bold(), r.name);
        println!("         {value}");
    }
    println!();
    println!("   If the domain already has an SPF record (v=spf1), add \"mx\" to it");
    println!("   instead of making a second one.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn turns_on_acme_keeping_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("rexmail.toml");
        let text = config_text("mail.x.org", dir.path()).unwrap();
        std::fs::write(&path, &text).unwrap();
        enable_acme(&path, None, None).unwrap();
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains("# Leave both out"));
        assert!(Config::load(&path).unwrap().tls.acme);
        enable_acme(&path, None, None).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), after);

        let bare = dir.path().join("bare.toml");
        std::fs::write(&bare, "[server]\nhostname = \"mail.x.org\"\n").unwrap();
        let addr: std::net::SocketAddr = "127.0.0.1:4443".parse().unwrap();
        enable_acme(&bare, Some("https://ca.test/dir"), Some(addr)).unwrap();
        let cfg = Config::load(&bare).unwrap();
        assert!(cfg.tls.acme);
        assert_eq!(
            cfg.tls.acme_directory.as_deref(),
            Some("https://ca.test/dir")
        );
        assert_eq!(cfg.tls.acme_challenge, Some(addr));
    }

    #[test]
    fn wraps_at_spaces() {
        assert_eq!(wrap("aa bb cc", 5), ["aa bb", "cc"]);
        assert_eq!(wrap("", 5), [""]);
    }

    #[test]
    fn domains() {
        assert_eq!(check_domain("Example.COM.").unwrap(), "example.com");
        assert!(check_domain("mail.xn--bcher-kva.example").is_ok());
        for bad in [
            "example", "-a.com", "a..com", "a b.com", "1.2.3.4", "a_b.com",
        ] {
            assert!(check_domain(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn addresses() {
        assert_eq!(
            check_address(" Admin@Example.com ").unwrap(),
            "admin@example.com"
        );
        assert!(check_address("admin").is_err());
        assert!(check_address("a\"b@example.com").is_err());
    }

    #[test]
    fn config_text_is_valid() {
        let t = config_text("mail.example.com", Path::new("/data/with \"quote\"")).unwrap();
        let c = Config::from_toml(&t).unwrap();
        assert_eq!(c.server.hostname, "mail.example.com");
        assert_eq!(c.server.data_dir, Path::new("/data/with \"quote\""));
        assert!(c.listen.imaps.is_some());
    }
}
