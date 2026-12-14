//! The `rexmail` command: runs the server and manages domains and accounts.

mod health;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rexmail_config::Config;
use rexmail_store::Store;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

#[derive(Parser)]
#[command(
    name = "rexmail",
    version,
    about = "A fast, secure, self-hosted mail server"
)]
struct Cli {
    /// Path to the config file.
    #[arg(
        short,
        long,
        global = true,
        env = "REXMAIL_CONFIG",
        default_value = "/etc/rexmail/rexmail.toml"
    )]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Set up a new mail server step by step: checks, config, first
    /// account, DKIM keys and DNS records.
    Setup(Box<rexmail_setup::SetupArgs>),
    /// Run the mail server.
    Serve,
    /// Check that the config file is valid.
    CheckConfig,
    /// Check that the server running on this machine answers on every
    /// port. Docker's health check runs this.
    Healthcheck,
    /// Manage the domains this server receives mail for.
    #[command(subcommand)]
    Domain(DomainCmd),
    /// Manage mail accounts.
    #[command(subcommand)]
    User(UserCmd),
    /// Manage aliases (extra addresses that deliver to an account).
    #[command(subcommand)]
    Alias(AliasCmd),
    /// Copy mail from other IMAP servers, once or on a schedule.
    #[command(subcommand)]
    Sync(rexmail_sync::cli::SyncCmd),
    /// Back up and restore the server, domains and mailboxes.
    #[command(subcommand)]
    Backup(rexmail_backup::cli::BackupCmd),
}

#[derive(Subcommand)]
enum DomainCmd {
    /// Add a domain. Also makes its DKIM keys and shows the DNS records
    /// to publish.
    Add {
        domain: String,
    },
    List,
    /// Show the DNS records a domain needs.
    Dns {
        domain: String,
    },
}

#[derive(Subcommand)]
enum UserCmd {
    /// Create an account. Without --password-stdin a strong password is
    /// generated and printed once.
    Add {
        address: String,
        #[arg(long)]
        password_stdin: bool,
        /// Let this account manage the server in the web panel.
        #[arg(long)]
        admin: bool,
    },
    List,
    /// Let an account manage the server in the web panel, or stop it.
    Admin {
        address: String,
        #[arg(long)]
        remove: bool,
    },
    /// Turn off the second factor (authenticator code and passkeys) of an
    /// account that lost them, and sign it out everywhere.
    Reset2fa {
        address: String,
    },
    /// Set a new password.
    Passwd {
        address: String,
        #[arg(long)]
        password_stdin: bool,
    },
    Delete {
        address: String,
    },
}

#[derive(Subcommand)]
enum AliasCmd {
    /// Make mail to ALIAS go to the account TARGET.
    Add { alias: String, target: String },
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("REXMAIL_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();
    if let Err(e) = run(Cli::parse()).await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run(cli: Cli) -> Result<()> {
    if let Command::Setup(args) = cli.command {
        return rexmail_setup::run(*args, &cli.config).await;
    }
    // A new machine has no config or data yet.
    if let Command::Backup(rexmail_backup::cli::BackupCmd::RestoreServer(args)) = cli.command {
        return Ok(rexmail_backup::cli::restore_server(args).await?);
    }
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::CheckConfig => {
            println!("{} is valid", cli.config.display());
            Ok(())
        }
        Command::Healthcheck => health::check(&config).await,
        Command::Setup(_) => unreachable!("handled above"),
        Command::Serve => serve(config, cli.config.clone()).await,
        Command::Domain(cmd) => {
            let store = Store::open(&config.server.data_dir)?;
            match cmd {
                DomainCmd::Add { domain } => {
                    store.add_domain(&domain)?;
                    println!("added domain {domain}");
                    print_dns(&store, &config, &domain)?;
                }
                DomainCmd::Dns { domain } => {
                    if !store.is_local_domain(&domain)? {
                        bail!("{domain} is not a domain of this server");
                    }
                    print_dns(&store, &config, &domain)?;
                }
                DomainCmd::List => {
                    for d in store.domains()? {
                        println!("{d}");
                    }
                }
            }
            Ok(())
        }
        Command::User(cmd) => {
            let store = Store::open(&config.server.data_dir)?;
            match cmd {
                UserCmd::Add {
                    address,
                    password_stdin,
                    admin,
                } => {
                    let (password, generated) = get_password(password_stdin)?;
                    let acc =
                        store.create_account(&address, &rexmail_auth::hash_password(&password)?)?;
                    if admin {
                        store.set_role(acc.id, rexmail_store::Role::Admin)?;
                    }
                    println!(
                        "created {}{}",
                        acc.address,
                        if admin { " (admin)" } else { "" }
                    );
                    if generated {
                        println!("password: {password}");
                        println!("(shown only once; store it in your password manager)");
                    }
                }
                UserCmd::List => {
                    for a in store.account_infos()? {
                        let mut notes = Vec::new();
                        if a.role == rexmail_store::Role::Admin {
                            notes.push("admin");
                        }
                        if a.disabled {
                            notes.push("disabled");
                        }
                        if a.totp || a.passkeys > 0 {
                            notes.push("2FA");
                        }
                        if notes.is_empty() {
                            println!("{}", a.address);
                        } else {
                            println!("{}  ({})", a.address, notes.join(", "));
                        }
                    }
                }
                UserCmd::Admin { address, remove } => {
                    let acc = store
                        .account_by_address(&address)?
                        .with_context(|| format!("no account {address}"))?;
                    let role = if remove {
                        rexmail_store::Role::User
                    } else {
                        rexmail_store::Role::Admin
                    };
                    store.set_role(acc.id, role)?;
                    println!("{address} is now {}", role.as_str());
                }
                UserCmd::Reset2fa { address } => {
                    let acc = store
                        .account_by_address(&address)?
                        .with_context(|| format!("no account {address}"))?;
                    store.set_totp_secret(acc.id, None)?;
                    for p in store.passkeys(acc.id)? {
                        store.delete_passkey(acc.id, p.id)?;
                    }
                    store.delete_sessions_of(acc.id)?;
                    store.audit("cli", "account.reset_2fa", &address, "")?;
                    println!(
                        "second factor turned off for {address}; it was signed out everywhere"
                    );
                }
                UserCmd::Passwd {
                    address,
                    password_stdin,
                } => {
                    let (password, generated) = get_password(password_stdin)?;
                    store.set_password_hash(&address, &rexmail_auth::hash_password(&password)?)?;
                    if let Some(acc) = store.account_by_address(&address)? {
                        store.delete_sessions_of(acc.id)?;
                    }
                    println!("password changed for {address}");
                    if generated {
                        println!("password: {password}");
                    }
                }
                UserCmd::Delete { address } => {
                    store.delete_account(&address)?;
                    println!("deleted {address}");
                }
            }
            Ok(())
        }
        Command::Alias(AliasCmd::Add { alias, target }) => {
            let store = Store::open(&config.server.data_dir)?;
            store.add_alias(&alias, &target)?;
            println!("{alias} now delivers to {target}");
            Ok(())
        }
        Command::Sync(cmd) => {
            let store = Store::open(&config.server.data_dir)?;
            let sync = rexmail_sync::SyncService::open(store, &config.server.data_dir, "cli")?;
            Ok(rexmail_sync::cli::run(sync, cmd).await?)
        }
        Command::Backup(cmd) => {
            let store = Store::open(&config.server.data_dir)?;
            let backup = rexmail_backup::BackupService::open(
                store,
                &config.server.data_dir,
                Some(cli.config.clone()),
                &config.server.hostname,
            )?;
            Ok(rexmail_backup::cli::run(backup, cmd).await?)
        }
    }
}

fn get_password(from_stdin: bool) -> Result<(String, bool)> {
    if from_stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let pw = line.trim_end_matches(['\r', '\n']).to_owned();
        if pw.is_empty() {
            bail!("empty password on stdin");
        }
        Ok((pw, false))
    } else {
        Ok((rexmail_auth::generate_password()?, true))
    }
}

/// Makes the domain's DKIM keys if needed and prints its DNS records.
fn print_dns(store: &Store, config: &Config, domain: &str) -> Result<()> {
    let keys = rexmail_mailauth::ensure_keys(store, domain, rexmail_store::now())?;
    let records = rexmail_mailauth::recommended_records(domain, &config.server.hostname, &keys);
    println!();
    println!("Publish these DNS records for {domain}:");
    println!();
    for r in &records {
        let value = match r.priority {
            Some(p) => format!("{p} {}", r.value),
            None => format!("\"{}\"", r.value),
        };
        println!("  {:<4} {}", r.kind, r.name);
        println!("       {value}");
    }
    println!();
    println!("So mail apps find their settings on their own, also publish:");
    println!();
    let services = rexmail_autoconfig::Services::from_config(config);
    for r in rexmail_setup::plan::discovery_records(&domain.to_lowercase(), &services) {
        println!("  {:<5} {}", r.kind, r.name);
        match r.priority {
            Some(p) => println!("        {p} {}", r.content),
            None => println!("        {}", r.content),
        }
    }
    println!();
    println!(
        "Also point {} (A/AAAA) at this server, and ask your hosting provider",
        config.server.hostname
    );
    println!(
        "to set the reverse DNS (PTR) of the server's IP to {}.",
        config.server.hostname
    );
    Ok(())
}

async fn serve(config: Config, config_path: PathBuf) -> Result<()> {
    let store = Store::open(&config.server.data_dir)
        .with_context(|| format!("opening data dir {}", config.server.data_dir.display()))?;
    // Sync jobs and backups run on their own schedules.
    let sync = rexmail_sync::SyncService::open(store.clone(), &config.server.data_dir, "server")
        .context("opening the sync jobs")?;
    sync.start();
    let backup = rexmail_backup::BackupService::open(
        store.clone(),
        &config.server.data_dir,
        Some(config_path),
        &config.server.hostname,
    )
    .context("opening the backup settings")?;
    backup.start();
    // One certificate for every listener, swapped in place on renewal.
    let acme = rexmail_acme::from_config(&config);
    let (live, acme) = match (&config.tls.cert, &config.tls.key, acme) {
        (Some(cert), Some(key), _) => (
            rexmail_tls::LiveCert::new(rexmail_tls::load_certified_key(cert, key)?),
            None,
        ),
        (_, _, Some(acme)) => (
            rexmail_tls::LiveCert::new(rexmail_acme::initial_cert(&acme, &config.server.hostname)?),
            Some(acme),
        ),
        _ => {
            warn!("no TLS certificate configured: using a self-signed one; mail clients will warn");
            (
                rexmail_tls::LiveCert::new(rexmail_tls::self_signed_key(&config.server.hostname)?),
                None,
            )
        }
    };
    let tls = live.acceptor()?;
    // When the panel listens where the certificate authority checks, it
    // answers the check itself instead of the renewal binding the port.
    let challenges = match &acme {
        Some(a) if config.listen.https == Some(a.challenge_listen) => {
            Some(rexmail_acme::Challenges::default())
        }
        _ => None,
    };
    if let Some(mut acme) = acme {
        acme.shared = challenges.clone();
        tokio::spawn(rexmail_acme::keep_renewed(
            acme,
            config.server.hostname.clone(),
            live.clone(),
        ));
    }
    if store.domains()?.is_empty() {
        warn!("no domains configured yet: run `rexmail domain add example.com`");
    }
    let limits = &config.limits;
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        limits.auth_failures_per_ip,
        Duration::from_secs(limits.auth_block_seconds),
    ));
    let fc = &config.filter;
    let virus_scan = antivirus(&fc.antivirus)?;
    let delivery = Arc::new(rexmail_delivery::Delivery {
        // Mail sent from the webmail and the APIs is scanned like SMTP's.
        antivirus: virus_scan.clone(),
        // Push services may reach the server's admins through its pages
        // (RFC 8292 wants an https: or mailto: address).
        push_contact: Some(config.web.url(&config.server.hostname))
            .filter(|u| u.starts_with("https://"))
            .unwrap_or_else(|| format!("mailto:postmaster@{}", config.server.hostname)),
        // Links in list mail point at the panel.
        public_url: config.web.url(&config.server.hostname),
        lists: rexmail_delivery::lists::ListLimits {
            per_minute: config.lists.per_minute,
            max_per_hour: config.lists.max_per_hour,
            max_subscribers: config.lists.max_subscribers,
            max_per_account: config.lists.max_per_account,
        },
        ..rexmail_delivery::Delivery::new(store.clone(), &config.server.hostname)
    });
    let queue_wake = delivery.queue_wake.clone();
    let filter = if fc.check_senders || fc.spam {
        let f = rexmail_filter::Filter::with_system_dns(rexmail_filter::FilterConfig {
            hostname: config.server.hostname.clone(),
            honor_dmarc_reject: fc.check_senders && fc.honor_dmarc_reject,
            spam: fc.spam,
            reject_score: fc.reject_score,
            blocklists: fc.blocklists.clone(),
            blocklist_points: fc.blocklist_points,
        })?
        .with_store(store.clone());
        Some(Arc::new(f))
    } else {
        warn!("sender checks and the spam filter are switched off");
        None
    };
    let smtp = Arc::new(rexmail_smtp::SmtpContext {
        store: store.clone(),
        auth: auth.clone(),
        hostname: config.server.hostname.clone(),
        tls: Some(tls.clone()),
        max_message_size: limits.max_message_size,
        max_recipients: limits.max_recipients,
        timeout: Duration::from_secs(limits.smtp_timeout_seconds),
        max_connections: 1000,
        delivery: delivery.clone(),
        filter,
        greylist: fc.greylist.enabled.then(|| {
            let g = &fc.greylist;
            info!(
                "greylisting is on: new senders wait {} minutes",
                g.delay_minutes
            );
            rexmail_smtp::Greylist {
                delay: g.delay_minutes.saturating_mul(60),
                window: g.retry_window_hours.saturating_mul(3600),
                remember: g.remember_days.saturating_mul(86_400),
                skip_loopback: true,
            }
        }),
        antivirus: virus_scan,
    });

    let mut tasks = tokio::task::JoinSet::new();
    let smtp_listeners = [
        (config.listen.smtp, rexmail_smtp::Mode::Inbound, "smtp"),
        (
            config.listen.submission,
            rexmail_smtp::Mode::Submission,
            "submission",
        ),
        (
            config.listen.submissions,
            rexmail_smtp::Mode::SubmissionTls,
            "submissions",
        ),
    ];
    for (addr, mode, name) in smtp_listeners {
        let Some(addr) = addr else { continue };
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr} for {name}"))?;
        info!("{name} listening on {addr}");
        let ctx = smtp.clone();
        tasks.spawn(async move { (name, rexmail_smtp::serve(listener, mode, ctx).await) });
    }
    let imap = Arc::new(rexmail_imap::ImapContext {
        store: store.clone(),
        auth: auth.clone(),
        hostname: config.server.hostname.clone(),
        tls: Some(tls.clone()),
        timeout: Duration::from_secs(limits.imap_timeout_seconds),
        max_message_size: limits.max_message_size,
        max_connections: 2000,
    });
    for (addr, implicit_tls, name) in [
        (config.listen.imap, false, "imap"),
        (config.listen.imaps, true, "imaps"),
    ] {
        let Some(addr) = addr else { continue };
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr} for {name}"))?;
        info!("{name} listening on {addr}");
        let ctx = imap.clone();
        tasks.spawn(async move { (name, rexmail_imap::serve(listener, implicit_tls, ctx).await) });
    }
    if let Some(addr) = config.listen.managesieve {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr} for managesieve"))?;
        info!("managesieve listening on {addr}");
        let ctx = Arc::new(rexmail_managesieve::SieveContext {
            store: store.clone(),
            auth: auth.clone(),
            hostname: config.server.hostname.clone(),
            tls: Some(tls.clone()),
            timeout: Duration::from_secs(limits.imap_timeout_seconds),
            max_connections: 500,
        });
        tasks.spawn(async move {
            (
                "managesieve",
                rexmail_managesieve::serve(listener, ctx).await,
            )
        });
    }
    let monitor = Arc::new(rexmail_web::Monitor::new(store.clone(), Some(live.clone())));
    let public_url = config.web.url(&config.server.hostname);
    if let Some(addr) = config.listen.https {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr} for the web panel"))?;
        info!("web panel listening on {addr} ({public_url})");
        let mut web = rexmail_web::WebContext::new(
            store.clone(),
            auth.clone(),
            &config.server.hostname,
            &public_url,
        );
        web.live_cert = Some(live.clone());
        web.delivery = delivery.clone();
        web.max_message_size = limits.max_message_size;
        web.listeners = listener_list(&config);
        web.services = rexmail_autoconfig::Services::from_config(&config);
        let dav = rexmail_dav::Dav::open(
            &config.server.data_dir,
            store.clone(),
            auth.clone(),
            Some(delivery.clone()),
        )
        .context("cannot open the calendar and contacts database")?;
        let dav = Arc::new(dav);
        dav.spawn_sweeper();
        web.dav = Some(dav);
        web.sync = Some(sync.clone());
        web.backup = Some(backup.clone());
        web.logs = config.logs.clone();
        web.monitor = monitor.clone();
        if let Some(o) = &config.web.oidc {
            let secret = o
                .client_secret()
                .context("cannot read web.oidc.client_secret_file")?;
            if secret.is_none() {
                bail!(
                    "web.oidc needs a client secret: set client_secret_file or REXMAIL_OIDC_CLIENT_SECRET"
                );
            }
            info!("single sign-on through {}", o.issuer);
            web.oidc = Some(Arc::new(rexmail_web::oidc::Oidc::new(o.clone(), secret)));
        }
        web.ai = Arc::new(rexmail_web::Ai::from_config(&config.ai));
        let app = rexmail_web::router(Arc::new(web));
        let acceptor = rexmail_web::https_config(rexmail_acme::HttpsCerts {
            live: live.clone(),
            challenges: challenges.clone(),
        })?;
        let behind = config.web.clone();
        tasks.spawn(async move {
            (
                "https",
                rexmail_web::serve_https_behind(listener, acceptor, app, behind).await,
            )
        });
    }
    if let Some(addr) = config.listen.http {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr} for http"))?;
        info!("http listening on {addr} (sends browsers to https)");
        let url = public_url.clone();
        tasks.spawn(async move { ("http", rexmail_web::http_redirect(listener, url).await) });
    }
    if tasks.is_empty() {
        bail!("no listeners enabled in [listen]");
    }
    if let Some(addr) = config.listen.metrics {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on {addr} for metrics"))?;
        info!("metrics listening on {addr}");
        if !addr.ip().is_loopback() {
            warn!("anyone who can reach {addr} can read the metrics: keep it on a private network");
        }
        let monitor = monitor.clone();
        tasks.spawn(async move {
            (
                "metrics",
                rexmail_web::serve_monitoring(listener, monitor).await,
            )
        });
    }
    let queue = Arc::new(rexmail_queue::QueueContext {
        store: store.clone(),
        hostname: config.server.hostname.clone(),
        resolver: rexmail_queue::Resolver::system().context("cannot set up DNS resolver")?,
        timeout: Duration::from_secs(60),
        concurrency: 32,
        wake: queue_wake,
        relay_tls: None,
        dane: if config.tls.dane {
            Some(Arc::new(
                rexmail_queue::dane::Dane::system().context("cannot set up DNSSEC resolver")?,
            ))
        } else {
            None
        },
        tls_reports: config.tls.reports,
        tls_report_rua: None,
        webhook_wake: Some(delivery.webhook_wake.clone()),
    });
    if config.tls.reports {
        tokio::spawn(tls_reports(queue.clone(), delivery.clone()));
    }
    tokio::spawn(rexmail_queue::run(queue));
    tokio::spawn(maintenance(store.clone(), config.logs.clone()));
    tokio::spawn(delivery.clone().send_later_loop());
    tokio::spawn(delivery.clone().webhook_loop());
    tokio::spawn(delivery.clone().push_loop());
    tokio::spawn(delivery.clone().list_loop());
    if config.filter.spam {
        tokio::spawn(rexmail_filter::housekeeping(
            store.clone(),
            config.filter.quarantine_days,
            rexmail_filter::notify::Notices {
                hostname: config.server.hostname.clone(),
                url: public_url.clone(),
            },
        ));
    }
    info!(
        "rexmail {} running as {}",
        env!("CARGO_PKG_VERSION"),
        config.server.hostname
    );

    tokio::select! {
        Some(res) = tasks.join_next() => {
            if let Ok((name, Err(e))) = res {
                error!("{name} listener stopped: {e}");
            }
            bail!("a listener stopped");
        }
        _ = stop_asked() => {
            info!("shutting down");
            Ok(())
        }
    }
}

/// Waits for Ctrl+C, or for the SIGTERM that systemd and Docker send.
async fn stop_asked() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

/// The listeners that are on, for the panel's overview.
fn listener_list(config: &Config) -> Vec<(String, std::net::SocketAddr)> {
    let l = &config.listen;
    [
        ("SMTP", l.smtp),
        ("Submission", l.submission),
        ("Submission (TLS)", l.submissions),
        ("IMAP", l.imap),
        ("IMAP (TLS)", l.imaps),
        ("ManageSieve", l.managesieve),
        ("HTTPS", l.https),
        ("HTTP", l.http),
        ("Metrics", l.metrics),
    ]
    .into_iter()
    .filter_map(|(name, addr)| Some((name.to_owned(), addr?)))
    .collect()
}

/// Hourly cleanup: expired panel sessions, uploads nobody used, old
/// change history, expired records of whom an away reply went to,
/// MTA-STS policies past their max_age, sends older than a day, room
/// bookings that ended a month ago, temporary aliases whose time is up and
/// log entries past their days.
/// Sends yesterday's TLS reports (RFC 8460) once the day is over:
/// HTTPS ones directly, mail ones signed and queued like any other mail.
async fn tls_reports(
    queue: Arc<rexmail_queue::QueueContext>,
    delivery: Arc<rexmail_delivery::Delivery>,
) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let d = delivery.clone();
        let mail = move |r: rexmail_queue::tlsrpt::MailReport| -> Result<(), String> {
            let st = &d.store;
            let from = format!("tls-reports@{}", d.hostname);
            // Sign as the hosted domain the server's name belongs to.
            let mut sign_as = d.hostname.as_str();
            let mut candidate = d.hostname.as_str();
            loop {
                if st.accepts_domain(candidate).unwrap_or(false) {
                    sign_as = candidate;
                    break;
                }
                match candidate.split_once('.') {
                    Some((_, rest)) if rest.contains('.') => candidate = rest,
                    _ => break,
                }
            }
            let received = d.received("localhost", "TLSRPT", 0);
            d.finish(
                st,
                &from,
                &[rexmail_delivery::Recipient::Remote(r.to)],
                &received,
                &r.message,
                Some(sign_as),
                None,
                rexmail_delivery::Source::default(),
            )
            .map(|_| ())
            .map_err(|e| e.to_string())
        };
        rexmail_queue::tlsrpt::send_due(&queue, &mail).await;
    }
}

async fn maintenance(store: Store, logs: rexmail_config::LogsConfig) {
    let mut tick = tokio::time::interval(Duration::from_secs(3600));
    loop {
        tick.tick().await;
        let logs = logs.clone();
        let done = store
            .run(move |st| {
                st.sieve_seen_expire()?;
                st.mta_sts_expire()?;
                st.send_events_expire()?;
                st.resource_bookings_expire()?;
                st.sweep_aliases()?;
                Ok::<_, rexmail_store::StoreError>((
                    st.delete_expired_sessions()?,
                    // Uploads live a day, as RFC 8620 suggests at least an hour.
                    st.sweep_uploads(24 * 3600)?,
                    // A month of changes lets apps that were offline catch up.
                    st.prune_changes(30 * 24 * 3600)?,
                    st.expire_logs(logs.delivery_days, logs.login_days, logs.audit_days)?
                        + st.expire_dmarc_reports(logs.dmarc_report_days)?,
                ))
            })
            .await;
        match done {
            Ok((s, u, c, l)) if s + u + c + l > 0 => {
                info!(
                    "cleanup: {s} sessions, {u} uploads, {c} old changes, {l} log entries and reports removed"
                )
            }
            Ok(_) => {}
            Err(e) => warn!("cleanup failed: {e}"),
        }
    }
}

/// The virus scanner from the config, when it's switched on.
fn antivirus(
    c: &rexmail_config::AntivirusConfig,
) -> anyhow::Result<Option<rexmail_smtp::Antivirus>> {
    if !c.enabled {
        return Ok(None);
    }
    let addr = rexmail_filter::antivirus::ClamdAddr::parse(&c.clamd).map_err(anyhow::Error::msg)?;
    info!("scanning mail for viruses with clamd at {addr}");
    Ok(Some(rexmail_smtp::Antivirus {
        clamd: rexmail_filter::antivirus::Clamd::new(addr, Duration::from_secs(c.timeout_seconds)),
        retry_on_error: c.on_error != "accept",
    }))
}
