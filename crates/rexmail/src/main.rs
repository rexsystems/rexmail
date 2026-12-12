//! The `rexmail` command: runs the server and manages domains and accounts.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use rexmail_config::Config;
use rexmail_store::Store;
use std::{path::PathBuf, sync::Arc, time::Duration};
use tokio::net::TcpListener;
use tracing::{error, info, warn};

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
    /// Run the mail server.
    Serve,
    /// Check that the config file is valid.
    CheckConfig,
    /// Manage the domains this server receives mail for.
    #[command(subcommand)]
    Domain(DomainCmd),
    /// Manage mail accounts.
    #[command(subcommand)]
    User(UserCmd),
    /// Manage aliases (extra addresses that deliver to an account).
    #[command(subcommand)]
    Alias(AliasCmd),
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
    },
    List,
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
    let config = Config::load(&cli.config)?;
    match cli.command {
        Command::CheckConfig => {
            println!("{} is valid", cli.config.display());
            Ok(())
        }
        Command::Serve => serve(config).await,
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
                } => {
                    let (password, generated) = get_password(password_stdin)?;
                    let acc =
                        store.create_account(&address, &rexmail_auth::hash_password(&password)?)?;
                    println!("created {}", acc.address);
                    if generated {
                        println!("password: {password}");
                        println!("(shown only once; store it in your password manager)");
                    }
                }
                UserCmd::List => {
                    for a in store.accounts()? {
                        println!("{}", a.address);
                    }
                }
                UserCmd::Passwd {
                    address,
                    password_stdin,
                } => {
                    let (password, generated) = get_password(password_stdin)?;
                    store.set_password_hash(&address, &rexmail_auth::hash_password(&password)?)?;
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
        Ok((generate_password()?, true))
    }
}

/// 24 characters from a 62-letter alphabet, about 142 bits of randomness.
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

fn generate_password() -> Result<String> {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789-_";
    let mut out = String::with_capacity(24);
    while out.len() < 24 {
        let mut b = [0u8; 32];
        getrandom::fill(&mut b).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
        for x in b {
            // Rejection sampling keeps every letter equally likely.
            let limit = 256 - (256 % ALPHABET.len());
            if (x as usize) < limit && out.len() < 24 {
                out.push(ALPHABET[x as usize % ALPHABET.len()] as char);
            }
        }
    }
    Ok(out)
}

async fn serve(config: Config) -> Result<()> {
    let store = Store::open(&config.server.data_dir)
        .with_context(|| format!("opening data dir {}", config.server.data_dir.display()))?;
    let tls = match (&config.tls.cert, &config.tls.key) {
        (Some(cert), Some(key)) => rexmail_tls::load_acceptor(cert, key)?,
        _ => {
            warn!("no TLS certificate configured: using a self-signed one; mail clients will warn");
            rexmail_tls::self_signed_acceptor(&config.server.hostname)?
        }
    };
    if store.domains()?.is_empty() {
        warn!("no domains configured yet: run `rexmail domain add example.com`");
    }
    let limits = &config.limits;
    let auth = Arc::new(rexmail_auth::Authenticator::new(
        store.clone(),
        limits.auth_failures_per_ip,
        Duration::from_secs(limits.auth_block_seconds),
    ));
    let queue_wake = Arc::new(tokio::sync::Notify::new());
    let smtp = Arc::new(rexmail_smtp::SmtpContext {
        store: store.clone(),
        auth: auth.clone(),
        hostname: config.server.hostname.clone(),
        tls: Some(tls.clone()),
        max_message_size: limits.max_message_size,
        max_recipients: limits.max_recipients,
        timeout: Duration::from_secs(limits.smtp_timeout_seconds),
        max_connections: 1000,
        queue_wake: queue_wake.clone(),
        dkim: Arc::new(rexmail_mailauth::Signer::new()),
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
    if tasks.is_empty() {
        bail!("no listeners enabled in [listen]");
    }
    let queue = Arc::new(rexmail_queue::QueueContext {
        store: store.clone(),
        hostname: config.server.hostname.clone(),
        resolver: rexmail_queue::Resolver::system().context("cannot set up DNS resolver")?,
        timeout: Duration::from_secs(60),
        concurrency: 32,
        wake: queue_wake,
    });
    tokio::spawn(rexmail_queue::run(queue));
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
        _ = tokio::signal::ctrl_c() => {
            info!("shutting down");
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn generated_passwords_are_long_and_different() {
        let a = super::generate_password().unwrap();
        let b = super::generate_password().unwrap();
        assert_eq!(a.len(), 24);
        assert_ne!(a, b);
    }
}
