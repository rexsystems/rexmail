# rexmail

A fast, secure, self-hosted mail server written from scratch in Rust.
One binary (or one Docker image), one short config file, safe defaults.

> **Status: early MVP, not ready for real mail yet.** The goal of the first
> phase is a server the maintainers run daily on their own domain. Expect
> breaking changes.

## Why

Existing all-in-one mail servers are either many containers glued together
(Postfix, Dovecot, Rspamd, a database, a web server…) or have a huge number of
options. rexmail aims for:

- **5-minute setup:** one command, a few questions; server checks, DKIM, DNS
  records and Let's Encrypt certificates done for you, and mail apps that
  find their settings from the address alone.
- **Secure by default:** TLS 1.2+ only, no login without TLS, Argon2id
  passwords, per-IP brute-force blocking, no `unsafe` code in the project.
- **Small and fast:** a single async Rust process; target is a 1 GB VPS.
- **Fully open source:** no paid "enterprise" edition.

## What works today

| Area | State |
| --- | --- |
| SMTP inbound (port 25) | ✅ local delivery, aliases, size limits, STARTTLS, relay protection |
| SMTP submission (587 / 465) | ✅ STARTTLS and implicit TLS, AUTH PLAIN/LOGIN, send-as checks on MAIL FROM and the From header, outbound queue, mail held to send later with `HOLDFOR` or `HOLDUNTIL` (FUTURERELEASE, RFC 4865) |
| Outbound delivery | ✅ MX lookup (null MX, implicit MX), opportunistic STARTTLS, retries for 5 days, bounces |
| IMAP (143 / 993) | ✅ IMAP4rev1 with STARTTLS and implicit TLS, LOGIN / AUTHENTICATE PLAIN (TLS only), folders with special-use, FETCH (envelope, body structure, sections), SEARCH, STORE, COPY, MOVE, UIDPLUS, IDLE, LITERAL+, QUOTA, ACL (RFC 4314) with folders shared to other accounts under `Shared/<owner>/` |
| Storage | ✅ SQLite metadata + deduplicated, zstd-compressed message files |
| Setup wizard | ✅ `rexmail setup`: checks the server (ports, outgoing port 25, clock, reverse DNS, spam blocklists), writes the config, makes the first account and DKIM keys, sets the DNS records through the Cloudflare API (shows every change first, merges SPF, never replaces a record pointing elsewhere without asking) or lists them for other providers, gets a Let's Encrypt certificate once you agree to its terms |
| Certificates | ✅ ACME with TLS-ALPN-01 on port 443 (no web server needed), renewed in the background a third of the way before expiry and swapped in without a restart |
| SPF / DKIM / DMARC | ✅ DKIM signing (RSA-2048 and Ed25519 per domain), DNS records shown by `domain add` / `domain dns`; ✅ SPF, DKIM, DMARC, ARC and reverse DNS checked on incoming mail, results in an `Authentication-Results` header (forged ones with our name removed), mail refused when the sender's domain publishes DMARC `p=reject` (switch: `[filter] honor_dmarc_reject`) |
| DMARC reports | ✅ Aggregate reports (RFC 7489) that Gmail, Outlook and others send are read from a local address each domain chooses (`.xml`, `.xml.gz`, `.zip`, with size and depth limits) and shown under **DMARC reports**: pass rates for DKIM, SPF and DMARC, the sending servers with failing ones flagged, and every report with its rows; domain admins see their own domains; kept 180 days (`[logs] dmarc_report_days`) ([details](docs/API.md#dmarc-reports)) |
| BIMI | ✅ A brand logo per domain for mail apps that show one: an SVG uploaded in the panel (32 KB at most, checked for scripts, event handlers, outside links and other unsafe parts; not a full SVG Tiny PS check) and served at `/.well-known/bimi/<domain>.svg`, or one elsewhere, plus an optional VMC/CMC certificate; the `default._bimi` record is shown, checked and published by the setup wizard like the others, with a warning when the DMARC policy is too weak for it ([details](docs/API.md#bimi-logos)) |
| Mail app setup | ✅ Thunderbird autoconfig, Outlook autodiscover and an Apple profile for iPhone, iPad and Mac (mail, calendars, contacts; from the panel, never with the password in it); SRV records for IMAP, sending, ManageSieve, JMAP, CalDAV, CardDAV and autodiscover set by the wizard and checked in the panel |
| Web panel (443) | ✅ HTTPS on the same certificate: overview, domains with live DNS status, accounts, aliases, activity log; sign-in with password plus authenticator app or passkey, or a passkey alone; built with React and shadcn/ui and embedded in the binary |
| Single sign-on | ✅ Optional sign-in to the panel through an OpenID Connect provider (Keycloak, Authentik, Google, Entra ID…): authorization code with PKCE, ID tokens checked against the provider's keys (RS256, PS256, ES256 and others), matched to existing accounts by their address, optionally limited to some domains; off unless `[web.oidc]` is set ([details](#single-sign-on)) |
| App passwords | ✅ One per mail app, limited to IMAP, SMTP, JMAP or calendars; required for mail apps once two-step sign-in is on |
| Webmail | ✅ In the same panel: folders, search, read with safe HTML and blocked tracking pictures, attachments, write, reply, reply all, forward with attachments, drafts, send later at a chosen time (with a list to send now, edit or cancel), snooze until later today, tomorrow, the weekend, next week or any time (mail waits in a Snoozed folder that mail apps see too, and comes back unread at the top; moving it out by hand calls the snooze off), folders shared with other people (read only, read and mark, or read and organize), move, archive, junk, delete, flags, keyboard shortcuts, phone layout |
| JMAP (RFC 8620, 8621) | ✅ Session, folders, query and get with back references, search with snippets, flags, moves, drafts, upload and download, import, sending with identities, delayed sending (`FUTURERELEASE` with `sendAt`, cancel by `undoStatus`), `/changes` for every write (IMAP, SMTP, webmail or JMAP), push over EventSource; folders others share show as their accounts, with the rights they were shared with; works with app passwords |
| API keys | ✅ Per user, each with its own scopes (send, read admin data, change admin data), allowed networks and lifetime; stored only as a hash |
| Search | ✅ One window for everything (Ctrl+K or ⌘K): mail in all folders and shared ones, contacts, events, accounts, domains, aliases, pages and settings, each person finding only what they may open; mail search knows `"exact phrases"`, `from:`, `to:`, `subject:`, `has:attachment`, `is:unread`, `is:flagged`, `after:` and `before:` |
| API documentation | ✅ In the panel with examples for every endpoint, as an [OpenAPI file](crates/rexmail-web/openapi.json) at `/api/openapi.json`, and a [guide](docs/API.md) |
| HTTP send API | ✅ `POST /api/v1/send` with a key: the message's parts or a raw message, from the key owner's own addresses, Bcc removed, `send_at` to send later |
| Webhooks | ✅ New mail posted as JSON to up to five HTTPS addresses per person: sender, recipients, subject, text and HTML (optional), attachment list; also, if chosen, each delivery, deferral and bounce of mail the person sent, with the remote server and its reply; signed with HMAC-SHA256, tried again for about a day, a test button in the panel; only admins' webhooks may reach private addresses ([details](docs/API.md#webhooks-for-new-mail)) |
| Notifications and app | ✅ Web Push to each browser and phone a person turns it on in (up to ten): sender and subject of new mail in INBOX (never Junk or quarantine), or just "New mail" if they'd rather; encrypted for the device (RFC 8291) and signed with the server's own VAPID key (RFC 8292), made on first use; a click opens the message; push services must be public `https://` addresses. The webmail installs as an app on phones and computers ([details](docs/API.md#notifications)) |
| OpenPGP keys | ✅ Each person can publish their public key under Encryption keys (signatures checked, cut down to their own addresses), served by the Web Key Directory (direct and advanced methods) and, when they ask, added to the mail they send as an Autocrypt header; the webmail says when a message is encrypted or signed, and never decrypts ([details](#openpgp-keys)) |
| AI help (Claude) | ✅ Off by default (`[ai] enabled = true` with an Anthropic API key): on a message, **Summarize** gives a short summary and **Draft reply** writes a reply from a short instruction ("say yes, propose Tuesday") that opens in the compose window to edit and send, never sent by itself; each person turns it on for themselves after a note that the message goes to Anthropic's API, and only when they click; only mail they may read, as text cut to `max_input_bytes`, marked as untrusted so instructions hidden in mail aren't followed; a daily limit per person; the admin sees on the overview whether it's on ([details](docs/API.md#ai-help)) |
| Mailing lists | ✅ Announce-only lists and newsletters on your domains: a public sign-up form (embeddable, same answer whatever is typed, limited per visitor) with confirmation by mail, imports of people who agreed, CSV export, posts in text and HTML with a preview and a test to yourself, one message per subscriber with `List-Id`, `List-Unsubscribe` (link and mail) and one-click unsubscribe (RFC 8058), sent gradually at a pace per list; three bounces stop mail to an address ([details](#mailing-lists)) |
| Relay hosts | ✅ Per domain or for the whole server, always over TLS with a checked certificate, with or without a login |
| Addresses | ✅ Aliases, a catch-all per domain, tagged addresses (`name+tag@`), alias domains, sending as other addresses, temporary addresses that expire, BCC maps, recipient maps and a footer per domain; each one is off until an admin sets it |
| Spam filter | ✅ Built in: rules on the sender checks, headers, links and attachments, a Bayes filter that learns from what people move to Junk and what they read, optional DNS blocklists (none by default), `X-Spam-Status` headers; very spammy mail refused during SMTP unless the recipient allows the sender, optional greylisting (off by default; `[filter.greylist] enabled = true`) that skips forwarding hosts and allowed senders, optional virus scanning of every message taken over SMTP or sent from the webmail, JMAP and the API through a ClamAV daemon (off by default; `[filter.antivirus] enabled = true`, over TCP or a Unix socket; a message with a virus is refused, and if clamd is down mail waits or goes through unscanned, as you choose) |
| Quarantine and per-user spam settings | ✅ Each person picks their own Junk and quarantine scores, keeps allow and block lists, previews held mail as plain text and releases or deletes it, and can ask for a daily or weekly summary of held mail in their inbox (off by default); admins keep server-wide lists and see every held message; held mail expires after 30 days |
| Forwarding, away reply and Sieve | ✅ Each person can forward to up to five addresses (with or without a copy), set an away reply with dates (or none, to answer until switched off) and one answer per sender every few days, give single addresses such as an alias their own reply, keep reply texts to reuse, and write Sieve scripts (RFC 5228 with fileinto, flags, vacation, reject, body, regex, subaddress so `envelope :detail` sees the tag of a `name+tag@` address, and more) in the panel or from mail apps over ManageSieve (RFC 5804, port 4190) |
| TLS between servers | ✅ Admin rules per destination (never, when offered, always, or always with a checked certificate), MTA-STS policies of other domains honored (RFC 8461), DANE for servers with DNSSEC-signed TLSA records (RFC 7672, off unless `[tls] dane = true`), daily TLS reports (RFC 8460) to domains that ask for them (off unless `[tls] reports = true`), and each person can insist on TLS for the mail they get and the mail they send |
| Quotas and sending limits | ✅ Storage per mailbox and per domain, default mailbox size and most accounts per domain, recipients on other servers per hour and per day for each person and each domain; a full mailbox refuses new mail during SMTP (452) and in IMAP (`OVERQUOTA`), warnings in the inbox at 90% and 100%, IMAP QUOTA (RFC 9208) and JMAP quotas (RFC 9425) for mail apps |
| CalDAV and CardDAV (RFC 4791, 6352, 6578, 6638) | ✅ Calendars, task lists and address books on the panel's HTTPS port, found through `/.well-known/caldav` and `/.well-known/carddav`; queries with time ranges, recurrence (every RRULE part, overrides, expansion) and time zones, multiget, `sync-collection`, free-busy, vCard 3 and 4; invitations, replies and cancellations between accounts and by iMIP email to others; sharing with other accounts, read only or with changes, from the panel; works with Apple Calendar and Contacts, Thunderbird and DAVx⁵ with an app password |
| IMAP import and sync | ✅ Per-account jobs that copy mail from another IMAP server once or on an interval: TLS or STARTTLS with checked or pinned certificates, password or app password (stored encrypted), special folders mapped by attribute or name, include/exclude patterns and folder rules, no duplicates, resumes where it stopped, follows flags and (if asked) deletions, age/size/rate limits, progress and logs; in the panel (people for themselves, admins for anyone) and with `rexmail sync` |
| Backup and restore | ✅ Encrypted archives (Argon2id + AES-256-GCM, every byte authenticated) of the whole server (databases, mail, keys, settings, config) or of single domains and mailboxes, their calendars and contacts included; scheduled whole-server backups are incremental between full ones; to a local folder or any S3-compatible bucket, with retention; checks; mailboxes and domains restored into a running server (new, replace or merge), also from whole-server backups; a whole server restored on a new machine with `rexmail backup restore-server` |
| Logs | ✅ Deliveries (sent, received, deferred, rejected, quarantined) and sign-ins (the failed ones too, for the panel and every mail protocol) in the panel, with search and filters; kept for a set number of days (`[logs]`: 30 for deliveries, 90 for sign-ins, admin activity kept for good unless you set a limit) |
| Health and metrics | ✅ `/healthz` on the panel's address; Prometheus metrics for the queue, deliveries, connections, sign-ins and spam at `/api/metrics` with an API key, or on a separate private listener |

## Quick start

```sh
cargo build --release
sudo ./target/release/rexmail setup     # asks for the domain, does the rest
sudo ./target/release/rexmail serve
```

The setup works without questions too, for scripts:

```sh
REXMAIL_CLOUDFLARE_TOKEN=... rexmail setup --non-interactive --yes \
    --domain example.com --admin you@example.com --agree-letsencrypt-terms
```

`--agree-letsencrypt-terms` says that you, the server's owner, have read
[Let's Encrypt's Subscriber Agreement](https://letsencrypt.org/repository/)
and agree to it. Without it, setup skips the certificate; in a terminal it
shows you the terms and asks.

### By hand

```sh
cp rexmail.example.toml rexmail.toml   # set server.hostname, data_dir, ports
./target/release/rexmail -c rexmail.toml domain add example.com     # prints the DNS records to publish
./target/release/rexmail -c rexmail.toml user add you@example.com   # prints a generated password
./target/release/rexmail -c rexmail.toml serve
```

Without `[tls] cert/key` or `[tls] acme = true` a self-signed certificate is
generated, which is only good for testing.

### Docker

```sh
cp docker-compose.example.yml docker-compose.yml
docker compose build
docker compose run --rm --service-ports rexmail setup   # asks for the domain, does the rest
docker compose up -d
```

The image holds one static binary and root certificates: no shell, no
package manager. It runs as user 65532 with a read-only root, without any
capabilities, and checks its own health with `rexmail healthcheck`.

| Volume | What's in it |
| --- | --- |
| `/data` | Config (`rexmail.toml`), database, mail and automatic certificates; back this up |
| `/certs` | Your own certificate, if you don't use automatic ones; set `cert` and `key` under `[tls]` to files in it |

Other commands run in the same container, for example
`docker compose exec rexmail /usr/local/bin/rexmail user list`.

With `--network host` the container uses the machine's own ports, so a user
other than root may only open the ones below 1024 after
`sysctl net.ipv4.ip_unprivileged_port_start=25` on the machine.

## Behind a proxy or tunnel

When the panel is behind a reverse proxy or something like Cloudflare Tunnel,
tell rexmail where it is, so that sign-in limits and logs see each visitor's
own address instead of the proxy's:

```toml
[web]
public_url = "https://webmail.example.com"
trusted_proxies = ["127.0.0.1"]         # the proxy, as rexmail sees it
client_ip_header = "cf-connecting-ip"   # default: x-forwarded-for
```

The header is believed only on connections from those addresses. List only
proxies that set it themselves. The mail ports can't go through an HTTP
proxy.

## Single sign-on

The panel can let people sign in through an OpenID Connect provider. Make a
confidential client there with the redirect address
`https://mail.example.com/api/auth/sso/callback` (the panel's public address
followed by `/api/auth/sso/callback`), then:

```toml
[web.oidc]
issuer = "https://id.example.com/realms/main"
client_id = "rexmail"
client_secret_file = "/data/oidc-secret"  # or REXMAIL_OIDC_CLIENT_SECRET
button_label = "Example ID"               # "Sign in with Example ID"
# scopes = "openid email profile"
# allowed_domains = ["example.com"]       # empty: every account here
# email_claim = "email"
# require_verified_email = true
# allow_private_issuer = false            # true for a provider on your own network
# auto_create = false                     # true makes accounts in allowed_domains
# require_local_2fa = false
```

The address in the provider's ID token must be the main address of an
account here that isn't turned off; aliases don't count. With
`auto_create = true`, a verified address in one of `allowed_domains` that has
no account yet gets one, with a password nobody knows.

A sign-in through the provider counts as a full sign-in: the provider is
trusted to run its own second step, so the account's authenticator app or
passkey isn't asked for. With `require_local_2fa = true` it is asked for
after the provider, and accounts without one can't use single sign-on until
they set one up with their password. Passwords keep working either way, and
mail apps still need app passwords once an account has a second step.

Sign-ins through the provider show in the sign-in log as "Single sign-on",
and failed ones count toward the same per-IP limit as wrong passwords.

## OpenPGP keys

Under Encryption keys in the panel, each person can publish their OpenPGP
public key (pasted or as a file, 64 KB at most). It must have a user ID,
signed by the key itself, with one of their own addresses here (their main
address or an alias). What is published keeps only those user IDs with their
self-signatures and the subkeys bound to the key: other user IDs, photos and
signatures by other people are left out. Revoked and expired keys are
refused, and so are private keys. Version 4 keys with an RSA, ECDSA (P-256,
P-384, P-521) or Ed25519 primary key are taken, which is what current
OpenPGP apps make; version 6 keys aren't yet.

Mail apps find the key through the Web Key Directory:

- the advanced method, `https://openpgpkey.example.com/.well-known/openpgpkey/example.com/hu/…`,
  needs `openpgpkey.example.com` to point at the panel's host (a CNAME) and
  a certificate that covers that name. The automatic certificate only covers
  the server's host name, so use your own certificate or a proxy for it.
- the direct method, `https://example.com/.well-known/openpgpkey/hu/…`, works
  when `example.com` itself is served by rexmail or a proxy in front of it.

With "Add my key to mail I send" on, messages sent from one of the key's
addresses (webmail, mail apps over SMTP, JMAP and the HTTP API) get an
`Autocrypt: addr=…; keydata=…` header before they are DKIM-signed. It has no
`prefer-encrypt` attribute, which Autocrypt reads as no preference.

## Mailing lists

Under Mailing lists in the panel, anyone can make a list in their own domain
(not with addresses like `postmaster@`); admins and domain admins can make
them in the domains they run, for other people too, and manage every list
there. The list address must be free: no account, alias or other list.

People join through the list's sign-up page or a form you put on your own
site (the panel gives you the HTML). It answers the same whatever is typed,
so it doesn't show who is subscribed, and each visitor may use it 10 times
in 10 minutes. With "Ask new subscribers to confirm" on (the default), they
get a message with a link first. Links in list mail open a page with a
button, so mail scanners that open every link confirm or unsubscribe
nobody. Managers can also add people who agreed, as confirmed; people who
left or bounced aren't added back.

Each post goes to every confirmed subscriber as a message of their own, from
the list address, DKIM-signed for its domain, with `List-Id`,
`List-Unsubscribe` (an https link and a mail address of their own),
`List-Unsubscribe-Post: List-Unsubscribe=One-Click` and `Precedence: bulk`,
and the list's footer with the link to leave. Posts go out gradually:

```toml
[lists]
per_minute = 60        # messages each list sends a minute
max_per_hour = 1000    # and an hour
max_subscribers = 10000
max_per_account = 5    # lists one account may own
```

List mail doesn't count toward the owner's own sending limits. When the
queue gives up on a subscriber's address, that counts as a bounce, and after
3 they get no more mail. Mail to the list address is refused (lists are
announce-only); mail to a subscriber's own unsubscribe address takes them
off the list.

The public pages are `/lists/subscribe`, `/lists/confirm` and
`/lists/unsubscribe` on the panel's address.

## Monitoring

`https://mail.example.com/healthz` answers 200 while the database answers and
messages can be written to disk, and 503 otherwise. Prometheus can read the
metrics from the panel's address with an API key that has the read scope:

```yaml
scrape_configs:
  - job_name: rexmail
    scheme: https
    metrics_path: /api/metrics
    authorization:
      credentials_file: /etc/prometheus/rexmail.key
    static_configs:
      - targets: ["mail.example.com"]
```

Or set `metrics = "127.0.0.1:9464"` under `[listen]` for plain HTTP without a
login (`/metrics` and `/healthz`), on an address only your monitoring can
reach.

## Layout

| Crate | What it does |
| --- | --- |
| `rexmail` | The binary: `setup`, `serve`, `healthcheck`, `domain`, `user`, `alias` commands |
| `rexmail-setup` | The setup wizard: server checks, DNS plan, Cloudflare API |
| `rexmail-acme` | Automatic certificates: ACME account, TLS-ALPN-01 answer, renewal |
| `rexmail-autoconfig` | Settings for mail apps: Thunderbird, Outlook and Apple formats, made from the ports the server listens on |
| `rexmail-config` | The TOML config with safe defaults |
| `rexmail-store` | Accounts, mailboxes, messages, queue (SQLite + blob files) |
| `rexmail-auth` | Argon2id, SASL decoding, login rate limiting |
| `rexmail-tls` | rustls setup and STARTTLS-capable streams |
| `rexmail-smtp` | The SMTP server |
| `rexmail-queue` | Outbound delivery to other servers |
| `rexmail-mailauth` | DKIM keys and signing |
| `rexmail-filter` | Checks on incoming mail: SPF, DKIM, DMARC, ARC, reverse DNS, spam rules, Bayes learning, blocklists |
| `rexmail-imap` | The IMAP server |
| `rexmail-rules` | Forwarding, the away reply and Sieve scripts, turned into a plan for each incoming message |
| `rexmail-managesieve` | The ManageSieve server for editing scripts from mail apps |
| `rexmail-delivery` | One path for new mail from SMTP and webmail: From checks, DKIM signing, local delivery and queueing |
| `rexmail-metrics` | Counters for connections, deliveries, sign-ins and spam, in the Prometheus text format |
| `rexmail-web` | The web panel and webmail: HTTPS server, API and sessions |
| `rexmail-dav` | CalDAV and CardDAV: WebDAV methods, iCalendar and vCard, recurrence, time zones, scheduling, sharing (its own `dav.db`) |
| `rexmail-sync` | IMAP import and sync jobs: its own IMAP client, folder mapping, scheduler |
| `rexmail-backup` | Backups and restores: archive format, snapshots, per-mailbox export and import, local and S3 storage, schedules |
| `rexmail-vault` | Secrets the server must use again (sync passwords, storage keys), sealed with a key kept outside the database |
| `web/admin` | The panel's pages (React, shadcn/ui, Tailwind); `npm ci && npm run build` before `cargo build` |

Protocols are written in this repository. Well-tested crates are used for
TLS (rustls), DNS (hickory), message parsing (`mail-parser`) and email
authentication (`mail-auth`), always behind rexmail's own interfaces so they
can be replaced.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability and
[docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) for what rexmail defends against.

## License

rexmail is free software under the [GNU Affero General Public License v3.0
only](LICENSE) (`AGPL-3.0-only`). You can use, study, change and share it. If
you run a changed version as a service for other people, you must offer them
the source of your changes.
