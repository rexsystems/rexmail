# Threat model

This file is updated with every feature that changes what an attacker can
reach. Status: ✅ done, 🚧 planned.

| Threat | Defence |
| --- | --- |
| Password guessing on SMTP/IMAP | Per-IP failure counting and temporary blocking shared by all protocols ✅; Argon2id hashes ✅; same timing for unknown users ✅; per-account limits 🚧 |
| Stolen account password used in a mail app | Once an account has a second factor, IMAP, SMTP and JMAP accept only app passwords: 100 random bits each, limited to chosen protocols, shown once, stored as SHA-256, listed with last use and IP, removable one by one, and all removed when an admin resets the password ✅; app passwords never open the web panel ✅ |
| Sniffing credentials | SMTP AUTH and IMAP LOGIN/AUTHENTICATE are refused without TLS (IMAP advertises LOGINDISABLED) ✅; TLS 1.2/1.3 only via rustls ✅ |
| STARTTLS command injection | Bytes pipelined after STARTTLS are refused ✅; session state is reset after TLS ✅ |
| Open relay | Port 25 never relays; submission requires login and TLS ✅ |
| Sending as someone else | Logged-in users may only use their own address or aliases, both in MAIL FROM and in the From header ✅ |
| Address harvesting | VRFY/EXPN never confirm addresses ✅ |
| Memory exhaustion by clients | Bounded line lengths, message size limit, recipient limit, connection cap, idle timeouts ✅; IMAP literals capped (small before login, message size after), at most 64 literals and 16 nesting levels per command, MIME parsing limited to 24 levels and 2000 parts, LIST patterns matched without backtracking ✅ |
| Reading other users' mail over IMAP | Every mailbox lookup is scoped to the logged-in account's id ✅ |
| Memory corruption | Rust with `unsafe_code = "forbid"` ✅; fuzzing of parsers 🚧 |
| Path traversal through stored ids | Blob ids are validated hex digests ✅ |
| Password guessing on the web panel | Same per-IP failure counting as SMTP/IMAP ✅, behind a proxy by the visitor's own address, believed only from `[web] trusted_proxies` ✅; second factor (authenticator app or passkey) asked after the password, at most 5 wrong codes per sign-in, each code usable once ✅ |
| Forged or replayed single sign-on | Off unless set up; authorization code with PKCE (S256); `state` and `nonce` kept on the server for 10 minutes, usable once, and tied to the browser that started by a `__Host-` cookie, so a sign-in can't be finished in someone else's browser; ID tokens checked against the provider's published keys (no `none` or HMAC), with issuer, audience and `azp`, expiry with a minute of clock skew, and nonce; keys fetched again for an unknown key id at most every 30 seconds ✅ |
| Wrong person let in through single sign-on | Only the main address of an existing account that isn't turned off, the provider's `email_verified` required by default, optional allowed domains; accounts are made only with `auto_create` and only in allowed domains this server has ✅; the provider's sign-in replaces the local second step unless `require_local_2fa` is set ✅ |
| Our server used to reach internal services through single sign-on | The provider's addresses must be https:// and public, pinned per request, no redirects, answers capped at 256 KB, unless the admin sets `allow_private_issuer` ✅ |
| Stolen panel session | Random 256-bit token in a `__Host-` cookie (Secure, HttpOnly, SameSite=Strict), stored only as a SHA-256 hash, 24 h lifetime and 4 h idle limit, all sessions ended on password change or reset ✅ |
| Cross-site requests to the panel API | Writes need a custom `X-Rexmail` header and a matching `Origin`; strict CSP with no inline scripts, `frame-ancestors 'none'`, HSTS ✅ |
| An admin locking everyone out | The last admin can't be removed, and admins can't change their own role, turn themselves off or delete themselves ✅ |
| Stolen database file | Password hashes are Argon2id ✅; authenticator app secrets are stored unencrypted, like most servers do, so the data directory must stay private 🚧 encryption at rest |
| Our server used to reach internal services | Outbound delivery refuses loopback, private and link-local addresses from DNS ✅ |
| Compromised account used for spam | Recipients on other servers limited per hour and per day for each account and each domain, with server defaults; SMTP answers 451 at RCPT and DATA, the webmail and APIs answer 429 ✅; alerts to admins 🚧 |
| One account filling the disk | Storage quotas per mailbox and per domain checked before SMTP accepts mail, on IMAP APPEND and COPY, on drafts and JMAP imports; a message already accepted is still delivered, so a mailbox can go slightly over ✅ |
| Forged mail in our name | Outgoing mail is DKIM-signed with the From domain ✅; suggested SPF `-all` and DMARC records ✅ (DMARC starts at `p=none` with reports to the admin, to raise to `quarantine` once the reports are clean); checking SPF/DKIM/DMARC on incoming mail ✅ |
| Theft of DKIM private keys | Keys live only in the data directory's database, never in logs or debug output ✅; data directory permissions and key rotation command 🚧 |
| Leak of the DNS API token used by setup | The wizard asks for a token limited to one zone's DNS, reads it without echo (or from an environment variable), keeps it only in memory, and never prints it, even in errors ✅ |
| Setup breaking a domain's existing mail or web | Every DNS change is shown before it is made; SPF is merged, never doubled; an existing DMARC policy is kept; records pointing elsewhere (MX, A, CNAME, another DKIM key) are replaced only on a separate yes or `--replace-existing` ✅ |
| Theft of the TLS or ACME account key | Both are written atomically, readable by the owner only (0600), and never logged ✅ |
| Certificate for our name issued to someone else, or our challenge answer reused | The TLS-ALPN-01 answer is only given to connections that ask for `acme-tls/1` with our host name, and only while an order is open; CAA records 🚧 |
| Expired certificate | Renewal starts with a third of the lifetime left, retries hourly on failure, and the new certificate is used without a restart ✅; expiry alert for the admin 🚧 |
| Scripts in mail shown in webmail | Message HTML is cleaned on the server with an allow list (ammonia): no scripts, event handlers, forms, frames or `javascript:` links ✅; rendered in a shadow root under the panel's strict CSP, which also blocks any script that slipped through ✅ |
| Tracking pictures in mail | Pictures from other servers are removed before the message reaches the browser and the reader is told how many ✅; only pictures attached to the message are shown, inlined by the server ✅ |
| Harmful attachments opened in the panel's origin | Downloads are always `Content-Disposition: attachment` with a sandbox CSP and `nosniff`; HTML, SVG, XML, JavaScript and PDF are sent as `application/octet-stream` ✅ |
| Reading or changing other users' mail over the web | Every mailbox and message lookup checks the signed-in account owns it ✅ |
| Sending as someone else from webmail | The From address must be the account's own or one of its aliases ✅; sent mail goes through the same checks, DKIM signing and queue as SMTP submission ✅ |
| Reading other users' mail over JMAP | Every message, folder and blob is looked up with the signed-in account's id; uploads belong to the account that sent them; a blob id names a message the account holds or its own upload ✅ |
| Cross-site use of a browser's saved JMAP login | The API takes only `application/json`, which a form on another site can't send ✅; downloads are attachments with a sandbox CSP, as in webmail ✅ |
| Hidden recipients leaking through JMAP sending | The Bcc header is removed before a message leaves; the From header must be an address of the identity's account ✅ |
| Old logins kept by JMAP's login cache | Logins are remembered for 60 seconds at most, by a hash of address and password, and forgotten at once on a password change, a new second factor or an app password removed ✅ |
| Reading or changing other users' calendars and contacts | Every CalDAV and CardDAV path must name the signed-in account; collections shared with it are reached only through its own home, after checking the share; everything else answers 404, so addresses can't be probed ✅; shared collections are read only unless the owner allowed changes ✅ |
| Path tricks on CalDAV and CardDAV | Paths are decoded one segment at a time and refused when a segment holds `/`, `\`, control characters, `.` or `..`; names are only keys in the database, never file names ✅ |
| Calendars used to send spam | Scheduling email goes only from the account's own addresses, to at most 100 attendees an event and 200 messages an hour per account ✅ |
| Overloading the server through CalDAV and CardDAV | 4 MB per request, 3 MB per item, 100 collections and 1 GB per account, 50,000 items per collection, 1,000 hrefs per multiget, bounded recurrence expansion, 16 requests at once and a request rate per account ✅; XML with a `DOCTYPE` is refused ✅ |
| Cross-site use of a browser's saved CalDAV login | Requests with another site's `Origin` are refused; cookies never sign in to CalDAV or CardDAV ✅ |
| Stolen or guessed API key | 256-bit random keys stored as SHA-256; scopes per key; optional allowed networks and lifetime; a wrong key and an expired key look the same ✅ |
| API key used to take over an account | Keys never open the user's own pages (password, second step, keys); admin scopes need an admin owner at each use, and are removed when the owner stops being one ✅ |
| Cross-site requests with an API key | A page can't add an `Authorization` header across sites without the server's CORS consent, which it never gives ✅ |
| Spoofed sender through the send API | Only the key owner's own addresses and aliases, checked on the From header as for the webmail ✅ |
| Relay login sniffed or relay impersonated | STARTTLS required (or TLS on 465) with the public roots checked before AUTH ✅; relay passwords are stored as given, because the server must present them 🚧 |
| Disk filled through uploads | 25 MB per upload, 200 MB waiting per account, unused uploads removed after a day ✅ |
| Spoofed sender domains on incoming mail | SPF, DKIM, DMARC and ARC checked; DMARC `p=reject` honored ✅ |
| Forged `Authentication-Results` headers | headers naming this server removed before ours is added ✅ |
| Forged spam verdicts | incoming `X-Spam-*` headers removed before ours is added ✅ |
| Poisoning the Bayes filter | it learns only from what each person moved to Junk or read and kept a day, counted once per message, and starts scoring after 50 of each ✅ |
| Malicious content in held mail | the quarantine preview shows plain text only, never HTML or pictures ✅; nobody sees another person's held mail except admins ✅ |
| Spammers whitelisting themselves | allow lists live on the recipient's side and can't override a DMARC `p=reject` ✅ |
| Leaking who mails whom to blocklist services | no DNS blocklists unless an admin adds them ✅ |
| Forwarding loops and mail storms | A message that already passed through an account (its `Delivered-To`) is kept, not forwarded again; forwards nest at most 3 deep and go to 5 addresses at most ✅; spam is never forwarded ✅ |
| Backscatter from away replies and rejects | No away reply to mail from lists, bulk senders, robots, `Auto-Submitted` mail, an empty sender or spam; one reply per sender every N days; replies are sent with an empty envelope sender so they can't bounce back ✅; a Sieve `reject` notice goes only to senders on this server, mail from elsewhere is dropped without a bounce ✅ |
| Hostile Sieve scripts | Scripts are 64 KB at most, 20 per person, compiled with nesting limits and run with a step limit, a cap on variables and on outgoing messages; extensions that reach outside the account (include, notify, edit header, external lists) are switched off; a broken script falls back to the inbox ✅ |
| ManageSieve login sniffed | AUTHENTICATE needs TLS first (STARTTLS), same per-IP failure counting as IMAP and SMTP; app passwords can be limited to it ✅ |
| Downgrade on outbound delivery | Domains with an MTA-STS policy in enforce mode only get mail at the servers they list, over TLS with a checked certificate; a fresh policy stays in force when DNS or the policy host fails, so an attacker can't strip it on the way ✅; admins can require TLS or a checked certificate per destination, and people can require TLS for what they send ✅; DANE 🚧 |
| Someone publishing an OpenPGP key for another person's address | A key is published only for user IDs that the key itself signed and that are the uploader's own address or alias, checked again whenever the directory answers, so a moved or expired alias stops serving the old owner's key ✅; WKD lookups go by the hash of the address, so they can't list who has a key ✅ |
| Hostile OpenPGP key uploads | 64 KB at most, read off the async threads by a small parser with bounds-checked fields, one public key per upload, private keys refused; only packets whose self-signatures check out are kept and written out again, so nothing else the uploader slipped in is published ✅ |
| Our server used to reach internal services through MTA-STS | Policies are fetched over HTTPS only from public addresses, with no redirects and no proxy, at most 64 KB ✅ |
| Plain-text mail to a mailbox that asked for TLS | Refused at RCPT with 530 until the sender uses STARTTLS ✅ |
| Finding out which addresses exist through autoconfig and autodiscover | The answers depend only on the domain, which its MX record shows anyway; an address that doesn't exist gets the same answer as one that does ✅ |
| Hostile autodiscover requests | 16 KB at most, a `DOCTYPE` is refused so no entity is expanded or fetched, and the address is validated and escaped before it is repeated ✅ |
| Mail apps sent to another server | Settings are served over HTTPS; `autoconfig.<domain>` over plain HTTP only redirects there, but someone who controls the network can change that redirect or unsigned DNS answers, as with every autoconfig setup 🚧 certificates for `autoconfig.<domain>`, DNSSEC |
| Passwords leaking through an Apple profile | The profile never holds a password, and only the signed-in person can download their own ✅; it isn't signed, so the device says "Not Signed" 🚧 |
| Breaking out of the Docker container | The image has no shell or tools and runs as a user without rights; the example compose file adds a read-only root, no capabilities and `no-new-privileges` ✅ |
| Tampered dependencies | `cargo-deny` in CI ✅; reproducible signed releases 🚧 |
| Sync job passwords and storage keys leaking from the database | Sealed with AES-256-GCM under `vault.key` (owner-only, outside the database, or `REXMAIL_VAULT_KEY`), each bound to its row; never logged, never sent back to the panel ✅ |
| Our server used to probe internal networks through sync jobs | Jobs people make for themselves may only reach public addresses (every DNS answer is checked, the checked address is the one dialed) on ports 993 and 143; only admins can point jobs elsewhere ✅ |
| Sync logins sniffed or the other server impersonated | TLS or STARTTLS only (plain IMAP only to this machine), certificates checked against the public roots or a pinned SHA-256 fingerprint, no way to switch checking off; data pipelined before the STARTTLS handshake is refused ✅ |
| A hostile IMAP server attacking the importer | Every response line and literal is size-limited, messages above the job's limit are skipped, folder names are cleaned before they become local folders, the other mailbox is opened read-only ✅ |
| Backups read by whoever holds the files or the bucket | Archives are encrypted with a key from the backup passphrase (Argon2id, a salt per archive); the header reveals no host name, address or count ✅ |
| Backups changed, cut short or mixed up | Every 1 MiB chunk is authenticated and bound to the archive header, a counter and a last-chunk flag; entries carry SHA-256 hashes; every message must match its content hash; restored databases must pass SQLite's integrity check; nothing is put in place before all of it checks out ✅ |
| Path traversal or links in a restored archive | Entry names are limited to `[A-Za-z0-9._-]` parts, with no `.`, `..` or absolute paths, checked when writing and again when reading; links are never backed up or created; files are restored owner-only into a fresh work folder ✅ |
| Losing the backup passphrase, or it leaking from the server | It is stored sealed with the vault key, shown once when made, and needed again to restore on a new machine; the panel tells admins to keep a copy elsewhere ✅ |
| Restoring sessions or overwriting accounts by mistake | Panel sessions are never in mailbox backups; restoring over an existing mailbox needs an explicit replace or merge; whole-server restores refuse a data directory that holds data unless forced, and then move it aside ✅ |
| S3 credentials sniffed or requests tampered with | HTTPS only (plain HTTP only to this machine), every request signed with AWS Signature Version 4 including the payload hash ✅ |
| Logs telling who writes to whom | Only server admins and API keys with the read scope can read them; they hold addresses, servers and replies, never subjects or content; entries are removed after a set number of days ✅ |
| Passwords typed in the user name field ending up in the sign-in log | What was typed is kept only when it is an email address ✅ |
| Filling the disk, or pushing out older entries, with refused mail or wrong passwords | Each log keeps at most 500,000 entries; sign-in attempts from a blocked address are counted but not written ✅; a wide flood can still push out older entries 🚧 |
| Metrics or the health check giving the server away | `/healthz` says only whether the server works, and checks at most every 2 seconds however often it is asked; metrics hold numbers and fixed labels, never addresses, and need an admin or an API key; the listener without a login is off unless set, and warns when it isn't on a loopback address ✅ |
