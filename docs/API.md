# API

rexmail has an HTTP API for sending mail and managing the server. This page
is the short guide. Every endpoint, with its fields and examples, is in the
panel under **API documentation**, and in the OpenAPI format at
`/api/openapi.json` ([source](../crates/rexmail-web/openapi.json)) for tools
such as Postman or client generators.

## Keys

Make a key in the panel under **API keys** and send it with every request:

```
Authorization: Bearer rxk_…
```

| Scope | What the key may do |
| --- | --- |
| `send` | Send mail from its owner's addresses |
| `read` | Read admin data: accounts, domains, logs, metrics |
| `write` | Everything an admin can change, reading included |

Only server admins can make keys with `read` and `write`. A key can be
limited to some addresses or networks, and can expire. Treat it like a
password: a `write` key controls the whole server.

## Sending mail

```sh
export REXMAIL_KEY="rxk_…"
curl https://mail.example.com/api/v1/send \
  -H "Authorization: Bearer $REXMAIL_KEY" \
  -H "Content-Type: application/json" \
  -d '{"to": ["client@example.net"], "subject": "Your invoice", "text": "Hello!"}'
```

The answer is `202` once the message is accepted:

```json
{ "message_id": "<…@mail.example.com>", "local": 0, "queued": 1 }
```

Add `html`, `cc`, `bcc`, `from` (one of your own addresses), `attachments`
(`name`, `type` and base64 `data`), `keep_sent`, or `send_at` (Unix time) to
send later. A finished message goes in `raw`, in base64, in place of its
parts.

## Managing the server

Paths start with `/api`:

```sh
# List the accounts
curl https://mail.example.com/api/accounts -H "Authorization: Bearer $REXMAIL_KEY"

# Add one; without a password the answer has a generated one
curl https://mail.example.com/api/accounts \
  -H "Authorization: Bearer $REXMAIL_KEY" \
  -H "Content-Type: application/json" \
  -d '{"address": "ana@example.com", "display_name": "Ana"}'

# What became of mail to someone
curl "https://mail.example.com/api/logs/deliveries?q=client@example.net" \
  -H "Authorization: Bearer $REXMAIL_KEY"
```

## DMARC reports

Providers like Gmail and Outlook send a daily aggregate report (RFC 7489) to
the addresses in a domain's DMARC record (`rua=mailto:…`). rexmail reads them
when the domain names a local address that collects them, under **DMARC
reports** in the panel or with `PUT /api/domains/{name}/dmarc`:

```sh
curl -X PUT https://mail.example.com/api/domains/example.com/dmarc \
  -H "Authorization: Bearer $REXMAIL_KEY" \
  -H "Content-Type: application/json" \
  -d '{"report_address": "dmarc@example.com"}'
```

- The address must reach a mailbox here. Mail to it is delivered as usual;
  reports attached to it as `.xml`, `.xml.gz` or `.zip` are read and kept as
  well. The domain's DNS records (`GET /api/domains/{name}/dns` and the
  setup wizard) then ask for `rua=mailto:<address>` in the DMARC record,
  adding it to an existing record and keeping its policy. An address in
  another domain also needs that domain to publish
  `<domain>._report._dmarc.<its domain> TXT "v=DMARC1"`; the answer names it
  in `authorization_record`.
- A report is kept only when it is about that domain or one of its
  subdomains. The same report (same reporter and id) sent again is ignored,
  and at most 500 a day are kept per domain.
- Anyone can mail that address, so reports are read with limits: 5 MB
  packed, 16 MB unpacked, 10,000 rows, 12 levels of nesting, no DTDs. A
  report past them is skipped.
- `GET /api/dmarc/summary?domain=&since=&until=` sums up a time (30 days
  by default): messages, DKIM, SPF and DMARC passes and rates, what receivers
  quarantined or rejected, and the 100 busiest sending addresses with their
  failures. `GET /api/dmarc/reports` lists the reports and
  `GET /api/dmarc/reports/{id}` shows one with its rows. Without `domain`,
  they cover every domain the caller manages; domain admins only ever see
  their own domains.
- Reports are removed `dmarc_report_days` (in `[logs]`, 180 by default; 0
  keeps them) after the time they cover ends.

## BIMI logos

BIMI lets mail apps show a domain's logo next to its mail. Set it under
**Domains → the domain** in the panel or with `PUT /api/domains/{name}/bimi`:

```sh
# Upload a logo, served at https://<panel>/.well-known/bimi/example.com.svg
jq -Rs '{logo_svg: .}' logo.svg | curl -X PUT \
  https://mail.example.com/api/domains/example.com/bimi \
  -H "Authorization: Bearer $REXMAIL_KEY" \
  -H "Content-Type: application/json" --data-binary @-

# Or point at one elsewhere, with a mark certificate
curl -X PUT https://mail.example.com/api/domains/example.com/bimi \
  -H "Authorization: Bearer $REXMAIL_KEY" \
  -H "Content-Type: application/json" \
  -d '{"logo_url": "https://cdn.example.com/logo.svg", "vmc_url": "https://cdn.example.com/vmc.pem"}'
```

- The domain's DNS records (the panel page, `GET /api/domains/{name}/dns`
  and the setup wizard, which can publish it at Cloudflare) then include
  `default._bimi.<domain> TXT "v=BIMI1; l=<logo>; a=<certificate or empty>"`.
- An uploaded logo must be SVG, at most 32 KB, with a `<title>` right
  under `<svg>`. Scripts, `on…` event handlers, `<image>`,
  `<foreignObject>`, `<a>`, animation, a DOCTYPE, and links or `url()`
  pointing outside the file are refused. That is a safety check, not a check
  of the whole SVG Tiny Portable/Secure profile BIMI asks for: export the
  logo as "SVG Tiny PS" from your design tool, and a logo without
  `baseProfile="tiny-ps"` gets a warning. The logo is served with a
  sandboxing `Content-Security-Policy`, so opening it runs nothing.
- Uploaded logos need the panel on an `https://` address
  (`[web] public_url`); logos elsewhere and certificates must be `https://`.
- Mail apps show the logo only when the domain's DMARC policy is
  `p=quarantine` or `p=reject` with `pct=100` (and `sp`, if set, the
  same). The DNS answer's `warnings` says when the published policy isn't.
- Domain admins set their own domains' logos. `DELETE` removes it.

## Answers and errors

Requests and answers are JSON. Times are Unix times in seconds and sizes are
bytes. Errors look like `{"error": "account not found"}`:

| Status | Meaning |
| --- | --- |
| 400, 422 | Something in the request is wrong |
| 401 | The key is missing, wrong or expired |
| 403 | The key doesn't have the scope, or can't be used from this address |
| 404 | It isn't there |
| 409 | It clashes with something, such as an address that exists |
| 429 | Too many failed sign-ins from this address |

## Reading mail

Use JMAP (RFC 8620, 8621), found at `/.well-known/jmap`, or IMAP, with an app
password. Calendars and contacts are at `/.well-known/caldav` and
`/.well-known/carddav`.

## Webhooks for new mail

Each person can have up to five webhooks, set under **Webhooks** in the panel.
Each webhook chooses its events (new webhooks get `message.received` unless
told otherwise):

| Event | When |
| --- | --- |
| `message.received` | A message was filed in one of the account's folders |
| `message.delivered` | The recipient's server took a message the account sent |
| `message.deferred` | A message the account sent failed for now; it will be tried again |
| `message.bounced` | A message the account sent was refused, or given up on after 5 days |

Every message filed in one of their folders (not Junk, unless the webhook asks
for it; never quarantined mail) is posted to each active webhook that chose
`message.received` as JSON:

```http
POST /new-mail HTTP/1.1
Content-Type: application/json
User-Agent: rexmail-webhooks/0.1.0
X-Rexmail-Event: message.received
X-Rexmail-Delivery: whd_1234
X-Rexmail-Signature: t=1765720000,v1=5257a869e7ecebeda32affa62cdca3fa51cad7e77a0e56ff536d0ce8e108d8bd

{
  "event": "message.received",
  "id": "evt_6940a1c0000001",
  "created_at": 1765720000,
  "account": "you@example.com",
  "folder": "INBOX",
  "junk": false,
  "spam_score": 0.4,
  "envelope": { "from": "ana@example.org", "to": "you@example.com" },
  "message": {
    "message_id": "abc@example.org",
    "subject": "Hello",
    "date": 1765719990,
    "from": [{ "name": "Ana", "address": "ana@example.org" }],
    "to": [{ "name": "", "address": "you@example.com" }],
    "cc": [],
    "reply_to": [],
    "in_reply_to": null,
    "size": 2048,
    "text": "Hi!",
    "text_truncated": false,
    "html": null,
    "html_truncated": false,
    "attachments": [
      { "filename": "a.pdf", "content_type": "application/pdf", "size": 1200, "inline": false }
    ]
  }
}
```

- `text` is cut at 64 KB and `html` at 256 KB, with `*_truncated` saying so.
  A webhook set not to send the message text leaves `text`, `html` and their
  flags out. Attachments are listed, not sent; read them over JMAP or IMAP.
- `v1` is the hex HMAC-SHA256 of `<t>.<raw body>` under the webhook's secret
  (`whsec_…`, shown once when the webhook is made or given a new one). Check
  it on the raw bytes, before parsing, and refuse a `t` more than a few
  minutes old.
- Any 2xx answer counts. Anything else, a timeout (15 seconds) or a refused
  connection is tried again after 1, 5, 15 and 30 minutes, then 1, 3, 6 and
  12 hours, then dropped. A retry keeps its `id` and `X-Rexmail-Delivery`, so
  a receiver can skip one it already handled. Redirects are not followed.
- Webhooks must use `https://` and reach the public internet: names are
  looked up for each post and refused if any of their addresses is private,
  local or reserved. Admins' webhooks may also use `http://` and addresses on
  the server or its network.
- At most 1000 posts wait for one webhook; past that, new mail isn't posted
  to it until it catches up. Switching a webhook off drops what was waiting.
- The **Send a test** button posts a `webhook.test` event at once and shows
  the answer.

### Events for sent mail

Each try to hand a message to another server is posted, once for each
recipient, to the webhooks of the account that owns the envelope sender (its
own address or one of its aliases: the account a bounce would reach). Mail
with an empty sender, like bounces, and mail forwarded from elsewhere has no
such account and isn't posted.

```json
{
  "event": "message.deferred",
  "id": "evt_6940a1c0000002",
  "created_at": 1765720000,
  "account": "you@example.com",
  "envelope": { "from": "sales@example.com", "to": "ana@example.org" },
  "message": { "message_id": "xyz@example.com", "subject": "Hello" },
  "delivery": {
    "status": "deferred",
    "remote_host": "mx.example.org",
    "reply": "451 4.7.1 Try again later",
    "attempts": 1,
    "queued_at": 1765719990,
    "next_attempt_at": 1765720300
  }
}
```

- `delivery.status` is `delivered`, `deferred` or `bounced`, matching the
  event. `remote_host` is the last server tried (empty when none could be
  found) and `reply` its answer or why it couldn't be reached, cut at 2000
  characters. `attempts` counts this one.
- `message.deferred` has `next_attempt_at`, a Unix time. Mail is tried again
  after 5, 10 and 30 minutes, then 1, 2, 4 and every 8 hours.
- `message.bounced` has `permanent` (the server refused it) and `gave_up`
  (still failing after 5 days in the queue).
- `message_id` and `subject` come from the message's header and are `null`
  when it can't be read.

### The panel API

The panel's own API has them at `/api/me/webhooks` (list, add), `PATCH` and
`DELETE /api/me/webhooks/{id}`, `POST /api/me/webhooks/{id}/secret` for a new
secret and `POST /api/me/webhooks/{id}/test`. Adding and changing take
`url`, `description`, `active` (changes only), `include_junk`,
`include_body` and `events`, a list of the event names above with at least
one in it; the list answer names them all in `events`.

## Notifications

People turn on new-mail notifications per browser under **Notifications** in
the panel (up to ten browsers or phones each). The webmail is also an
installable app (a web app manifest and a service worker at `/sw.js`); on an
iPhone or iPad, notifications need it added to the Home Screen.

When a message is filed in someone's INBOX (not Junk, never quarantined
mail), each of their browsers gets a Web Push message (RFC 8030):

- The body is encrypted for that browser with the `aes128gcm` content
  coding (RFC 8291), so the push service (Google, Mozilla, Apple or
  Microsoft) can't read it. Decrypted, it is small JSON:
  `{"from": "Ana Pop", "subject": "Lunch?", "mailbox_id": 3, "uid": 42}`,
  or only `{"mailbox_id": 3, "uid": 42}` for people who chose to hide the
  sender and subject on their lock screen.
- Requests carry `TTL: 86400`, `Urgency: normal` and a VAPID
  `Authorization` header (RFC 8292): an ES256 JWT for the push service's
  origin, valid for 12 hours, whose `sub` is the server's public address.
  The key pair is made on first use and kept in the database.
- A push service answering 404 or 410 means the browser is gone: it is
  forgotten. 429 and 5xx answers are tried again after 30 seconds, 2 and 10
  minutes. Push service addresses must be `https://` and public, under the
  same rules as webhooks, and redirects are not followed.

The panel's API: `GET /api/me/push` (devices, settings and the public key
for `applicationServerKey`), `GET /api/me/push/key`, `POST /api/me/push`
with what `PushSubscription.toJSON()` gives, `DELETE /api/me/push` with
`{"endpoint": …}` for this browser, `DELETE /api/me/push/{id}` for another
device, `PUT /api/me/push/settings` with `{"hide_content": true}` and
`POST /api/me/push/test`.

## AI help

With `[ai] enabled = true` in the server's settings and an Anthropic API key
(`api_key_file`, or the `ANTHROPIC_API_KEY` environment variable), people can
turn on **AI help** for themselves in the panel. Their messages then show
**Summarize** and **Draft reply**. Nothing goes to Anthropic before a click.
After a click, the server sends that one message's sender, recipients,
subject and text (HTML turned into text, cut at `max_input_bytes`) to the
Messages API, along with the person's instruction for a draft. A draft opens
as a reply in the compose window. It is never sent by itself.

The panel's API (session only):

- `GET /api/me/ai`: whether the server offers it, whether it is on for you,
  the model, and your requests today against `daily_limit`.
- `PUT /api/me/ai` with `{"enabled": true}`.
- `POST /api/me/ai/summarize` with `{"mailbox_id": 3, "uid": 42}` answers
  `{"summary": "…"}`.
- `POST /api/me/ai/draft` with `{"mailbox_id": 3, "uid": 42, "instruction":
  "say yes, propose Tuesday"}` (at most 1000 characters) answers
  `{"text": "…"}`.
- `GET /api/ai` (admins): whether it is on, why not if the key is missing,
  and how many people turned it on.

Only mail you may read can be used: your own folders, and shared folders that
allow reading. Each request counts against your daily limit, which resets at
midnight UTC (429 past it). API errors come back as plain messages: 502 when
the server's key or account is refused, 503 when Claude is busy or rate
limited, and 422 when Claude declines.
