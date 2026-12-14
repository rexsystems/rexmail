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
Every message filed in one of their folders (not Junk, unless the webhook asks
for it; never quarantined mail) is posted to each active webhook as JSON:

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

The panel's own API has them at `/api/me/webhooks` (list, add), `PATCH` and
`DELETE /api/me/webhooks/{id}`, `POST /api/me/webhooks/{id}/secret` for a new
secret and `POST /api/me/webhooks/{id}/test`.
