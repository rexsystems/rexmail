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
