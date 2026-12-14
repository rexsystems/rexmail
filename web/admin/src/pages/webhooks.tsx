import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRoundIcon, SendIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { SecretOnce } from "@/components/secret-once";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { ago } from "@/lib/format";

interface Webhook {
  id: number;
  url: string;
  description: string;
  active: boolean;
  include_junk: boolean;
  include_body: boolean;
  events: string[];
  created_at: number;
  last_at: number | null;
  last_ok: boolean | null;
  last_status: string;
  pending: number;
  secret_hint: string;
}

interface List {
  webhooks: Webhook[];
  max: number;
  may_use_http: boolean;
  events: string[];
}

// What each event means, in the order the server lists them.
const eventInfo: Record<string, { label: string; hint: string }> = {
  "message.received": {
    label: "New mail",
    hint: "A message filed in one of your folders.",
  },
  "message.delivered": {
    label: "Delivered",
    hint: "The recipient's server took a message you sent.",
  },
  "message.deferred": {
    label: "Delayed",
    hint: "A message you sent failed for now and will be tried again.",
  },
  "message.bounced": {
    label: "Bounced",
    hint: "A message you sent was refused, or given up on after 5 days.",
  },
};

function Events({
  id,
  all,
  value,
  onChange,
}: {
  id: string;
  all: string[];
  value: string[];
  onChange: (v: string[]) => void;
}) {
  return (
    <fieldset className="space-y-2">
      <legend className="mb-2 text-sm font-medium">Events</legend>
      <div className="grid gap-2 sm:grid-cols-2">
        {all.map((e) => {
          const checked = value.includes(e);
          return (
            <label
              key={e}
              htmlFor={`${id}-${e}`}
              className="flex items-start gap-2 text-sm"
            >
              <input
                id={`${id}-${e}`}
                type="checkbox"
                className="mt-0.5 size-4 accent-primary"
                checked={checked}
                // One event at least: switch the webhook off instead.
                disabled={checked && value.length === 1}
                onChange={(ev) =>
                  onChange(
                    ev.target.checked
                      ? all.filter((x) => x === e || value.includes(x))
                      : value.filter((x) => x !== e),
                  )
                }
              />
              <span className="space-y-0.5">
                <span className="block">{eventInfo[e]?.label ?? e}</span>
                <span className="block text-xs text-muted-foreground">
                  {eventInfo[e]?.hint ?? ""} <Mono>{e}</Mono>
                </span>
              </span>
            </label>
          );
        })}
      </div>
    </fieldset>
  );
}

const example = `{
  "event": "message.received",
  "id": "evt_…",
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
    "cc": [], "reply_to": [], "in_reply_to": null,
    "size": 2048,
    "text": "Hi!", "text_truncated": false,
    "html": null, "html_truncated": false,
    "attachments": [{ "filename": "a.pdf", "content_type": "application/pdf", "size": 1200, "inline": false }]
  }
}`;

const sentExample = `{
  "event": "message.deferred",
  "id": "evt_…",
  "created_at": 1765720000,
  "account": "you@example.com",
  "envelope": { "from": "you@example.com", "to": "ana@example.org" },
  "message": { "message_id": "xyz@example.com", "subject": "Hello" },
  "delivery": {
    "status": "deferred",
    "remote_host": "mx.example.org",
    "reply": "451 4.7.1 Try again later",
    "attempts": 1,
    "queued_at": 1765719990,
    "next_attempt_at": 1765720300
  }
}`;

const verify = `// Node.js
const crypto = require("crypto");
function verified(secret, header, rawBody) {
  const [t, v1] = header.split(",").map((p) => p.split("=")[1]);
  if (Math.abs(Date.now() / 1000 - Number(t)) > 300) return false;
  const want = crypto.createHmac("sha256", secret)
    .update(\`\${t}.\${rawBody}\`).digest("hex");
  return !!v1 && v1.length === want.length &&
    crypto.timingSafeEqual(Buffer.from(want), Buffer.from(v1));
}`;

function Status({ w }: { w: Webhook }) {
  if (!w.active) return <Badge variant="secondary">Off</Badge>;
  if (w.last_ok === null) return <Badge variant="outline">Not used yet</Badge>;
  return w.last_ok ? (
    <Badge variant="success">Working</Badge>
  ) : (
    <Badge variant="destructive">Failing</Badge>
  );
}

function Option({
  id,
  label,
  hint,
  checked,
  onChange,
  disabled,
}: {
  id: string;
  label: string;
  hint: string;
  checked: boolean;
  onChange: (v: boolean) => void;
  disabled?: boolean;
}) {
  return (
    <div className="flex items-start gap-3">
      <Switch
        id={id}
        checked={checked}
        onCheckedChange={onChange}
        disabled={disabled}
        className="mt-0.5"
      />
      <div className="space-y-0.5">
        <Label htmlFor={id}>{label}</Label>
        <p className="text-xs text-muted-foreground">{hint}</p>
      </div>
    </div>
  );
}

export function WebhooksPage() {
  const client = useQueryClient();
  const list = useQuery({
    queryKey: ["webhooks"],
    queryFn: () => api.get<List>("/me/webhooks"),
  });
  const refresh = () => client.invalidateQueries({ queryKey: ["webhooks"] });
  const [url, setUrl] = useState("");
  const [description, setDescription] = useState("");
  const [includeBody, setIncludeBody] = useState(true);
  const [includeJunk, setIncludeJunk] = useState(false);
  const [events, setEvents] = useState<string[]>(["message.received"]);
  const [secret, setSecret] = useState<{ value: string; url: string } | null>(
    null,
  );

  const add = useMutation({
    mutationFn: () =>
      api.post<{ webhook: Webhook; secret: string }>("/me/webhooks", {
        url: url.trim(),
        description: description.trim(),
        include_body: includeBody,
        include_junk: includeJunk,
        events,
      }),
    onSuccess: (r) => {
      setSecret({ value: r.secret, url: r.webhook.url });
      setUrl("");
      setDescription("");
      toast.success("Webhook added");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const change = useMutation({
    mutationFn: ({ id, ...body }: Partial<Webhook> & { id: number }) =>
      api.patch(`/me/webhooks/${id}`, body),
    onSuccess: refresh,
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (w: Webhook) => api.del(`/me/webhooks/${w.id}`),
    onSuccess: () => {
      toast.success("Webhook removed");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const test = useMutation({
    mutationFn: (w: Webhook) =>
      api.post<{ ok: boolean; status: string }>(`/me/webhooks/${w.id}/test`),
    onSuccess: (r) => {
      if (r.ok) toast.success(`The webhook answered ${r.status}`);
      else toast.error(`The test failed: ${r.status}`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const rotate = useMutation({
    mutationFn: (w: Webhook) =>
      api
        .post<{ secret: string }>(`/me/webhooks/${w.id}/secret`)
        .then((r) => ({ value: r.secret, url: w.url })),
    onSuccess: (s) => {
      setSecret(s);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const full = !!list.data && list.data.webhooks.length >= list.data.max;
  return (
    <>
      <PageHeader
        title="Webhooks"
        description="Get new mail, and what happened to mail you sent, posted as JSON to your own address: a bot, a ticket system, a spreadsheet or an automation tool. Every post is signed so you can tell it came from here."
      />
      {secret && (
        <div className="mb-6">
          <SecretOnce
            value={secret.value}
            note={`The signing secret for ${secret.url}. It's shown only now; if you lose it, make a new one.`}
          />
        </div>
      )}
      <form
        className="mb-6 space-y-4 rounded-lg border bg-card p-4"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="grid gap-3 sm:grid-cols-[minmax(0,2fr)_minmax(0,1fr)]">
          <div className="space-y-2">
            <Label htmlFor="wh-url">Address</Label>
            <Input
              id="wh-url"
              type="url"
              required
              placeholder="https://hooks.example.com/new-mail"
              value={url}
              onChange={(e) => setUrl(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="wh-desc">What it's for</Label>
            <Input
              id="wh-desc"
              placeholder="Optional"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </div>
        </div>
        <Events
          id="wh-new"
          all={list.data?.events ?? Object.keys(eventInfo)}
          value={events}
          onChange={setEvents}
        />
        <div className="grid gap-3 sm:grid-cols-2">
          <Option
            id="wh-body"
            label="Send the message text"
            hint="For new mail: the plain text and HTML, not only who sent it and the subject."
            checked={includeBody}
            onChange={setIncludeBody}
            disabled={!events.includes("message.received")}
          />
          <Option
            id="wh-junk"
            label="Include junk"
            hint="Also post mail the spam filter put in Junk."
            checked={includeJunk}
            onChange={setIncludeJunk}
            disabled={!events.includes("message.received")}
          />
        </div>
        <div className="flex flex-wrap items-center gap-3">
          <Button type="submit" disabled={add.isPending || full}>
            Add webhook
          </Button>
          <p className="text-xs text-muted-foreground">
            {full
              ? `You have the most webhooks you can keep (${list.data?.max}).`
              : list.data?.may_use_http
                ? "As an admin, you can also use http:// and addresses on this machine or your network."
                : "The address must start with https:// and be reachable from the internet."}
          </p>
        </div>
      </form>

      {list.isLoading || !list.data ? (
        <Skeleton className="h-32 w-full" />
      ) : list.data.webhooks.length === 0 ? (
        <Empty title="No webhooks">
          Your mail stays where it is either way; a webhook only gets told what
          happened.
        </Empty>
      ) : (
        <ul className="divide-y rounded-lg border">
          {list.data.webhooks.map((w) => (
            <li key={w.id} className="space-y-3 p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Mono className="truncate font-medium">{w.url}</Mono>
                    <Status w={w} />
                  </div>
                  {w.description && (
                    <p className="text-sm text-muted-foreground">
                      {w.description}
                    </p>
                  )}
                  <p className="text-xs text-muted-foreground">
                    Secret <Mono>{w.secret_hint}…</Mono>
                    {w.last_at !== null && (
                      <>
                        {" · "}last post {ago(w.last_at)}: {w.last_status}
                      </>
                    )}
                    {w.pending > 0 && (
                      <>
                        {" · "}
                        {w.pending} waiting to be sent again
                      </>
                    )}
                  </p>
                </div>
                <div className="flex items-center gap-1">
                  <Button
                    variant="outline"
                    size="sm"
                    onClick={() => test.mutate(w)}
                    disabled={test.isPending}
                  >
                    <SendIcon />
                    Send a test
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`New secret for ${w.url}`}
                    title="New secret"
                    onClick={() => rotate.mutate(w)}
                  >
                    <KeyRoundIcon />
                  </Button>
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Remove ${w.url}`}
                    title="Remove"
                    onClick={() => remove.mutate(w)}
                  >
                    <Trash2Icon />
                  </Button>
                </div>
              </div>
              <div className="flex flex-wrap gap-x-6 gap-y-3">
                <Option
                  id={`wh-${w.id}-on`}
                  label="On"
                  hint="Off drops anything waiting."
                  checked={w.active}
                  onChange={(v) => change.mutate({ id: w.id, active: v })}
                />
                <Option
                  id={`wh-${w.id}-body`}
                  label="Message text"
                  hint="Text and HTML in each post."
                  checked={w.include_body}
                  onChange={(v) => change.mutate({ id: w.id, include_body: v })}
                />
                <Option
                  id={`wh-${w.id}-junk`}
                  label="Junk too"
                  hint="Mail filed in Junk."
                  checked={w.include_junk}
                  onChange={(v) => change.mutate({ id: w.id, include_junk: v })}
                />
              </div>
              <Events
                id={`wh-${w.id}-events`}
                all={list.data.events}
                value={w.events}
                onChange={(v) => change.mutate({ id: w.id, events: v })}
              />
            </li>
          ))}
        </ul>
      )}

      <Section
        className="mt-8"
        title="What gets posted"
        description="A POST with a JSON body for each event the webhook asked for; this one is new mail. A webhook that doesn't answer with a 2xx status is tried again for about a day, with longer waits each time; redirects aren't followed."
      >
        <pre className="overflow-x-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed">
          {example}
        </pre>
      </Section>
      <Section
        title="Mail you sent"
        description="Each try to hand a message you sent to the recipient's server is posted as message.delivered, message.deferred (with the next try's time) or message.bounced (refused, or given up on after 5 days), once for each recipient. It goes to the account that owns the sender address, the one a bounce would reach."
      >
        <pre className="overflow-x-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed">
          {sentExample}
        </pre>
      </Section>
      <Section
        title="Checking the signature"
        description={
          <>
            Each post carries <Mono>X-Rexmail-Signature: t=…,v1=…</Mono>:{" "}
            <Mono>v1</Mono> is the hex HMAC-SHA256 of{" "}
            <Mono>{"<t>.<raw body>"}</Mono> under the webhook's secret. Refuse
            posts whose <Mono>t</Mono> is more than a few minutes old, and use{" "}
            <Mono>X-Rexmail-Delivery</Mono> to spot one you already handled.
          </>
        }
      >
        <pre className="overflow-x-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed">
          {verify}
        </pre>
      </Section>
    </>
  );
}
