import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRoundIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, PageHeader, Section } from "@/components/page";
import { SecretOnce } from "@/components/secret-once";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { ago, date } from "@/lib/format";

type Scope = "send" | "read" | "write";

interface ApiKey {
  id: number;
  name: string;
  prefix: string;
  scopes: Scope[];
  allowed_ips: string[];
  created_at: number;
  expires_at: number;
  last_used: number;
  last_ip: string;
}

const scopeText: Record<Scope, { label: string; hint: string }> = {
  send: { label: "Send mail", hint: "Send from your addresses with POST /api/v1/send." },
  read: { label: "Read admin data", hint: "Look at domains, accounts, aliases and activity." },
  write: { label: "Change admin data", hint: "Everything an admin can do in this panel, reading included." },
};

const lifetimes = [
  { days: 30, label: "30 days" },
  { days: 90, label: "90 days" },
  { days: 365, label: "1 year" },
  { days: 0, label: "Never" },
];

export function ApiKeysPage() {
  const client = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ["api-keys"],
    queryFn: () => api.get<{ api_keys: ApiKey[]; admin: boolean }>("/me/api-keys"),
  });
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [scopes, setScopes] = useState<Scope[]>(["send"]);
  const [ips, setIps] = useState("");
  const [days, setDays] = useState(90);
  const [made, setMade] = useState<{ name: string; key: string } | null>(null);

  const add = useMutation({
    mutationFn: () =>
      api.post<ApiKey & { key: string }>("/me/api-keys", {
        name: name.trim(),
        scopes,
        days,
        allowed_ips: ips
          .split(/[\s,]+/)
          .map((s) => s.trim())
          .filter(Boolean),
      }),
    onSuccess: (k) => {
      setMade({ name: k.name, key: k.key });
      setAdding(false);
      setName("");
      setIps("");
      client.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/me/api-keys/${id}`),
    onSuccess: () => {
      toast.success("API key removed. Anything using it stops working now.");
      client.invalidateQueries({ queryKey: ["api-keys"] });
    },
    onError: (e) => toast.error(e.message),
  });

  const admin = data?.admin ?? false;
  const offered: Scope[] = admin ? ["send", "read", "write"] : ["send"];
  const toggle = (s: Scope, on: boolean) => setScopes((cur) => (on ? [...cur, s] : cur.filter((x) => x !== s)));
  const keys = data?.api_keys ?? [];
  const now = Date.now() / 1000;

  return (
    <>
      <PageHeader
        title="API keys"
        description="Keys let scripts and services send mail as you, or manage the server, without your password. Each key does only what you tick."
      >
        {!adding && !made && (
          <Button onClick={() => setAdding(true)}>
            <PlusIcon />
            New API key
          </Button>
        )}
      </PageHeader>
      <div className="max-w-3xl">
        {made && (
          <div className="mb-6 space-y-3">
            <SecretOnce value={made.key} note={`The key for ${made.name}. It's shown only now; if you lose it, remove it and make a new one.`} />
            <Button size="sm" variant="outline" onClick={() => setMade(null)}>
              Done
            </Button>
          </div>
        )}
        {adding && (
          <form
            className="mb-6 grid gap-5 rounded-lg border bg-card p-5"
            onSubmit={(e) => {
              e.preventDefault();
              add.mutate();
            }}
          >
            <div className="max-w-md space-y-2">
              <Label htmlFor="key-name">What is it for?</Label>
              <Input id="key-name" autoFocus required maxLength={80} placeholder="Invoices from the shop" value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            <fieldset className="space-y-3">
              <legend className="mb-1 text-sm font-medium">It may</legend>
              {offered.map((s) => (
                <label key={s} className="flex items-start gap-2.5 text-sm">
                  <input type="checkbox" className="mt-0.5 size-4 accent-primary" checked={scopes.includes(s)} onChange={(e) => toggle(s, e.target.checked)} />
                  <span>
                    {scopeText[s].label}
                    <span className="block text-xs text-muted-foreground">{scopeText[s].hint}</span>
                  </span>
                </label>
              ))}
            </fieldset>
            <div className="grid gap-5 sm:grid-cols-2">
              <div className="space-y-2">
                <Label htmlFor="key-ips">Only from these addresses</Label>
                <Input id="key-ips" placeholder="203.0.113.7, 10.0.0.0/8" value={ips} onChange={(e) => setIps(e.target.value)} />
                <p className="text-xs text-muted-foreground">Leave empty to allow any address.</p>
              </div>
              <div className="space-y-2">
                <span className="text-sm font-medium">Stops working after</span>
                <div className="flex flex-wrap gap-1.5">
                  {lifetimes.map((l) => (
                    <Button key={l.days} type="button" size="sm" variant={days === l.days ? "default" : "outline"} onClick={() => setDays(l.days)}>
                      {l.label}
                    </Button>
                  ))}
                </div>
              </div>
            </div>
            <div className="flex gap-2">
              <Button type="submit" disabled={add.isPending || !name.trim() || scopes.length === 0}>
                Make key
              </Button>
              <Button type="button" variant="ghost" onClick={() => setAdding(false)}>
                Cancel
              </Button>
            </div>
          </form>
        )}

        {isLoading ? (
          <Skeleton className="h-32 w-full" />
        ) : keys.length === 0 ? (
          <Empty title="No API keys yet">A script with a key sends mail through this server like you do from the webmail.</Empty>
        ) : (
          <ul className="divide-y rounded-lg border bg-card">
            {keys.map((k) => {
              const expired = k.expires_at !== 0 && k.expires_at <= now;
              return (
                <li key={k.id} className="flex items-center gap-4 px-4 py-3">
                  <KeyRoundIcon className="size-4 text-muted-foreground" />
                  <div className="min-w-0 flex-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <p className="truncate text-sm font-medium">{k.name}</p>
                      <code className="font-mono text-xs text-muted-foreground">{k.prefix}…</code>
                      {k.scopes.map((s) => (
                        <Badge key={s} variant="outline">
                          {scopeText[s].label}
                        </Badge>
                      ))}
                      {expired && <Badge variant="destructive">Expired</Badge>}
                    </div>
                    <p className="mt-0.5 text-xs text-muted-foreground">
                      Added {date(k.created_at)}
                      {k.expires_at && !expired ? ` · until ${date(k.expires_at)}` : ""}
                      {k.allowed_ips.length ? ` · only from ${k.allowed_ips.join(", ")}` : ""}
                      {k.last_used ? ` · last used ${ago(k.last_used)}${k.last_ip ? ` from ${k.last_ip}` : ""}` : " · not used yet"}
                    </p>
                  </div>
                  <Button variant="ghost" size="icon-sm" aria-label={`Remove ${k.name}`} title="Remove" onClick={() => remove.mutate(k.id)}>
                    <Trash2Icon />
                  </Button>
                </li>
              );
            })}
          </ul>
        )}

        <Section title="Sending with a key" className="mt-8">
          <pre className="overflow-x-auto rounded-lg border bg-card p-4 font-mono text-xs leading-relaxed">{`curl https://${location.host}/api/v1/send \\
  -H "Authorization: Bearer rxk_…" \\
  -H "Content-Type: application/json" \\
  -d '{"to": ["client@example.com"], "subject": "Your invoice", "text": "Hello!"}'`}</pre>
          <p className="mt-3 text-sm text-muted-foreground">
            The answer is <code className="font-mono text-xs">202</code> with the message ID once the mail is on its way. Admin keys use the same addresses as this
            panel, such as <code className="font-mono text-xs">GET /api/accounts</code>.
          </p>
        </Section>
      </div>
    </>
  );
}
