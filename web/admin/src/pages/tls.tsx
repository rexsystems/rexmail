import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api } from "@/lib/api";
import { ago, date } from "@/lib/format";

type Policy = "none" | "may" | "encrypt" | "verify";

interface Rule {
  domain: string;
  policy: Policy;
  note: string;
  created_at: number;
}

interface Sts {
  domain: string;
  mode: "enforce" | "testing" | "none";
  mx: string[];
  fetched_at: number;
  expires_at: number;
  fresh: boolean;
}

const policies: { value: Policy; label: string; hint: string }[] = [
  {
    value: "verify",
    label: "Encrypt and check the certificate",
    hint: "Waits unless the server shows a valid certificate for its MX name.",
  },
  {
    value: "encrypt",
    label: "Always encrypt",
    hint: "Waits unless the server takes STARTTLS; any certificate.",
  },
  {
    value: "may",
    label: "Encrypt when offered",
    hint: "The default for every other destination.",
  },
  {
    value: "none",
    label: "Never encrypt",
    hint: "Only for a server whose TLS is broken.",
  },
];

const policyLabel = (p: Policy) =>
  policies.find((x) => x.value === p)?.label ?? p;

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

export function TlsPage() {
  const client = useQueryClient();
  const data = useQuery({
    queryKey: ["tls"],
    queryFn: () => api.get<{ policies: Rule[]; mta_sts: Sts[] }>("/tls"),
  });
  const [domain, setDomain] = useState("");
  const [policy, setPolicy] = useState<Policy>("verify");
  const [note, setNote] = useState("");

  const refresh = () => client.invalidateQueries({ queryKey: ["tls"] });
  const add = useMutation({
    mutationFn: () =>
      api.put<Rule>(`/tls/policies/${encodeURIComponent(domain.trim())}`, {
        policy,
        note,
      }),
    onSuccess: (r) => {
      toast.success(`Rule for ${r.domain} saved`);
      setDomain("");
      setNote("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (d: string) =>
      api.del(`/tls/policies/${encodeURIComponent(d)}`),
    onSuccess: (_, d) => {
      toast.success(`Rule for ${d} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const change = useMutation({
    mutationFn: (r: Rule) =>
      api.put(`/tls/policies/${encodeURIComponent(r.domain)}`, {
        policy: r.policy,
        note: r.note,
      }),
    onSuccess: (_, r) => {
      toast.success(`${r.domain}: ${policyLabel(r.policy).toLowerCase()}`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const rules = data.data?.policies ?? [];
  const sts = data.data?.mta_sts ?? [];

  return (
    <>
      <PageHeader
        title="TLS between servers"
        description="How outgoing mail is encrypted on its way to other servers. Mail always tries STARTTLS; these rules make it insist, or skip it, for chosen destinations."
      />

      <form
        className="mb-6 grid items-end gap-3 rounded-lg border bg-card p-4 sm:grid-cols-[minmax(0,1.6fr)_minmax(0,1.6fr)_minmax(0,1.4fr)_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="tls-domain">Destination</Label>
          <Input
            id="tls-domain"
            required
            placeholder="bank.example.org"
            value={domain}
            onChange={(e) => setDomain(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="tls-policy">Rule</Label>
          <select
            id="tls-policy"
            className={`${selectClass} w-full`}
            value={policy}
            onChange={(e) => setPolicy(e.target.value as Policy)}
          >
            {policies.map((p) => (
              <option key={p.value} value={p.value}>
                {p.label}
              </option>
            ))}
          </select>
        </div>
        <div className="space-y-2">
          <Label htmlFor="tls-note">Note</Label>
          <Input
            id="tls-note"
            placeholder="Optional"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
        <Button type="submit" disabled={add.isPending || !domain.trim()}>
          Add rule
        </Button>
        <p className="text-xs text-muted-foreground sm:col-span-4">
          {policies.find((p) => p.value === policy)?.hint} Write{" "}
          <span className="font-mono">.example.org</span> for every name under a
          domain.
        </p>
      </form>

      {data.isLoading ? (
        <Skeleton className="h-32 w-full" />
      ) : rules.length === 0 ? (
        <Empty title="No rules">
          Every destination gets encryption when it offers it, and the rules its
          own MTA-STS policy asks for.
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>Destination</TableHead>
                <TableHead>Rule</TableHead>
                <TableHead>Note</TableHead>
                <TableHead>Added</TableHead>
                <TableHead className="w-12" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rules.map((r) => (
                <TableRow key={r.domain}>
                  <TableCell className="font-medium">{r.domain}</TableCell>
                  <TableCell>
                    <select
                      aria-label={`Rule for ${r.domain}`}
                      className={selectClass}
                      value={r.policy}
                      onChange={(e) =>
                        change.mutate({
                          ...r,
                          policy: e.target.value as Policy,
                        })
                      }
                    >
                      {policies.map((p) => (
                        <option key={p.value} value={p.value}>
                          {p.label}
                        </option>
                      ))}
                    </select>
                  </TableCell>
                  <TableCell className="max-w-56 truncate text-muted-foreground">
                    {r.note || "None"}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {date(r.created_at)}
                  </TableCell>
                  <TableCell>
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Remove the rule for ${r.domain}`}
                      title="Remove"
                      onClick={() => remove.mutate(r.domain)}
                    >
                      <Trash2Icon />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <Section
        title="MTA-STS policies"
        className="mt-8"
        description="Domains that publish MTA-STS promise valid TLS on their mail servers. In enforce mode mail to them goes only to the servers they list, with a checked certificate. A rule above wins over a policy."
      >
        {sts.length === 0 ? (
          <Empty title="None learned yet">
            The server reads a domain's policy the first time it sends mail
            there.
          </Empty>
        ) : (
          <div className="overflow-hidden rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>Domain</TableHead>
                  <TableHead>Mode</TableHead>
                  <TableHead>Mail servers</TableHead>
                  <TableHead>Fetched</TableHead>
                  <TableHead>Good until</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {sts.map((p) => (
                  <TableRow key={p.domain}>
                    <TableCell className="font-medium">{p.domain}</TableCell>
                    <TableCell>
                      <Badge
                        variant={p.mode === "enforce" ? "secondary" : "outline"}
                      >
                        {p.mode}
                      </Badge>
                    </TableCell>
                    <TableCell className="font-mono text-[0.8125rem] text-muted-foreground">
                      {p.mx.join(", ") || "None"}
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {ago(p.fetched_at)}
                    </TableCell>
                    <TableCell className="text-muted-foreground">
                      {p.fresh ? date(p.expires_at) : "Expired"}
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </Section>
    </>
  );
}

/** One person's choice to insist on TLS, for the security page and the accounts sheet. */
export function TlsChoices({
  path,
  queryKey,
}: {
  path: string;
  queryKey: unknown[];
}) {
  const client = useQueryClient();
  const q = useQuery({
    queryKey,
    queryFn: () => api.get<{ require_in: boolean; require_out: boolean }>(path),
  });
  const save = useMutation({
    mutationFn: (v: { require_in: boolean; require_out: boolean }) =>
      api.put(path, v),
    onSuccess: () => {
      toast.success("Saved");
      client.invalidateQueries({ queryKey });
    },
    onError: (e) => toast.error(e.message),
  });
  if (!q.data) return <Skeleton className="h-28 w-full" />;
  const v = q.data;
  const row = (
    key: "require_in" | "require_out",
    title: string,
    text: string,
  ) => (
    <label className="flex items-center justify-between gap-4 px-4 py-3">
      <span>
        <span className="block text-sm font-medium">{title}</span>
        <span className="block text-sm text-muted-foreground">{text}</span>
      </span>
      <Switch
        checked={v[key]}
        disabled={save.isPending}
        onCheckedChange={(c) => save.mutate({ ...v, [key]: c })}
      />
    </label>
  );
  return (
    <div className="divide-y rounded-lg border bg-card">
      {row(
        "require_in",
        "Incoming mail only over TLS",
        "Servers that don't encrypt are turned away and must retry over TLS.",
      )}
      {row(
        "require_out",
        "Outgoing mail only over TLS",
        "Mail waits in the queue, up to five days, until the other server takes it encrypted.",
      )}
    </div>
  );
}
