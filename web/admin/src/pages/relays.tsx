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
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, type Domain } from "@/lib/api";

interface Relay {
  id: number;
  host: string;
  port: number;
  username: string;
  has_login: boolean;
  created_at: number;
  domains: string[];
}

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

export function RelaysPage() {
  const client = useQueryClient();
  const relays = useQuery({ queryKey: ["relays"], queryFn: () => api.get<{ relays: Relay[]; default: number | null }>("/relays") });
  const domains = useQuery({ queryKey: ["domains"], queryFn: () => api.get<Domain[]>("/domains") });
  const [host, setHost] = useState("");
  const [port, setPort] = useState("587");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");

  const refresh = () => client.invalidateQueries({ queryKey: ["relays"] });
  const add = useMutation({
    mutationFn: () => api.post("/relays", { host: host.trim(), port: Number(port), username: username.trim(), password }),
    onSuccess: () => {
      toast.success(`${host.trim()} added`);
      setHost("");
      setUsername("");
      setPassword("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (r: Relay) => api.del(`/relays/${r.id}`),
    onSuccess: (_, r) => {
      toast.success(`${r.host} removed. Its domains send directly again.`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const setDefault = useMutation({
    mutationFn: (id: number | null) => api.put("/relays/default", { id }),
    onSuccess: () => {
      toast.success("Saved");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const setDomain = useMutation({
    mutationFn: ({ domain, id }: { domain: string; id: number | null }) => api.put(`/domains/${encodeURIComponent(domain)}/relay`, { id }),
    onSuccess: (_, v) => {
      toast.success(`Saved for ${v.domain}`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const list = relays.data?.relays ?? [];
  const relayOf = (d: string) => list.find((r) => r.domains.includes(d))?.id ?? null;
  const choice = (value: number | null, onChange: (id: number | null) => void, label: string, none: string) => (
    <select aria-label={label} className={selectClass} value={value ?? ""} onChange={(e) => onChange(e.target.value ? Number(e.target.value) : null)}>
      <option value="">{none}</option>
      {list.map((r) => (
        <option key={r.id} value={r.id}>
          {r.host}:{r.port}
        </option>
      ))}
    </select>
  );

  return (
    <>
      <PageHeader
        title="Relay hosts"
        description="Send outgoing mail through another server, such as your provider's smarthost, instead of straight to each recipient. Mail to a relay always goes encrypted, with a checked certificate."
      />

      <form
        className="mb-6 grid items-end gap-3 rounded-lg border bg-card p-4 sm:grid-cols-[minmax(0,2fr)_6rem_minmax(0,1.5fr)_minmax(0,1.5fr)_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="relay-host">Host</Label>
          <Input id="relay-host" required placeholder="smtp.relay.example" value={host} onChange={(e) => setHost(e.target.value)} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="relay-port">Port</Label>
          <Input id="relay-port" required inputMode="numeric" value={port} onChange={(e) => setPort(e.target.value.replace(/\D/g, ""))} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="relay-user">User name</Label>
          <Input id="relay-user" autoComplete="off" placeholder="Optional" value={username} onChange={(e) => setUsername(e.target.value)} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="relay-pass">Password</Label>
          <Input id="relay-pass" type="password" autoComplete="new-password" placeholder="Optional" value={password} onChange={(e) => setPassword(e.target.value)} />
        </div>
        <Button type="submit" disabled={add.isPending || !host.trim()}>
          Add relay
        </Button>
      </form>

      {relays.isLoading ? (
        <Skeleton className="h-32 w-full" />
      ) : list.length === 0 ? (
        <Empty title="No relay hosts">Mail goes straight to each recipient's server, which is what most servers want.</Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>Relay</TableHead>
                <TableHead>Login</TableHead>
                <TableHead>Used by</TableHead>
                <TableHead className="w-12" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="font-medium">
                    {r.host}
                    <span className="text-muted-foreground">:{r.port}</span>
                    <span className="ml-2 text-xs text-muted-foreground">{r.port === 465 ? "TLS" : "STARTTLS"}</span>
                  </TableCell>
                  <TableCell className="text-muted-foreground">{r.has_login ? r.username : "None"}</TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1.5">
                      {relays.data?.default === r.id && <Badge variant="secondary">Whole server</Badge>}
                      {r.domains.map((d) => (
                        <Badge key={d} variant="outline">
                          {d}
                        </Badge>
                      ))}
                      {relays.data?.default !== r.id && r.domains.length === 0 && <span className="text-sm text-muted-foreground">Nothing yet</span>}
                    </div>
                  </TableCell>
                  <TableCell>
                    <Button variant="ghost" size="icon-sm" aria-label={`Remove ${r.host}`} title="Remove" onClick={() => remove.mutate(r)}>
                      <Trash2Icon />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      {list.length > 0 && (
        <div className="max-w-3xl">
          <Section title="Whole server" description="Domains without their own choice below send through this relay." className="mt-8">
            {choice(relays.data?.default ?? null, (id) => setDefault.mutate(id), "Relay for the whole server", "Send directly")}
          </Section>
          <Section title="Per domain" description="A domain's own choice wins over the whole server's.">
            <ul className="divide-y rounded-lg border bg-card">
              {(domains.data ?? []).map((d) => (
                <li key={d.name} className="flex items-center justify-between gap-4 px-4 py-2.5">
                  <span className="text-sm font-medium">{d.name}</span>
                  {choice(relayOf(d.name), (id) => setDomain.mutate({ domain: d.name, id }), `Relay for ${d.name}`, "Server default")}
                </li>
              ))}
            </ul>
          </Section>
        </div>
      )}
    </>
  );
}
