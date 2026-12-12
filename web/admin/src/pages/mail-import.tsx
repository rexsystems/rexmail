import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { EllipsisIcon, PlayIcon, PlusIcon, SquareIcon } from "lucide-react";
import type * as React from "react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader, Section } from "@/components/page";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetFooter, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { ago, bytes, dateTime } from "@/lib/format";
import { useMe } from "@/lib/session";

interface Counts {
  folders: number;
  folders_total: number;
  copied: number;
  skipped: number;
  duplicates: number;
  failed: number;
  bytes: number;
  flags_updated: number;
  deleted: number;
}

interface Live {
  run_id: number;
  started_at: number;
  folder: string;
  folder_done: number;
  folder_todo: number;
  counts: Counts;
}

interface Job {
  id: number;
  account: string;
  name: string;
  host: string;
  port: number;
  security: "tls" | "starttls" | "plain";
  fingerprint: string;
  username: string;
  folders: { include: string[]; exclude: string[]; map: [string, string][]; prefix: string };
  mode: "once" | "sync";
  interval_minutes: number;
  enabled: boolean;
  sync_flags: boolean;
  mirror_deletes: boolean;
  max_age_days: number;
  max_message_mb: number;
  rate_messages: number;
  rate_kbps: number;
  allow_private: boolean;
  next_run_at: number;
  run_now: boolean;
  last_run_at: number;
  last_status: string;
  last_error: string;
  live: Live | null;
  folder_totals: { remote: string; local: string; copied: number }[];
}

interface Run {
  id: number;
  started_at: number;
  finished_at: number;
  status: string;
  trigger: string;
  counts: Counts;
  error: string;
}

interface Planned {
  remote: string;
  local: string | null;
  note: string;
}

type TestResult = { ok: true; capabilities: string[]; folders: Planned[] } | { ok: false; error: string; fingerprint?: string | null };

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

const statusBadge: Record<string, { label: string; variant: "success" | "destructive" | "warning" | "secondary" | "outline" }> = {
  ok: { label: "Up to date", variant: "success" },
  partial: { label: "Some folders failed", variant: "warning" },
  error: { label: "Failed", variant: "destructive" },
  stopped: { label: "Stopped", variant: "secondary" },
  interrupted: { label: "Interrupted", variant: "warning" },
  never: { label: "Not run yet", variant: "outline" },
};

function JobStatus({ job }: { job: Job }) {
  if (job.live) {
    const c = job.live.counts;
    return (
      <div className="space-y-1">
        <Badge variant="default">Running</Badge>
        <p className="text-xs text-muted-foreground">
          {job.live.folder ? `${job.live.folder}: ${job.live.folder_done} of ${job.live.folder_todo}` : "Connecting"} · {c.copied} copied
        </p>
      </div>
    );
  }
  if (job.run_now) return <Badge variant="secondary">Starting soon</Badge>;
  const s = statusBadge[job.last_status] ?? statusBadge.never;
  return (
    <div className="space-y-1">
      <Badge variant={s.variant}>{s.label}</Badge>
      {job.last_error && <p className="max-w-64 truncate text-xs text-destructive" title={job.last_error}>{job.last_error}</p>}
    </div>
  );
}

export function MailImportPage() {
  const { data: me } = useMe();
  const admin = me?.role === "admin";
  const client = useQueryClient();
  const [all, setAll] = useState(admin);
  const [editing, setEditing] = useState<Job | "new" | null>(null);
  const [history, setHistory] = useState<Job | null>(null);
  const [removing, setRemoving] = useState<Job | null>(null);

  const jobs = useQuery({
    queryKey: ["sync", all],
    queryFn: () => api.get<{ jobs: Job[]; users_allowed: boolean; can_manage: boolean }>(`/sync/jobs${all ? "?all=true" : ""}`),
    // Follow running jobs closely, idle ones now and then.
    refetchInterval: (q) => (q.state.data?.jobs.some((j) => j.live || j.run_now) ? 2000 : 15000),
  });
  const refresh = () => client.invalidateQueries({ queryKey: ["sync"] });
  const action = useMutation({
    mutationFn: ({ job, what }: { job: Job; what: "run" | "stop" | "delete" }) =>
      what === "delete" ? api.del(`/sync/jobs/${job.id}`) : api.post(`/sync/jobs/${job.id}/${what}`),
    onSuccess: (_, { job, what }) => {
      toast.success(what === "run" ? "It starts in a moment" : what === "stop" ? "Stopping after the current message" : `Removed ${job.name || job.host}. Mail it copied stays.`);
      setRemoving(null);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const list = jobs.data?.jobs ?? [];
  return (
    <>
      <PageHeader
        title="Import mail"
        description="Copy mail from another provider's IMAP server into a mailbox here, once or again and again while people move over. The other mailbox is only read, never changed."
      >
        {jobs.data?.can_manage && (
          <Button onClick={() => setEditing("new")}>
            <PlusIcon />
            New import
          </Button>
        )}
      </PageHeader>

      {admin && (
        <div className="mb-4 flex items-center gap-2 text-sm">
          <Button variant={all ? "secondary" : "ghost"} size="sm" onClick={() => setAll(true)}>
            Every account
          </Button>
          <Button variant={all ? "ghost" : "secondary"} size="sm" onClick={() => setAll(false)}>
            Only mine
          </Button>
        </div>
      )}

      {jobs.isLoading ? (
        <Skeleton className="h-32 w-full" />
      ) : list.length === 0 ? (
        <Empty title="No imports yet">
          {jobs.data?.can_manage
            ? "Add one with the address of your old provider's IMAP server and your login there. Many providers want an app password for this."
            : "Imports are turned off on this server. Ask an admin to set one up for you."}
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>From</TableHead>
                {all && <TableHead>Into</TableHead>}
                <TableHead>When</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="w-24" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((j) => (
                <TableRow key={j.id}>
                  <TableCell>
                    <p className="font-medium">{j.name || j.host}</p>
                    <p className="text-xs text-muted-foreground">
                      {j.username} at {j.host}:{j.port}
                    </p>
                  </TableCell>
                  {all && <TableCell className="text-muted-foreground">{j.account}</TableCell>}
                  <TableCell className="text-sm">
                    {!j.enabled ? (
                      <span className="text-muted-foreground">{j.mode === "once" && j.last_status === "ok" ? "Done" : "Off"}</span>
                    ) : j.mode === "once" ? (
                      "Once"
                    ) : (
                      `Every ${j.interval_minutes >= 60 && j.interval_minutes % 60 === 0 ? `${j.interval_minutes / 60} h` : `${j.interval_minutes} min`}`
                    )}
                    {j.last_run_at > 0 && <p className="text-xs text-muted-foreground">Last {ago(j.last_run_at)}</p>}
                  </TableCell>
                  <TableCell>
                    <JobStatus job={j} />
                  </TableCell>
                  <TableCell>
                    <div className="flex justify-end gap-1">
                      {j.live ? (
                        <Button variant="ghost" size="icon-sm" title="Stop" aria-label={`Stop ${j.host}`} onClick={() => action.mutate({ job: j, what: "stop" })}>
                          <SquareIcon />
                        </Button>
                      ) : (
                        <Button variant="ghost" size="icon-sm" title="Run now" aria-label={`Run ${j.host} now`} onClick={() => action.mutate({ job: j, what: "run" })}>
                          <PlayIcon />
                        </Button>
                      )}
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button variant="ghost" size="icon-sm" aria-label={`Options for ${j.host}`}>
                            <EllipsisIcon />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuItem onSelect={() => setHistory(j)}>History</DropdownMenuItem>
                          <DropdownMenuItem onSelect={() => setEditing(j)}>Edit</DropdownMenuItem>
                          <DropdownMenuItem variant="destructive" onSelect={() => setRemoving(j)}>
                            Remove
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      {admin && <SyncSettings />}

      {editing && <JobSheet job={editing === "new" ? null : editing} admin={admin} onClose={() => setEditing(null)} onSaved={refresh} />}
      {history && <HistorySheet job={history} onClose={() => setHistory(null)} />}
      <AlertDialog open={removing !== null} onOpenChange={(o) => !o && setRemoving(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove this import?</AlertDialogTitle>
            <AlertDialogDescription>
              It stops and its history goes. Mail it already copied stays where it is.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction destructive onClick={() => removing && action.mutate({ job: removing, what: "delete" })}>
              Remove
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

function SyncSettings() {
  const client = useQueryClient();
  const s = useQuery({ queryKey: ["sync-settings"], queryFn: () => api.get<{ users_allowed: boolean; concurrency: number }>("/sync/settings") });
  const save = useMutation({
    mutationFn: (v: { users_allowed: boolean; concurrency: number }) => api.put("/sync/settings", v),
    onSuccess: () => {
      toast.success("Saved");
      client.invalidateQueries({ queryKey: ["sync-settings"] });
      client.invalidateQueries({ queryKey: ["sync"] });
    },
    onError: (e) => toast.error(e.message),
  });
  if (!s.data) return null;
  const v = s.data;
  return (
    <Section title="For the whole server" className="mt-8 max-w-3xl">
      <div className="space-y-3">
        <label className="flex items-start justify-between gap-4 rounded-lg border bg-card p-3">
          <span className="space-y-0.5">
            <span className="block text-sm font-medium">People can set up their own imports</span>
            <span className="block text-xs text-muted-foreground">
              Only from public servers on ports 993 and 143. Admins can import from any address.
            </span>
          </span>
          <Switch checked={v.users_allowed} onCheckedChange={(on) => save.mutate({ ...v, users_allowed: on })} />
        </label>
        <div className="flex items-center justify-between gap-4 rounded-lg border bg-card p-3">
          <span className="space-y-0.5">
            <span className="block text-sm font-medium">Imports at the same time</span>
            <span className="block text-xs text-muted-foreground">The others wait their turn.</span>
          </span>
          <select
            aria-label="Imports at the same time"
            className={selectClass}
            value={v.concurrency}
            onChange={(e) => save.mutate({ ...v, concurrency: Number(e.target.value) })}
          >
            {[1, 2, 3, 4, 6, 8].map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
        </div>
      </div>
    </Section>
  );
}

interface Form {
  account: string;
  name: string;
  host: string;
  port: string;
  security: "tls" | "starttls" | "plain";
  fingerprint: string;
  username: string;
  password: string;
  include: string;
  exclude: string;
  map: string;
  prefix: string;
  mode: "once" | "sync";
  interval_minutes: string;
  enabled: boolean;
  sync_flags: boolean;
  mirror_deletes: boolean;
  max_age_days: string;
  max_message_mb: string;
  rate_messages: string;
  rate_kbps: string;
}

function formOf(j: Job | null): Form {
  return {
    account: j?.account ?? "",
    name: j?.name ?? "",
    host: j?.host ?? "",
    port: String(j?.port ?? 993),
    security: j?.security ?? "tls",
    fingerprint: j?.fingerprint ?? "",
    username: j?.username ?? "",
    password: "",
    include: j?.folders.include.join("\n") ?? "",
    exclude: j?.folders.exclude.join("\n") ?? "",
    map: j?.folders.map.map(([a, b]) => `${a} => ${b}`).join("\n") ?? "",
    prefix: j?.folders.prefix ?? "",
    mode: j?.mode ?? "sync",
    interval_minutes: String(j?.interval_minutes ?? 60),
    enabled: j?.enabled ?? true,
    sync_flags: j?.sync_flags ?? true,
    mirror_deletes: j?.mirror_deletes ?? false,
    max_age_days: String(j?.max_age_days ?? 0),
    max_message_mb: String(j?.max_message_mb ?? 0),
    rate_messages: String(j?.rate_messages ?? 0),
    rate_kbps: String(j?.rate_kbps ?? 0),
  };
}

function body(f: Form) {
  const n = (s: string) => Number(s) || 0;
  return {
    ...(f.account.trim() ? { account: f.account.trim() } : {}),
    name: f.name,
    host: f.host.trim(),
    port: n(f.port),
    security: f.security,
    fingerprint: f.fingerprint,
    username: f.username,
    password: f.password,
    include: f.include,
    exclude: f.exclude,
    map: f.map,
    prefix: f.prefix,
    mode: f.mode,
    interval_minutes: n(f.interval_minutes),
    enabled: f.enabled,
    sync_flags: f.sync_flags,
    mirror_deletes: f.mirror_deletes,
    max_age_days: n(f.max_age_days),
    max_message_mb: n(f.max_message_mb),
    rate_messages: n(f.rate_messages),
    rate_kbps: n(f.rate_kbps),
  };
}

function Field({ id, label, hint, children }: { id: string; label: string; hint?: string; children: React.ReactNode }) {
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>{label}</Label>
      {children}
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  );
}

function Toggle({ label, hint, checked, onChange }: { label: string; hint: string; checked: boolean; onChange: (v: boolean) => void }) {
  return (
    <label className="flex items-start justify-between gap-4 rounded-lg border p-3">
      <span className="space-y-0.5">
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-xs text-muted-foreground">{hint}</span>
      </span>
      <Switch checked={checked} onCheckedChange={onChange} />
    </label>
  );
}

function JobSheet({ job, admin, onClose, onSaved }: { job: Job | null; admin: boolean; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<Form>(() => formOf(job));
  const [test, setTest] = useState<TestResult | null>(null);
  const set = <K extends keyof Form>(k: K, v: Form[K]) => setF((x) => ({ ...x, [k]: v }));

  const save = useMutation({
    mutationFn: () => (job ? api.put(`/sync/jobs/${job.id}`, body(f)) : api.post("/sync/jobs", body(f))),
    onSuccess: () => {
      toast.success(job ? "Saved" : "Import added. It starts in a moment.");
      onSaved();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  const check = useMutation({
    mutationFn: () => (job && !f.password ? api.post<TestResult>(`/sync/jobs/${job.id}/test`) : api.post<TestResult>("/sync/test", body(f))),
    onSuccess: setTest,
    onError: (e) => setTest({ ok: false, error: e.message }),
  });

  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        <form
          className="flex min-h-full flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <SheetHeader>
            <SheetTitle>{job ? "Edit import" : "New import"}</SheetTitle>
            <SheetDescription>Your login at the other provider is kept encrypted and only used to read your mail there.</SheetDescription>
          </SheetHeader>
          <div className="space-y-5 p-5">
            {admin && !job && (
              <Field id="j-account" label="Into the account" hint="Leave empty for your own.">
                <Input id="j-account" type="email" value={f.account} onChange={(e) => set("account", e.target.value)} placeholder="ana@example.com" />
              </Field>
            )}
            <Field id="j-name" label="Name">
              <Input id="j-name" value={f.name} onChange={(e) => set("name", e.target.value)} placeholder="Old provider" maxLength={100} />
            </Field>
            <div className="grid grid-cols-[1fr_6rem] gap-3">
              <Field id="j-host" label="IMAP server">
                <Input id="j-host" required value={f.host} onChange={(e) => set("host", e.target.value)} placeholder="imap.example.net" />
              </Field>
              <Field id="j-port" label="Port">
                <Input id="j-port" required inputMode="numeric" value={f.port} onChange={(e) => set("port", e.target.value.replace(/\D/g, ""))} />
              </Field>
            </div>
            <Field id="j-security" label="Encryption">
              <select
                id="j-security"
                className={`${selectClass} w-full`}
                value={f.security}
                onChange={(e) => {
                  const s = e.target.value as Form["security"];
                  set("security", s);
                  if (s === "tls" && f.port === "143") set("port", "993");
                  if (s !== "tls" && f.port === "993") set("port", "143");
                }}
              >
                <option value="tls">TLS (port 993)</option>
                <option value="starttls">STARTTLS (port 143)</option>
                {admin && <option value="plain">None (this machine only)</option>}
              </select>
            </Field>
            <Field id="j-user" label="User name there">
              <Input id="j-user" required autoComplete="off" value={f.username} onChange={(e) => set("username", e.target.value)} placeholder="you@example.net" />
            </Field>
            <Field id="j-pass" label="Password or app password" hint={job ? "Leave empty to keep the saved one." : undefined}>
              <Input id="j-pass" type="password" required={!job} autoComplete="new-password" value={f.password} onChange={(e) => set("password", e.target.value)} />
            </Field>

            <div className="space-y-3 rounded-lg border p-3">
              <div className="flex items-center justify-between gap-3">
                <p className="text-sm font-medium">Check the login and see where folders go</p>
                <Button type="button" variant="outline" size="sm" disabled={check.isPending || !f.host || !f.username || (!f.password && !job)} onClick={() => check.mutate()}>
                  {check.isPending ? "Checking…" : "Check"}
                </Button>
              </div>
              {test && !test.ok && (
                <div className="space-y-2 text-sm">
                  <p className="text-destructive">{test.error}</p>
                  {test.fingerprint && (
                    <div className="space-y-1.5">
                      <p className="text-xs text-muted-foreground">
                        Its certificate's fingerprint is <Mono className="break-all">{test.fingerprint}</Mono>. Trust it only if your old provider confirms it.
                      </p>
                      <Button type="button" variant="outline" size="sm" onClick={() => set("fingerprint", test.fingerprint ?? "")}>
                        Trust this certificate
                      </Button>
                    </div>
                  )}
                </div>
              )}
              {test?.ok && (
                <ul className="max-h-56 divide-y overflow-y-auto rounded-md border text-sm">
                  {test.folders.map((p) => (
                    <li key={p.remote} className="flex items-center justify-between gap-3 px-3 py-1.5">
                      <span className="truncate">{p.remote}</span>
                      {p.local ? (
                        <span className="shrink-0 text-muted-foreground">→ {p.local}</span>
                      ) : (
                        <span className="shrink-0 text-xs text-muted-foreground">skipped: {p.note}</span>
                      )}
                    </li>
                  ))}
                </ul>
              )}
              {f.fingerprint && (
                <Field id="j-fp" label="Trusted certificate (SHA-256)" hint="Clear it to check against the usual certificate authorities.">
                  <Input id="j-fp" className="font-mono text-xs" value={f.fingerprint} onChange={(e) => set("fingerprint", e.target.value)} />
                </Field>
              )}
            </div>

            <Field id="j-mode" label="How often">
              <div className="flex flex-wrap items-center gap-2">
                <select id="j-mode" className={selectClass} value={f.mode} onChange={(e) => set("mode", e.target.value as Form["mode"])}>
                  <option value="sync">Keep copying new mail</option>
                  <option value="once">Once, then stop</option>
                </select>
                {f.mode === "sync" && (
                  <>
                    <span className="text-sm text-muted-foreground">every</span>
                    <select aria-label="Interval" className={selectClass} value={f.interval_minutes} onChange={(e) => set("interval_minutes", e.target.value)}>
                      {[5, 15, 30, 60, 120, 360, 720, 1440].map((m) => (
                        <option key={m} value={m}>
                          {m < 60 ? `${m} minutes` : m === 60 ? "hour" : m === 1440 ? "day" : `${m / 60} hours`}
                        </option>
                      ))}
                    </select>
                  </>
                )}
              </div>
            </Field>

            <Section title="Folders" className="pb-0">
              <div className="space-y-4">
                <Field id="j-exclude" label="Leave out" hint="One per line; * and ? match anything. Special folders like Sent and Trash go to yours.">
                  <Textarea id="j-exclude" rows={2} value={f.exclude} onChange={(e) => set("exclude", e.target.value)} placeholder={"Spam\nNewsletters/*"} />
                </Field>
                <Field id="j-include" label="Only these" hint="Leave empty for every folder.">
                  <Textarea id="j-include" rows={2} value={f.include} onChange={(e) => set("include", e.target.value)} />
                </Field>
                <Field id="j-map" label="Put folders elsewhere" hint="One per line, like Old Mail/* => Archive/*">
                  <Textarea id="j-map" rows={2} className="font-mono text-xs" value={f.map} onChange={(e) => set("map", e.target.value)} />
                </Field>
                <Field id="j-prefix" label="Inside a folder" hint="Put everything under one folder here, like Imported.">
                  <Input id="j-prefix" value={f.prefix} onChange={(e) => set("prefix", e.target.value)} />
                </Field>
              </div>
            </Section>

            <Section title="Options" className="pb-0">
              <div className="space-y-3">
                <Toggle label="Follow read and flagged marks" hint="When a copied message is read or flagged there, do the same here." checked={f.sync_flags} onChange={(v) => set("sync_flags", v)} />
                <Toggle
                  label="Delete here what is deleted there"
                  hint="Copies of messages deleted at the other provider are deleted here too. Off, they stay."
                  checked={f.mirror_deletes}
                  onChange={(v) => set("mirror_deletes", v)}
                />
                {job && <Toggle label="On" hint="Off keeps the job and its progress without running it." checked={f.enabled} onChange={(v) => set("enabled", v)} />}
                <div className="grid grid-cols-2 gap-3">
                  <Field id="j-age" label="Only the last … days" hint="0 for all mail.">
                    <Input id="j-age" inputMode="numeric" value={f.max_age_days} onChange={(e) => set("max_age_days", e.target.value.replace(/\D/g, ""))} />
                  </Field>
                  <Field id="j-size" label="Skip messages over … MB" hint="0 for 100 MB.">
                    <Input id="j-size" inputMode="numeric" value={f.max_message_mb} onChange={(e) => set("max_message_mb", e.target.value.replace(/\D/g, ""))} />
                  </Field>
                  <Field id="j-rate" label="At most … messages a minute" hint="0 for no limit.">
                    <Input id="j-rate" inputMode="numeric" value={f.rate_messages} onChange={(e) => set("rate_messages", e.target.value.replace(/\D/g, ""))} />
                  </Field>
                  <Field id="j-kbps" label="At most … KB a second" hint="0 for no limit.">
                    <Input id="j-kbps" inputMode="numeric" value={f.rate_kbps} onChange={(e) => set("rate_kbps", e.target.value.replace(/\D/g, ""))} />
                  </Field>
                </div>
              </div>
            </Section>
          </div>
          <SheetFooter className="mt-auto flex-row justify-end border-t">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {job ? "Save" : "Add import"}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}

const counts = (c: Counts) =>
  [
    `${c.copied} copied`,
    c.bytes ? bytes(c.bytes) : null,
    c.duplicates ? `${c.duplicates} already here` : null,
    c.skipped ? `${c.skipped} skipped` : null,
    c.failed ? `${c.failed} failed` : null,
    c.flags_updated ? `${c.flags_updated} flag changes` : null,
    c.deleted ? `${c.deleted} deleted` : null,
  ]
    .filter(Boolean)
    .join(" · ");

function HistorySheet({ job, onClose }: { job: Job; onClose: () => void }) {
  const runs = useQuery({ queryKey: ["sync-runs", job.id], queryFn: () => api.get<{ runs: Run[] }>(`/sync/jobs/${job.id}/runs`), refetchInterval: 5000 });
  const [open, setOpen] = useState<number | null>(null);
  const log = useQuery({
    queryKey: ["sync-log", open],
    queryFn: () => api.get<{ lines: { at: number; level: string; message: string }[] }>(`/sync/runs/${open}/log`),
    enabled: open !== null,
  });
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-xl">
        <SheetHeader>
          <SheetTitle>{job.name || job.host}</SheetTitle>
          <SheetDescription>
            {job.username} at {job.host} into {job.account}
          </SheetDescription>
        </SheetHeader>
        <div className="space-y-6 p-5">
          {job.folder_totals.length > 0 && (
            <div>
              <p className="mb-2 text-sm font-medium">Folders</p>
              <ul className="divide-y rounded-md border text-sm">
                {job.folder_totals.map((t) => (
                  <li key={t.remote} className="flex justify-between gap-3 px-3 py-1.5">
                    <span className="truncate">
                      {t.remote} <span className="text-muted-foreground">→ {t.local}</span>
                    </span>
                    <span className="shrink-0 text-muted-foreground tabular-nums">{t.copied}</span>
                  </li>
                ))}
              </ul>
            </div>
          )}
          <div>
            <p className="mb-2 text-sm font-medium">Runs</p>
            {runs.isLoading ? (
              <Skeleton className="h-20 w-full" />
            ) : (runs.data?.runs ?? []).length === 0 ? (
              <p className="text-sm text-muted-foreground">It hasn't run yet.</p>
            ) : (
              <ul className="divide-y rounded-md border">
                {runs.data?.runs.map((r) => (
                  <li key={r.id}>
                    <button type="button" className="w-full px-3 py-2 text-left hover:bg-muted/50" onClick={() => setOpen(open === r.id ? null : r.id)}>
                      <div className="flex items-center justify-between gap-3">
                        <span className="text-sm">{dateTime(r.started_at)}</span>
                        <Badge variant={statusBadge[r.status]?.variant ?? "default"}>{r.status === "running" ? "Running" : (statusBadge[r.status]?.label ?? r.status)}</Badge>
                      </div>
                      <p className="text-xs text-muted-foreground">{counts(r.counts)}</p>
                      {r.error && <p className="text-xs text-destructive">{r.error}</p>}
                    </button>
                    {open === r.id && (
                      <pre className="max-h-72 overflow-auto border-t bg-muted/40 px-3 py-2 font-mono text-[0.75rem] leading-relaxed whitespace-pre-wrap">
                        {(log.data?.lines ?? []).map((l) => `${new Date(l.at * 1000).toLocaleTimeString()}  ${l.level.padEnd(5)} ${l.message}`).join("\n") || "…"}
                      </pre>
                    )}
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
