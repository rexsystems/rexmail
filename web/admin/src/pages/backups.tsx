import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { DatabaseBackupIcon, EllipsisIcon, PlayIcon, PlusIcon, Trash2Icon } from "lucide-react";
import type * as React from "react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { SecretOnce } from "@/components/secret-once";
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
import { api } from "@/lib/api";
import { ago, bytes, dateTime } from "@/lib/format";

interface Target {
  id: number;
  name: string;
  kind: "local" | "s3";
  path: string;
  endpoint: string;
  region: string;
  bucket: string;
  prefix: string;
  access_key: string;
  path_style: boolean;
  created_at: number;
}

interface Schedule {
  id: number;
  name: string;
  target_id: number;
  scope: string;
  every: "hourly" | "daily" | "weekly";
  at_minute: number;
  weekday: number;
  full_every: number;
  keep: number;
  enabled: boolean;
  next_run_at: number;
  run_now: boolean;
  last_run_at: number;
  last_status: string;
  last_error: string;
}

interface Archive {
  id: string;
  target_id: number | null;
  schedule_id: number | null;
  name: string;
  kind: "full" | "incremental" | "account" | "domain";
  scope: string;
  parent: string | null;
  created_at: number;
  size: number;
  messages: number;
  status: string;
  verified_at: number;
  note: string;
}

interface RunRow {
  id: number;
  action: string;
  scope: string;
  started_at: number;
  finished_at: number;
  status: string;
  archive_id: string | null;
  actor: string;
  detail: string;
  error: string;
}

interface Overview {
  passphrase_set: boolean;
  activity: { action: string; scope: string; started_at: number } | null;
  targets: Target[];
  schedules: Schedule[];
  archives: Archive[];
  runs: RunRow[];
}

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

const days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];

function scopeLabel(scope: string) {
  if (scope === "server") return "Whole server";
  if (scope.startsWith("domain:")) return scope.slice(7);
  if (scope.startsWith("account:")) return scope.slice(8);
  return scope || "Found in storage";
}

function hhmm(m: number) {
  return `${String(Math.floor(m / 60)).padStart(2, "0")}:${String(m % 60).padStart(2, "0")}`;
}

function when(s: Schedule) {
  if (s.every === "hourly") return `Every hour at :${String(s.at_minute % 60).padStart(2, "0")}`;
  if (s.every === "weekly") return `${days[s.weekday]}s at ${hhmm(s.at_minute)} UTC`;
  return `Daily at ${hhmm(s.at_minute)} UTC`;
}

const kindBadge: Record<Archive["kind"], string> = {
  full: "Full",
  incremental: "Incremental",
  account: "Mailbox",
  domain: "Domain",
};

const actionLabel: Record<string, string> = { backup: "Backup", verify: "Check", restore: "Restore" };

export function BackupsPage() {
  const client = useQueryClient();
  const data = useQuery({
    queryKey: ["backup"],
    queryFn: () => api.get<Overview>("/backup"),
    refetchInterval: (q) => (q.state.data?.activity ? 2000 : 15000),
  });
  const refresh = () => client.invalidateQueries({ queryKey: ["backup"] });
  const [now, setNow] = useState(false);
  const [newTarget, setNewTarget] = useState(false);
  const [newSchedule, setNewSchedule] = useState(false);
  const [restoring, setRestoring] = useState<Archive | null>(null);
  const [deleting, setDeleting] = useState<Archive | null>(null);

  const archiveAction = useMutation({
    mutationFn: ({ a, what }: { a: Archive; what: "verify" | "delete" }) =>
      what === "verify" ? api.post(`/backup/archives/${a.id}/verify`) : api.del(`/backup/archives/${a.id}`),
    onSuccess: (_, { what }) => {
      toast.success(what === "verify" ? "Checking it now" : "Deleted");
      setDeleting(null);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  if (data.isLoading || !data.data) {
    return (
      <>
        <PageHeader title="Backups" />
        <Skeleton className="h-48 w-full" />
      </>
    );
  }
  const d = data.data;
  const targetName = (id: number | null) => d.targets.find((t) => t.id === id)?.name ?? "Removed storage";

  return (
    <>
      <PageHeader
        title="Backups"
        description="Encrypted backups of the whole server, or of single domains and mailboxes, to this machine or to S3-compatible storage. Mailboxes and domains can be restored here; a whole server on a new machine from the command line."
      >
        <Button disabled={!d.passphrase_set || d.targets.length === 0 || !!d.activity} onClick={() => setNow(true)}>
          <DatabaseBackupIcon />
          Back up now
        </Button>
      </PageHeader>

      {d.activity && (
        <div className="mb-6 flex items-center gap-3 rounded-lg border border-primary/30 bg-primary/5 px-4 py-3 text-sm">
          <span className="size-2 animate-pulse rounded-full bg-primary" />
          <span>
            {actionLabel[d.activity.action] ?? d.activity.action} running since {ago(d.activity.started_at)}
            {d.activity.scope && <span className="text-muted-foreground"> · {scopeLabel(d.activity.scope)}</span>}
          </span>
        </div>
      )}

      <div className="max-w-4xl">
        <PassphraseSection set={d.passphrase_set} onChange={refresh} />

        <Section
          title="Where backups go"
          description="A folder on another disk or a mounted share, or an S3 bucket (AWS, Backblaze B2, Wasabi, MinIO…). Keep at least one copy away from this server."
          action={
            <Button variant="outline" size="sm" onClick={() => setNewTarget(true)}>
              <PlusIcon />
              Add storage
            </Button>
          }
        >
          {d.targets.length === 0 ? (
            <Empty title="No storage yet">Add a folder or a bucket to back up to.</Empty>
          ) : (
            <ul className="divide-y rounded-lg border bg-card">
              {d.targets.map((t) => (
                <TargetRow key={t.id} t={t} onChange={refresh} />
              ))}
            </ul>
          )}
        </Section>

        <Section
          title="Schedules"
          description="Whole-server backups are incremental between full ones: each holds the databases and settings, but only the messages its chain doesn't have yet."
          action={
            <Button variant="outline" size="sm" disabled={d.targets.length === 0} onClick={() => setNewSchedule(true)}>
              <PlusIcon />
              Add schedule
            </Button>
          }
        >
          {d.schedules.length === 0 ? (
            <Empty title="Nothing scheduled">Backups only run when you start them.</Empty>
          ) : (
            <ul className="divide-y rounded-lg border bg-card">
              {d.schedules.map((s) => (
                <ScheduleRow key={s.id} s={s} target={targetName(s.target_id)} onChange={refresh} />
              ))}
            </ul>
          )}
        </Section>
      </div>

      <Section title="Archives" className="mt-2">
        {d.archives.length === 0 ? (
          <Empty title="No backups yet" />
        ) : (
          <div className="overflow-hidden rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>Made</TableHead>
                  <TableHead>Of</TableHead>
                  <TableHead>Storage</TableHead>
                  <TableHead className="text-right">Size</TableHead>
                  <TableHead>State</TableHead>
                  <TableHead className="w-12" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {d.archives.map((a) => (
                  <TableRow key={a.id}>
                    <TableCell>
                      <p className="text-sm">{dateTime(a.created_at)}</p>
                      <p className="text-xs text-muted-foreground">{ago(a.created_at)}</p>
                    </TableCell>
                    <TableCell>
                      <div className="flex items-center gap-2">
                        <Badge variant={a.kind === "full" ? "default" : "outline"}>{kindBadge[a.kind]}</Badge>
                        <span className="text-sm">{scopeLabel(a.scope)}</span>
                      </div>
                      {a.messages > 0 && <p className="mt-0.5 text-xs text-muted-foreground">{a.messages} messages</p>}
                    </TableCell>
                    <TableCell className="text-sm text-muted-foreground">{targetName(a.target_id)}</TableCell>
                    <TableCell className="text-right text-sm tabular-nums">{bytes(a.size)}</TableCell>
                    <TableCell>
                      {a.status === "ok" ? (
                        a.verified_at > 0 ? (
                          <Badge variant="success" title={`Checked ${dateTime(a.verified_at)}`}>
                            Checked
                          </Badge>
                        ) : (
                          <Badge variant="secondary">Stored</Badge>
                        )
                      ) : (
                        <Badge variant="destructive" title={a.note}>
                          {a.status === "missing" ? "Missing" : a.status === "damaged" ? "Damaged" : a.status}
                        </Badge>
                      )}
                    </TableCell>
                    <TableCell>
                      <DropdownMenu>
                        <DropdownMenuTrigger asChild>
                          <Button variant="ghost" size="icon-sm" aria-label="Archive options">
                            <EllipsisIcon />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end">
                          <DropdownMenuItem disabled={!!d.activity} onSelect={() => archiveAction.mutate({ a, what: "verify" })}>
                            Check it
                          </DropdownMenuItem>
                          <DropdownMenuItem disabled={!!d.activity} onSelect={() => setRestoring(a)}>
                            Restore…
                          </DropdownMenuItem>
                          <DropdownMenuItem asChild>
                            <a href={`/api/backup/archives/${a.id}/download`} download>
                              Download
                            </a>
                          </DropdownMenuItem>
                          <DropdownMenuItem variant="destructive" onSelect={() => setDeleting(a)}>
                            Delete
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        )}
      </Section>

      <div className="max-w-4xl">
        <Section title="Recent activity">
          {d.runs.length === 0 ? (
            <p className="text-sm text-muted-foreground">Nothing yet.</p>
          ) : (
            <ul className="divide-y rounded-lg border bg-card text-sm">
              {d.runs.map((r) => (
                <RunLine key={r.id} r={r} />
              ))}
            </ul>
          )}
        </Section>

        <Section title="A whole server on a new machine" description="Install rexmail there, copy the newest archive (and the ones it builds on) or point at the bucket, then, with the server stopped:">
          <pre className="overflow-x-auto rounded-lg border bg-muted/40 p-3 font-mono text-[0.8125rem] leading-relaxed">
            {`rexmail backup restore-server /path/to/archive.rxb \\
    --data-dir /var/lib/rexmail --config-out /etc/rexmail/rexmail.toml \\
    --passphrase-stdin`}
          </pre>
        </Section>
      </div>

      {now && <BackupNowDialog targets={d.targets} onClose={() => setNow(false)} onStarted={refresh} />}
      {newTarget && <TargetSheet onClose={() => setNewTarget(false)} onSaved={refresh} />}
      {newSchedule && <ScheduleSheet targets={d.targets} onClose={() => setNewSchedule(false)} onSaved={refresh} />}
      {restoring && <RestoreSheet a={restoring} onClose={() => setRestoring(null)} onStarted={refresh} />}
      <AlertDialog open={deleting !== null} onOpenChange={(o) => !o && setDeleting(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Delete this backup?</AlertDialogTitle>
            <AlertDialogDescription>
              {deleting && `${kindBadge[deleting.kind]} backup of ${scopeLabel(deleting.scope).toLowerCase()} from ${dateTime(deleting.created_at)}. It is removed from its storage and can't be brought back.`}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction destructive onClick={() => deleting && archiveAction.mutate({ a: deleting, what: "delete" })}>
              Delete
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

function RunLine({ r }: { r: RunRow }) {
  let detail = "";
  try {
    const v = r.detail ? JSON.parse(r.detail) : null;
    if (v && Array.isArray(v.accounts_restored)) {
      detail = [
        v.accounts_restored.length ? `restored ${v.accounts_restored.join(", ")}` : "",
        v.accounts_merged.length ? `merged into ${v.accounts_merged.join(", ")}` : "",
        `${v.messages + v.messages_merged} messages`,
      ]
        .filter(Boolean)
        .join(" · ");
    } else if (v && typeof v.size === "number") {
      detail = `${v.kind}, ${bytes(v.size)}${v.warnings?.length ? ` · ${v.warnings.join("; ")}` : ""}`;
    }
  } catch {
    detail = "";
  }
  return (
    <li className="flex items-start justify-between gap-4 px-4 py-2.5">
      <div className="min-w-0">
        <p>
          <span className="font-medium">{actionLabel[r.action] ?? r.action}</span>
          {r.scope && <span className="text-muted-foreground"> · {scopeLabel(r.scope)}</span>}
          <span className="text-muted-foreground"> · {r.actor}</span>
        </p>
        {detail && <p className="text-xs text-muted-foreground">{detail}</p>}
        {r.error && <p className="text-xs text-destructive">{r.error}</p>}
      </div>
      <div className="shrink-0 text-right">
        <Badge variant={r.status === "ok" ? "success" : r.status === "running" ? "default" : "destructive"}>
          {r.status === "ok" ? "Done" : r.status === "running" ? "Running" : r.status === "interrupted" ? "Interrupted" : "Failed"}
        </Badge>
        <p className="mt-0.5 text-xs text-muted-foreground">{ago(r.started_at)}</p>
      </div>
    </li>
  );
}

function PassphraseSection({ set, onChange }: { set: boolean; onChange: () => void }) {
  const [shown, setShown] = useState<string | null>(null);
  const [own, setOwn] = useState("");
  const [replacing, setReplacing] = useState(false);
  const save = useMutation({
    mutationFn: (v: { passphrase: string; replace: boolean }) => api.post<{ passphrase: string | null }>("/backup/passphrase", v),
    onSuccess: (r) => {
      setShown(r.passphrase);
      setOwn("");
      setReplacing(false);
      toast.success("Passphrase saved");
      onChange();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <Section
      title="Passphrase"
      description="Every backup is encrypted with it. Restores need it, so keep a copy somewhere other than this server, such as a password manager. Without it, nobody (you included) can read the backups."
    >
      <div className="space-y-3">
        {shown && <SecretOnce value={shown} note="Your backup passphrase, shown only this once. Save it now." />}
        {set && !replacing ? (
          <div className="flex items-center justify-between gap-4 rounded-lg border bg-card p-3">
            <span className="flex items-center gap-2 text-sm">
              <Badge variant="success">Set</Badge>
              Backups are encrypted.
            </span>
            <Button variant="ghost" size="sm" onClick={() => setReplacing(true)}>
              Replace
            </Button>
          </div>
        ) : (
          <div className="space-y-3 rounded-lg border bg-card p-4">
            {replacing && (
              <p className="text-sm text-warning">Backups made until now still need the old passphrase. Keep it as long as you keep them.</p>
            )}
            <div className="flex flex-wrap items-center gap-2">
              <Button onClick={() => save.mutate({ passphrase: "", replace: replacing })} disabled={save.isPending}>
                Make a strong one
              </Button>
              <span className="text-sm text-muted-foreground">or</span>
              <form
                className="flex flex-1 items-center gap-2"
                onSubmit={(e) => {
                  e.preventDefault();
                  save.mutate({ passphrase: own, replace: replacing });
                }}
              >
                <Input
                  type="password"
                  autoComplete="new-password"
                  aria-label="Your own passphrase"
                  placeholder="Your own, 12 characters or more"
                  minLength={12}
                  value={own}
                  onChange={(e) => setOwn(e.target.value)}
                />
                <Button type="submit" variant="outline" disabled={own.length < 12 || save.isPending}>
                  Use it
                </Button>
              </form>
              {replacing && (
                <Button variant="ghost" onClick={() => setReplacing(false)}>
                  Cancel
                </Button>
              )}
            </div>
          </div>
        )}
      </div>
    </Section>
  );
}

function TargetRow({ t, onChange }: { t: Target; onChange: () => void }) {
  const act = useMutation({
    mutationFn: async (what: "test" | "scan" | "delete") => {
      if (what === "delete") return api.del(`/backup/targets/${t.id}`);
      return api.post<{ ok?: boolean; error?: string; found?: number; added?: number; missing?: number }>(`/backup/targets/${t.id}/${what}`);
    },
    onSuccess: (r, what) => {
      const v = r as { ok?: boolean; error?: string; found?: number; added?: number; missing?: number } | undefined;
      if (what === "test") {
        if (v?.ok) toast.success(`${t.name} can be written to`);
        else toast.error(v?.error ?? "The check failed");
      } else if (what === "scan") {
        toast.success(`${v?.found ?? 0} archives there, ${v?.added ?? 0} newly listed, ${v?.missing ?? 0} missing`);
      } else {
        toast.success(`${t.name} removed. Its archives were left where they are.`);
      }
      onChange();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <li className="flex items-center justify-between gap-4 px-4 py-3">
      <div className="min-w-0">
        <p className="text-sm font-medium">
          {t.name} <Badge variant="outline">{t.kind === "local" ? "Folder" : "S3"}</Badge>
        </p>
        <p className="truncate text-xs text-muted-foreground">
          {t.kind === "local" ? <Mono>{t.path}</Mono> : `${t.endpoint} · ${t.bucket}${t.prefix ? `/${t.prefix}` : ""}`}
        </p>
      </div>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <Button variant="ghost" size="icon-sm" aria-label={`Options for ${t.name}`}>
            <EllipsisIcon />
          </Button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end">
          <DropdownMenuItem onSelect={() => act.mutate("test")}>Check access</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => act.mutate("scan")}>Look for archives</DropdownMenuItem>
          <DropdownMenuItem variant="destructive" onSelect={() => act.mutate("delete")}>
            Remove
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
    </li>
  );
}

function ScheduleRow({ s, target, onChange }: { s: Schedule; target: string; onChange: () => void }) {
  const act = useMutation({
    mutationFn: async (what: "run" | "delete" | "toggle") => {
      if (what === "run") return api.post(`/backup/schedules/${s.id}/run`);
      if (what === "delete") return api.del(`/backup/schedules/${s.id}`);
      return api.put(`/backup/schedules/${s.id}`, {
        name: s.name,
        target_id: s.target_id,
        scope: s.scope,
        every: s.every,
        at_minute: s.at_minute,
        weekday: s.weekday,
        full_every: s.full_every,
        keep: s.keep,
        enabled: !s.enabled,
      });
    },
    onSuccess: (_, what) => {
      if (what === "run") toast.success("It starts in a moment");
      onChange();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <li className="flex items-center justify-between gap-4 px-4 py-3">
      <div className="min-w-0">
        <p className="text-sm font-medium">
          {scopeLabel(s.scope)} <span className="font-normal text-muted-foreground">to {target}</span>
        </p>
        <p className="text-xs text-muted-foreground">
          {when(s)} · keeps {s.keep} {s.scope === "server" ? (s.keep === 1 ? "full backup" : "full backups") : s.keep === 1 ? "backup" : "backups"}
          {s.scope === "server" && s.full_every > 0 && ` · full after ${s.full_every} incremental`}
          {s.enabled && ` · next ${dateTime(s.next_run_at)}`}
        </p>
        {s.last_status === "error" && <p className="text-xs text-destructive">{s.last_error}</p>}
      </div>
      <div className="flex shrink-0 items-center gap-2">
        <Switch aria-label="On" checked={s.enabled} onCheckedChange={() => act.mutate("toggle")} />
        <Button variant="ghost" size="icon-sm" title="Run now" aria-label="Run now" onClick={() => act.mutate("run")}>
          <PlayIcon />
        </Button>
        <Button variant="ghost" size="icon-sm" title="Remove" aria-label="Remove schedule" onClick={() => act.mutate("delete")}>
          <Trash2Icon />
        </Button>
      </div>
    </li>
  );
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

function ScopePicker({ value, onChange }: { value: string; onChange: (v: string) => void }) {
  const kind = value === "server" ? "server" : value.startsWith("domain:") ? "domain" : "account";
  const rest = kind === "server" ? "" : value.slice(value.indexOf(":") + 1);
  return (
    <div className="flex flex-wrap gap-2">
      <select
        aria-label="What to back up"
        className={selectClass}
        value={kind}
        onChange={(e) => onChange(e.target.value === "server" ? "server" : `${e.target.value}:${rest}`)}
      >
        <option value="server">The whole server</option>
        <option value="domain">One domain</option>
        <option value="account">One mailbox</option>
      </select>
      {kind !== "server" && (
        <Input
          className="min-w-48 flex-1"
          aria-label={kind === "domain" ? "Domain" : "Mailbox"}
          placeholder={kind === "domain" ? "example.com" : "ana@example.com"}
          value={rest}
          onChange={(e) => onChange(`${kind}:${e.target.value.trim()}`)}
        />
      )}
    </div>
  );
}

function BackupNowDialog({ targets, onClose, onStarted }: { targets: Target[]; onClose: () => void; onStarted: () => void }) {
  const [target, setTarget] = useState(targets[0]?.id ?? 0);
  const [scope, setScope] = useState("server");
  const run = useMutation({
    mutationFn: () => api.post("/backup/run", { target_id: target, scope }),
    onSuccess: () => {
      toast.success("Backing up. It shows in the list when it's done.");
      onStarted();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <AlertDialog open onOpenChange={(o) => !o && onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>Back up now</AlertDialogTitle>
          <AlertDialogDescription>A full backup, made while the server keeps running.</AlertDialogDescription>
        </AlertDialogHeader>
        <div className="space-y-4">
          <ScopePicker value={scope} onChange={setScope} />
          <select aria-label="Storage" className={`${selectClass} w-full`} value={target} onChange={(e) => setTarget(Number(e.target.value))}>
            {targets.map((t) => (
              <option key={t.id} value={t.id}>
                To {t.name}
              </option>
            ))}
          </select>
        </div>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            disabled={run.isPending || scope.endsWith(":")}
            onClick={(e) => {
              e.preventDefault();
              run.mutate();
            }}
          >
            Back up
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function TargetSheet({ onClose, onSaved }: { onClose: () => void; onSaved: () => void }) {
  const [kind, setKind] = useState<"local" | "s3">("local");
  const [f, setF] = useState({ name: "", path: "/var/backups/rexmail", endpoint: "https://", region: "us-east-1", bucket: "", prefix: "rexmail", access_key: "", secret_key: "", path_style: true });
  const set = (k: keyof typeof f, v: string | boolean) => setF((x) => ({ ...x, [k]: v }));
  const save = useMutation({
    mutationFn: () => api.post<{ test_error: string | null }>("/backup/targets", { kind, ...f, name: f.name || (kind === "local" ? "This machine" : f.bucket) }),
    onSuccess: (r) => {
      if (r.test_error) toast.warning(`Saved, but writing a test file failed: ${r.test_error}`);
      else toast.success("Storage added and checked");
      onSaved();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <form
          className="flex min-h-full flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <SheetHeader>
            <SheetTitle>Add storage</SheetTitle>
            <SheetDescription>Backups are encrypted before they leave this server.</SheetDescription>
          </SheetHeader>
          <div className="space-y-5 p-5">
            <div className="flex gap-2">
              <Button type="button" variant={kind === "local" ? "secondary" : "ghost"} size="sm" onClick={() => setKind("local")}>
                A folder
              </Button>
              <Button type="button" variant={kind === "s3" ? "secondary" : "ghost"} size="sm" onClick={() => setKind("s3")}>
                S3 bucket
              </Button>
            </div>
            <Field id="t-name" label="Name">
              <Input id="t-name" value={f.name} onChange={(e) => set("name", e.target.value)} placeholder={kind === "local" ? "Backup disk" : "Offsite bucket"} />
            </Field>
            {kind === "local" ? (
              <Field id="t-path" label="Folder" hint="A full path. Better on another disk; a folder inside the data directory is left out of server backups.">
                <Input id="t-path" required className="font-mono" value={f.path} onChange={(e) => set("path", e.target.value)} />
              </Field>
            ) : (
              <>
                <Field id="t-endpoint" label="Endpoint" hint="https:// and the address, like https://s3.eu-central-1.amazonaws.com">
                  <Input id="t-endpoint" required value={f.endpoint} onChange={(e) => set("endpoint", e.target.value)} />
                </Field>
                <div className="grid grid-cols-2 gap-3">
                  <Field id="t-bucket" label="Bucket">
                    <Input id="t-bucket" required value={f.bucket} onChange={(e) => set("bucket", e.target.value)} />
                  </Field>
                  <Field id="t-region" label="Region">
                    <Input id="t-region" required value={f.region} onChange={(e) => set("region", e.target.value)} />
                  </Field>
                </div>
                <Field id="t-prefix" label="Folder in the bucket">
                  <Input id="t-prefix" value={f.prefix} onChange={(e) => set("prefix", e.target.value)} />
                </Field>
                <Field id="t-ak" label="Access key">
                  <Input id="t-ak" required autoComplete="off" value={f.access_key} onChange={(e) => set("access_key", e.target.value)} />
                </Field>
                <Field id="t-sk" label="Secret key" hint="Kept encrypted on this server.">
                  <Input id="t-sk" required type="password" autoComplete="new-password" value={f.secret_key} onChange={(e) => set("secret_key", e.target.value)} />
                </Field>
                <label className="flex items-start justify-between gap-4 rounded-lg border p-3">
                  <span className="space-y-0.5">
                    <span className="block text-sm font-medium">Bucket in the path</span>
                    <span className="block text-xs text-muted-foreground">host/bucket addresses, which MinIO and most others want. Off for bucket.host.</span>
                  </span>
                  <Switch checked={f.path_style} onCheckedChange={(v) => set("path_style", v)} />
                </label>
              </>
            )}
          </div>
          <SheetFooter className="mt-auto flex-row justify-end border-t">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={save.isPending}>
              {save.isPending ? "Checking…" : "Add"}
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}

function ScheduleSheet({ targets, onClose, onSaved }: { targets: Target[]; onClose: () => void; onSaved: () => void }) {
  const [scope, setScope] = useState("server");
  const [target, setTarget] = useState(targets[0]?.id ?? 0);
  const [every, setEvery] = useState<Schedule["every"]>("daily");
  const [time, setTime] = useState("02:30");
  const [weekday, setWeekday] = useState(6);
  const [keep, setKeep] = useState("7");
  const [fullEvery, setFullEvery] = useState("6");
  const save = useMutation({
    mutationFn: () => {
      const [h, m] = time.split(":").map(Number);
      return api.post("/backup/schedules", {
        target_id: target,
        scope,
        every,
        at_minute: every === "hourly" ? m || 0 : (h || 0) * 60 + (m || 0),
        weekday,
        keep: Number(keep) || 1,
        full_every: Number(fullEvery) || 0,
      });
    },
    onSuccess: () => {
      toast.success("Schedule added");
      onSaved();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <form
          className="flex min-h-full flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate();
          }}
        >
          <SheetHeader>
            <SheetTitle>Add schedule</SheetTitle>
            <SheetDescription>Times are in UTC.</SheetDescription>
          </SheetHeader>
          <div className="space-y-5 p-5">
            <Field id="s-scope" label="What">
              <ScopePicker value={scope} onChange={setScope} />
            </Field>
            <Field id="s-target" label="Where">
              <select id="s-target" className={`${selectClass} w-full`} value={target} onChange={(e) => setTarget(Number(e.target.value))}>
                {targets.map((t) => (
                  <option key={t.id} value={t.id}>
                    {t.name}
                  </option>
                ))}
              </select>
            </Field>
            <Field id="s-every" label="When">
              <div className="flex flex-wrap items-center gap-2">
                <select id="s-every" className={selectClass} value={every} onChange={(e) => setEvery(e.target.value as Schedule["every"])}>
                  <option value="hourly">Every hour</option>
                  <option value="daily">Every day</option>
                  <option value="weekly">Every week</option>
                </select>
                {every === "weekly" && (
                  <select aria-label="Day" className={selectClass} value={weekday} onChange={(e) => setWeekday(Number(e.target.value))}>
                    {days.map((d, i) => (
                      <option key={d} value={i}>
                        on {d}
                      </option>
                    ))}
                  </select>
                )}
                <Input aria-label="Time" type="time" className="w-32" value={time} onChange={(e) => setTime(e.target.value)} />
              </div>
            </Field>
            <Field id="s-keep" label={scope === "server" ? "Full backups to keep" : "Backups to keep"} hint={scope === "server" ? "Each with the incremental backups made after it." : undefined}>
              <Input id="s-keep" inputMode="numeric" className="w-28" value={keep} onChange={(e) => setKeep(e.target.value.replace(/\D/g, ""))} />
            </Field>
            {scope === "server" && (
              <Field id="s-full" label="Incremental backups between full ones" hint="0 makes every backup a full one.">
                <Input id="s-full" inputMode="numeric" className="w-28" value={fullEvery} onChange={(e) => setFullEvery(e.target.value.replace(/\D/g, ""))} />
              </Field>
            )}
          </div>
          <SheetFooter className="mt-auto flex-row justify-end border-t">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={save.isPending || scope.endsWith(":")}>
              Add
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}

function RestoreSheet({ a, onClose, onStarted }: { a: Archive; onClose: () => void; onStarted: () => void }) {
  const server = a.kind === "full" || a.kind === "incremental";
  const [what, setWhat] = useState<"accounts" | "domain">(a.kind === "domain" ? "domain" : "accounts");
  const [accounts, setAccounts] = useState(a.kind === "account" ? a.scope.replace("account:", "") : "");
  const [domain, setDomain] = useState(a.kind === "domain" ? a.scope.replace("domain:", "") : "");
  const [mode, setMode] = useState<"new" | "replace" | "merge">("new");
  const [pass, setPass] = useState("");
  const list = accounts
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
  const run = useMutation({
    mutationFn: () =>
      api.post(`/backup/archives/${a.id}/restore`, {
        mode,
        passphrase: pass,
        ...(what === "accounts" ? { accounts: list } : { domain: domain.trim() }),
      }),
    onSuccess: () => {
      toast.success("Restoring. Recent activity shows when it's done.");
      onStarted();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  const needsPick = server && (what === "accounts" ? list.length === 0 : !domain.trim());
  return (
    <Sheet open onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="w-full overflow-y-auto sm:max-w-lg">
        <form
          className="flex min-h-full flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            run.mutate();
          }}
        >
          <SheetHeader>
            <SheetTitle>Restore</SheetTitle>
            <SheetDescription>
              From the {kindBadge[a.kind].toLowerCase()} backup of {dateTime(a.created_at)}. Everything is checked before anything changes.
            </SheetDescription>
          </SheetHeader>
          <div className="space-y-5 p-5">
            {(server || a.kind === "domain") && (
              <div className="flex gap-2">
                <Button type="button" variant={what === "accounts" ? "secondary" : "ghost"} size="sm" onClick={() => setWhat("accounts")}>
                  Mailboxes
                </Button>
                <Button type="button" variant={what === "domain" ? "secondary" : "ghost"} size="sm" onClick={() => setWhat("domain")}>
                  A whole domain
                </Button>
              </div>
            )}
            {what === "accounts" ? (
              <Field id="r-acc" label="Mailboxes" hint={server ? "One or more addresses." : "Leave as it is for everything in the backup."}>
                <Input id="r-acc" value={accounts} onChange={(e) => setAccounts(e.target.value)} placeholder="ana@example.com, ion@example.com" />
              </Field>
            ) : (
              <Field id="r-dom" label="Domain">
                <Input id="r-dom" value={domain} onChange={(e) => setDomain(e.target.value)} placeholder="example.com" />
              </Field>
            )}
            <Field id="r-mode" label="If a mailbox already exists">
              <select id="r-mode" className={`${selectClass} w-full`} value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
                <option value="new">Stop, and change nothing</option>
                <option value="merge">Keep it, and add the mail it's missing</option>
                <option value="replace">Replace it with the backup</option>
              </select>
              {mode === "replace" && (
                <p className="text-xs text-warning">Mail that arrived after the backup is lost, along with any setting changed since.</p>
              )}
            </Field>
            <Field id="r-pass" label="Passphrase" hint="Only for backups made with an earlier passphrase.">
              <Input id="r-pass" type="password" autoComplete="off" value={pass} onChange={(e) => setPass(e.target.value)} />
            </Field>
          </div>
          <SheetFooter className="mt-auto flex-row justify-end border-t">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" variant={mode === "replace" ? "destructive" : "default"} disabled={run.isPending || needsPick}>
              Restore
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}
