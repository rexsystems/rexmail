import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PaperclipIcon, Trash2Icon } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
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
import { ago, bytes, dateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

type Kind = "allow" | "block";

interface ListEntry {
  id: number;
  kind: Kind;
  pattern: string;
  created_at: number;
}

type Every = "off" | "daily" | "weekly";

const EVERY: { value: Every; label: string }[] = [
  { value: "off", label: "Off" },
  { value: "daily", label: "Daily" },
  { value: "weekly", label: "Weekly" },
];

interface Settings {
  enabled: boolean;
  junk_score: number;
  quarantine_score: number;
}

interface Held {
  id: number;
  address: string;
  from: string;
  mail_from: string;
  subject: string;
  score: number;
  reason: string;
  size: number;
  created_at: number;
}

interface HeldDetail extends Held {
  text: string;
  spam_status: string;
  attachments: string[];
}

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

/** The score as a small figure that gets louder the spammier it is. */
function ScoreFigure({ score }: { score: number }) {
  return (
    <span
      className={cn(
        "font-mono text-[0.8125rem] tabular-nums",
        score >= 20
          ? "font-semibold text-destructive"
          : score >= 12
            ? "font-medium text-foreground"
            : "text-muted-foreground",
      )}
    >
      {score.toFixed(1)}
    </span>
  );
}

/** Allow and block lists: a form to add an entry and the entries kept. */
function Lists({
  entries,
  onAdd,
  onRemove,
  adding,
}: {
  entries: ListEntry[];
  onAdd: (kind: Kind, pattern: string) => Promise<unknown>;
  onRemove: (e: ListEntry) => void;
  adding: boolean;
}) {
  const [kind, setKind] = useState<Kind>("allow");
  const [pattern, setPattern] = useState("");
  return (
    <>
      <form
        className="mb-4 flex flex-wrap items-end gap-3"
        onSubmit={async (e) => {
          e.preventDefault();
          await onAdd(kind, pattern.trim());
          setPattern("");
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="list-kind">List</Label>
          <select
            id="list-kind"
            className={selectClass}
            value={kind}
            onChange={(e) => setKind(e.target.value as Kind)}
          >
            <option value="allow">Always allow</option>
            <option value="block">Always block</option>
          </select>
        </div>
        <div className="min-w-56 flex-1 space-y-2">
          <Label htmlFor="list-pattern">Address or domain</Label>
          <Input
            id="list-pattern"
            required
            placeholder="news@shop.example or shop.example"
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
          />
        </div>
        <Button type="submit" disabled={adding || !pattern.trim()}>
          Add
        </Button>
      </form>
      {entries.length === 0 ? (
        <Empty title="Nothing listed">
          A domain also covers its subdomains. Allowed senders skip Junk and the
          quarantine.
        </Empty>
      ) : (
        <ul className="divide-y rounded-lg border bg-card">
          {entries.map((e) => (
            <li key={e.id} className="flex items-center gap-3 px-4 py-2">
              <Badge
                variant={e.kind === "allow" ? "secondary" : "outline"}
                className="w-16 justify-center"
              >
                {e.kind === "allow" ? "Allow" : "Block"}
              </Badge>
              <Mono className="min-w-0 flex-1 truncate">{e.pattern}</Mono>
              <span className="hidden text-xs text-muted-foreground sm:inline">
                {ago(e.created_at)}
              </span>
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label={`Remove ${e.pattern}`}
                title="Remove"
                onClick={() => onRemove(e)}
              >
                <Trash2Icon />
              </Button>
            </li>
          ))}
        </ul>
      )}
    </>
  );
}

export function SpamPage() {
  const client = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ["spam"],
    queryFn: () =>
      api.get<{
        settings: Settings;
        defaults: Settings;
        notify: Every;
        lists: ListEntry[];
      }>("/me/spam"),
  });
  const [form, setForm] = useState<Settings | null>(null);
  useEffect(() => {
    if (data) setForm(data.settings);
  }, [data]);

  const refresh = () => client.invalidateQueries({ queryKey: ["spam"] });
  const save = useMutation({
    mutationFn: (s: Settings) => api.put("/me/spam", s),
    onSuccess: () => {
      toast.success("Saved");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const notify = useMutation({
    mutationFn: (every: Every) => api.put("/me/spam/notify", { every }),
    onSuccess: (_, every) => {
      toast.success(
        every === "off"
          ? "Summaries turned off"
          : `You'll get a ${every} summary when mail is held`,
      );
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const add = useMutation({
    mutationFn: ({ kind, pattern }: { kind: Kind; pattern: string }) =>
      api.post<ListEntry>("/me/spam/lists", { kind, pattern }),
    onSuccess: (e) => {
      toast.success(
        `${e.pattern} ${e.kind === "allow" ? "is always allowed" : "is always blocked"}`,
      );
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (e: ListEntry) => api.del(`/me/spam/lists/${e.id}`),
    onSuccess: (_, e) => {
      toast.success(`${e.pattern} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  if (isLoading || !form || !data) {
    return (
      <>
        <PageHeader title="Spam filter" />
        <Skeleton className="h-64 w-full max-w-3xl" />
      </>
    );
  }

  const changed =
    form.enabled !== data.settings.enabled ||
    form.junk_score !== data.settings.junk_score ||
    form.quarantine_score !== data.settings.quarantine_score;
  const score = (
    key: "junk_score" | "quarantine_score",
    label: string,
    hint: string,
  ) => (
    <div className="space-y-2">
      <Label htmlFor={key}>{label}</Label>
      <Input
        id={key}
        type="number"
        step="0.5"
        min={-50}
        max={100}
        className="w-28 font-mono tabular-nums"
        disabled={!form.enabled}
        value={form[key]}
        onChange={(e) => setForm({ ...form, [key]: Number(e.target.value) })}
      />
      <p className="text-xs text-muted-foreground">{hint}</p>
    </div>
  );

  return (
    <div className="max-w-3xl">
      <PageHeader
        title="Spam filter"
        description="Every message gets a score from the sender checks, its content and what the filter learned from your Junk folder. Higher means spammier."
      />

      <Section title="Where mail goes">
        <form
          className="space-y-5"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(form);
          }}
        >
          <label className="flex items-center justify-between gap-4 rounded-lg border bg-card px-4 py-3">
            <span>
              <span className="block text-sm font-medium">Filter my mail</span>
              <span className="block text-sm text-muted-foreground">
                When off, everything lands in your inbox, with its score still
                in the headers.
              </span>
            </span>
            <Switch
              checked={form.enabled}
              onCheckedChange={(enabled) => setForm({ ...form, enabled })}
            />
          </label>
          <div className="flex flex-wrap gap-8">
            {score(
              "junk_score",
              "Junk from",
              `Default ${data.defaults.junk_score}`,
            )}
            {score(
              "quarantine_score",
              "Quarantine from",
              `Default ${data.defaults.quarantine_score}`,
            )}
          </div>
          <div className="flex gap-2">
            <Button type="submit" disabled={!changed || save.isPending}>
              Save
            </Button>
            {changed && (
              <Button
                type="button"
                variant="ghost"
                onClick={() => setForm(data.settings)}
              >
                Undo changes
              </Button>
            )}
          </div>
        </form>
      </Section>

      <Section
        title="Summaries of held mail"
        description="A short message in your inbox listing what the quarantine kept since the last one. Nothing is sent when nothing was held."
      >
        <div
          role="radiogroup"
          aria-label="How often"
          className="inline-flex rounded-lg border bg-muted/40 p-1"
        >
          {EVERY.map((o) => {
            const on =
              (notify.isPending ? notify.variables : data.notify) === o.value;
            return (
              <button
                key={o.value}
                type="button"
                role="radio"
                aria-checked={on}
                disabled={notify.isPending}
                onClick={() => !on && notify.mutate(o.value)}
                className={cn(
                  "rounded-md px-4 py-1.5 text-sm font-medium transition-colors focus-visible:ring-2 focus-visible:ring-ring focus-visible:outline-none",
                  on
                    ? "bg-background text-foreground shadow-sm"
                    : "text-muted-foreground hover:text-foreground",
                )}
              >
                {o.label}
              </button>
            );
          })}
        </div>
      </Section>

      <Section
        title="Allow and block lists"
        description="Your own lists win over the server's. A sender's domain can't be allowed past a DMARC reject."
      >
        <Lists
          entries={data.lists}
          adding={add.isPending}
          onAdd={(kind, pattern) =>
            add.mutateAsync({ kind, pattern }).catch(() => undefined)
          }
          onRemove={(e) => remove.mutate(e)}
        />
      </Section>
    </div>
  );
}

/** Held mail: a table, and a sheet with the plain-text preview. */
function HeldMail({ path, scope }: { path: string; scope: "mine" | "all" }) {
  const client = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ["quarantine", scope],
    queryFn: () => api.get<{ messages: Held[] }>(path),
  });
  const [open, setOpen] = useState<number | null>(null);
  const detail = useQuery({
    queryKey: ["quarantine", "item", open],
    queryFn: () => api.get<HeldDetail>(`/quarantine/${open}`),
    enabled: open !== null,
  });

  const done = (msg: string) => {
    toast.success(msg);
    setOpen(null);
    client.invalidateQueries({ queryKey: ["quarantine"] });
    client.invalidateQueries({ queryKey: ["mail"] });
  };
  const release = useMutation({
    mutationFn: (id: number) => api.post(`/quarantine/${id}/release`),
    onSuccess: () => done("Moved to the inbox"),
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/quarantine/${id}`),
    onSuccess: () => done("Deleted"),
    onError: (e) => toast.error(e.message),
  });

  const list = data?.messages ?? [];
  const d = detail.data;
  return (
    <>
      {isLoading ? (
        <Skeleton className="h-40 w-full" />
      ) : list.length === 0 ? (
        <Empty title="Nothing held">
          Mail that scores above the quarantine line waits here for 30 days,
          then goes away.
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>From</TableHead>
                <TableHead>Subject</TableHead>
                {scope === "all" && <TableHead>For</TableHead>}
                <TableHead className="text-right">Score</TableHead>
                <TableHead className="text-right">Held</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.map((m) => (
                <TableRow
                  key={m.id}
                  className="cursor-pointer"
                  onClick={() => setOpen(m.id)}
                >
                  <TableCell className="max-w-56 truncate font-medium">
                    {m.from || m.mail_from || "Unknown sender"}
                  </TableCell>
                  <TableCell className="max-w-80 truncate">
                    <button
                      type="button"
                      className="truncate text-left hover:underline focus-visible:underline focus-visible:outline-none"
                      onClick={() => setOpen(m.id)}
                    >
                      {m.subject || (
                        <span className="text-muted-foreground">
                          No subject
                        </span>
                      )}
                    </button>
                  </TableCell>
                  {scope === "all" && (
                    <TableCell className="text-muted-foreground">
                      {m.address}
                    </TableCell>
                  )}
                  <TableCell className="text-right">
                    <ScoreFigure score={m.score} />
                  </TableCell>
                  <TableCell
                    className="text-right whitespace-nowrap text-muted-foreground"
                    title={dateTime(m.created_at)}
                  >
                    {ago(m.created_at)}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <Sheet open={open !== null} onOpenChange={(o) => !o && setOpen(null)}>
        <SheetContent className="w-full gap-0 sm:max-w-xl">
          <SheetHeader className="border-b">
            <SheetTitle className="pr-6 leading-snug">
              {d?.subject || (d ? "No subject" : "Loading")}
            </SheetTitle>
            <SheetDescription>
              {d ? `${d.from || d.mail_from} to ${d.address}` : " "}
            </SheetDescription>
          </SheetHeader>
          {detail.isLoading || !d ? (
            <div className="space-y-3 p-4">
              <Skeleton className="h-4 w-2/3" />
              <Skeleton className="h-40 w-full" />
            </div>
          ) : (
            <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-4">
              <dl className="grid grid-cols-[7rem_1fr] gap-x-4 gap-y-1.5 text-sm">
                <dt className="text-muted-foreground">Score</dt>
                <dd>
                  <ScoreFigure score={d.score} />
                </dd>
                <dt className="text-muted-foreground">Envelope</dt>
                <dd className="truncate">
                  <Mono>{d.mail_from || "empty"}</Mono>
                </dd>
                <dt className="text-muted-foreground">Size</dt>
                <dd>{bytes(d.size)}</dd>
                <dt className="text-muted-foreground">Arrived</dt>
                <dd>{dateTime(d.created_at)}</dd>
              </dl>
              {d.spam_status && (
                <div className="space-y-1.5">
                  <p className="text-xs font-medium text-muted-foreground">
                    Why it scored
                  </p>
                  <div className="flex flex-wrap gap-1.5">
                    {(d.spam_status.match(/tests=(.*)$/)?.[1] ?? "")
                      .split(",")
                      .map((t) => t.trim())
                      .filter((t) => t && t !== "NONE")
                      .map((t) => (
                        <Badge
                          key={t}
                          variant="outline"
                          className="font-mono text-[0.6875rem] font-normal"
                        >
                          {t}
                        </Badge>
                      ))}
                  </div>
                </div>
              )}
              {d.attachments.length > 0 && (
                <ul className="space-y-1 text-sm">
                  {d.attachments.map((a) => (
                    <li key={a} className="flex items-center gap-2">
                      <PaperclipIcon className="size-3.5 text-muted-foreground" />
                      <Mono>{a}</Mono>
                    </li>
                  ))}
                </ul>
              )}
              <div className="space-y-1.5">
                <p className="text-xs font-medium text-muted-foreground">
                  Text only, nothing in it loads
                </p>
                <pre className="max-h-96 overflow-auto rounded-md border bg-muted/40 p-3 font-sans text-sm leading-relaxed whitespace-pre-wrap">
                  {d.text.trim() || "No text in this message."}
                </pre>
              </div>
            </div>
          )}
          <SheetFooter className="flex-row justify-end border-t">
            <Button
              variant="ghost"
              disabled={!d || remove.isPending}
              onClick={() => d && remove.mutate(d.id)}
            >
              Delete
            </Button>
            <Button
              disabled={!d || release.isPending}
              onClick={() => d && release.mutate(d.id)}
            >
              Move to inbox
            </Button>
          </SheetFooter>
        </SheetContent>
      </Sheet>
    </>
  );
}

export function QuarantinePage() {
  return (
    <>
      <PageHeader
        title="Quarantine"
        description="Mail the filter was nearly sure is spam. It never reached your folders. Open one to read its text safely, then move it to your inbox or delete it."
      />
      <HeldMail path="/me/quarantine" scope="mine" />
    </>
  );
}

export function SpamAdminPage() {
  const client = useQueryClient();
  const { data, isLoading } = useQuery({
    queryKey: ["spam", "server"],
    queryFn: () =>
      api.get<{
        lists: ListEntry[];
        bayes: { spam: number; ham: number; needed: number };
      }>("/spam/lists"),
  });
  const refresh = () =>
    client.invalidateQueries({ queryKey: ["spam", "server"] });
  const add = useMutation({
    mutationFn: ({ kind, pattern }: { kind: Kind; pattern: string }) =>
      api.post<ListEntry>("/spam/lists", { kind, pattern }),
    onSuccess: (e) => {
      toast.success(`${e.pattern} added for everyone`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (e: ListEntry) => api.del(`/spam/lists/${e.id}`),
    onSuccess: (_, e) => {
      toast.success(`${e.pattern} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const b = data?.bayes;
  const learning = b ? b.spam < b.needed || b.ham < b.needed : false;
  return (
    <>
      <PageHeader
        title="Spam and quarantine"
        description="Server-wide lists, how far the learning filter has come, and every message held for anyone."
      />

      <div className="mb-2 grid max-w-3xl gap-px overflow-hidden rounded-lg border bg-border sm:grid-cols-3">
        {[
          { label: "Spam learned", value: b?.spam },
          { label: "Good mail learned", value: b?.ham },
          {
            label: "Learning filter",
            value: b ? (learning ? "Learning" : "Scoring") : undefined,
            note:
              b && learning
                ? `Starts scoring at ${b.needed} of each`
                : "Adds its own points to every message",
          },
        ].map((s) => (
          <div key={s.label} className="bg-card px-4 py-3">
            <p className="text-xs text-muted-foreground">{s.label}</p>
            {s.value === undefined ? (
              <Skeleton className="mt-1 h-6 w-16" />
            ) : (
              <p className="mt-0.5 text-lg font-semibold tabular-nums">
                {s.value}
              </p>
            )}
            {s.note && (
              <p className="text-xs text-muted-foreground">{s.note}</p>
            )}
          </div>
        ))}
      </div>

      <div className="max-w-3xl">
        <Section
          title="Server-wide lists"
          description="Apply to every account. A person's own list wins over these."
          className="mt-6"
        >
          {isLoading ? (
            <Skeleton className="h-24 w-full" />
          ) : (
            <Lists
              entries={data?.lists ?? []}
              adding={add.isPending}
              onAdd={(kind, pattern) =>
                add.mutateAsync({ kind, pattern }).catch(() => undefined)
              }
              onRemove={(e) => remove.mutate(e)}
            />
          )}
        </Section>
      </div>

      <Section title="Held for everyone">
        <HeldMail path="/quarantine" scope="all" />
      </Section>
    </>
  );
}
