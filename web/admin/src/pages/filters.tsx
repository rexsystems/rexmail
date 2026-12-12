import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { CheckIcon, FilePlusIcon, Trash2Icon } from "lucide-react";
import { useEffect, useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { ago, bytes } from "@/lib/format";
import { cn } from "@/lib/utils";
import {
  AddressReplies,
  SaveAsTemplate,
  TemplatePicker,
  useReplies,
} from "@/pages/auto-replies";

interface Rules {
  forward_to: string[];
  forward_keep: boolean;
  vacation: boolean;
  vacation_subject: string;
  vacation_body: string;
  vacation_start: number | null;
  vacation_end: number | null;
  vacation_days: number;
}

interface ScriptInfo {
  name: string;
  active: boolean;
  size: number;
  updated_at: number;
}

interface Script extends ScriptInfo {
  content: string;
}

/** A day picked in a date field, as the Unix time its local midnight starts. */
function dayStart(value: string): number | null {
  if (!value) return null;
  const [y, m, d] = value.split("-").map(Number);
  return Math.floor(new Date(y, m - 1, d).getTime() / 1000);
}

function dayValue(unix: number | null, minusOne = false): string {
  if (unix === null) return "";
  const d = new Date((unix - (minusOne ? 1 : 0)) * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function same(a: Rules, b: Rules) {
  return JSON.stringify(a) === JSON.stringify(b);
}

function RulesForm({ data, addresses }: { data: Rules; addresses: string[] }) {
  const client = useQueryClient();
  const replies = useReplies();
  const [form, setForm] = useState<Rules>(data);
  const [forwardText, setForwardText] = useState(data.forward_to.join(", "));
  useEffect(() => {
    setForm(data);
    setForwardText(data.forward_to.join(", "));
  }, [data]);

  const save = useMutation({
    mutationFn: (r: Rules) => api.put<{ rules: Rules }>("/me/rules", r),
    onSuccess: () => {
      toast.success("Saved");
      client.invalidateQueries({ queryKey: ["rules"] });
    },
    onError: (e) => toast.error(e.message),
  });

  const parsed: Rules = {
    ...form,
    forward_to: forwardText
      .split(/[\s,;]+/)
      .map((s) => s.trim())
      .filter(Boolean),
  };
  const changed = !same(parsed, data);
  const now = Date.now() / 1000;
  const awayNow =
    data.vacation &&
    (data.vacation_start === null || data.vacation_start <= now) &&
    (data.vacation_end === null || now < data.vacation_end);

  return (
    <form
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate(parsed);
      }}
    >
      <Section
        title="Forwarding"
        description="Mail that reaches you also goes to these addresses. Spam and mail that already came through you are never forwarded."
      >
        <div className="space-y-4">
          <div className="space-y-2">
            <Label htmlFor="forward-to">Forward to</Label>
            <Input
              id="forward-to"
              placeholder="ana.home@example.net"
              value={forwardText}
              onChange={(e) => setForwardText(e.target.value)}
            />
            <p className="text-xs text-muted-foreground">
              Up to five addresses, separated by commas. Leave empty to stop
              forwarding.
            </p>
          </div>
          <label className="flex items-center justify-between gap-4 rounded-lg border bg-card px-4 py-3">
            <span>
              <span className="block text-sm font-medium">
                Keep a copy here
              </span>
              <span className="block text-sm text-muted-foreground">
                When off, forwarded mail skips this mailbox and your filters.
              </span>
            </span>
            <Switch
              checked={form.forward_keep}
              onCheckedChange={(forward_keep) =>
                setForm({ ...form, forward_keep })
              }
            />
          </label>
        </div>
      </Section>

      <Section
        title="Away reply"
        description="An automatic answer while you're out. Mailing lists, bulk mail, other robots and spam never get one."
        action={
          awayNow ? (
            <Badge variant="secondary" className="gap-1">
              <span
                className="size-1.5 rounded-full bg-emerald-500"
                aria-hidden
              />
              Replying now
            </Badge>
          ) : undefined
        }
      >
        <div className="space-y-5">
          <label className="flex items-center justify-between gap-4 rounded-lg border bg-card px-4 py-3">
            <span>
              <span className="block text-sm font-medium">
                Send an away reply
              </span>
              <span className="block text-sm text-muted-foreground">
                To mail sent to{" "}
                {addresses.length > 0 ? addresses.join(", ") : "your address"}.
              </span>
            </span>
            <Switch
              checked={form.vacation}
              onCheckedChange={(vacation) => setForm({ ...form, vacation })}
            />
          </label>
          <fieldset
            disabled={!form.vacation}
            className="space-y-5 disabled:opacity-60"
          >
            <div className="flex flex-wrap gap-6">
              <div className="space-y-2">
                <Label htmlFor="away-from">From</Label>
                <Input
                  id="away-from"
                  type="date"
                  className="w-44"
                  value={dayValue(form.vacation_start)}
                  onChange={(e) =>
                    setForm({
                      ...form,
                      vacation_start: dayStart(e.target.value),
                    })
                  }
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="away-until">Until, including</Label>
                <Input
                  id="away-until"
                  type="date"
                  className="w-44"
                  value={dayValue(form.vacation_end, true)}
                  onChange={(e) => {
                    const start = dayStart(e.target.value);
                    setForm({
                      ...form,
                      vacation_end: start === null ? null : start + 86400,
                    });
                  }}
                />
              </div>
              <div className="space-y-2">
                <Label htmlFor="away-days">Answer each sender every</Label>
                <div className="flex items-center gap-2">
                  <Input
                    id="away-days"
                    type="number"
                    min={1}
                    max={60}
                    className="w-20 font-mono tabular-nums"
                    value={form.vacation_days}
                    onChange={(e) =>
                      setForm({
                        ...form,
                        vacation_days: Number(e.target.value),
                      })
                    }
                  />
                  <span className="text-sm text-muted-foreground">days</span>
                </div>
              </div>
            </div>
            <p className="-mt-2 text-xs text-muted-foreground">
              Leave the dates empty to reply until you switch it off.
            </p>
            <TemplatePicker
              id="away-template"
              templates={replies.data?.templates ?? []}
              onPick={(t) =>
                setForm({
                  ...form,
                  vacation_subject: t.subject,
                  vacation_body: t.body,
                })
              }
            />
            <div className="space-y-2">
              <Label htmlFor="away-subject">Subject</Label>
              <Input
                id="away-subject"
                placeholder="Automatic reply: their subject"
                value={form.vacation_subject}
                onChange={(e) =>
                  setForm({ ...form, vacation_subject: e.target.value })
                }
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="away-body">Message</Label>
              <Textarea
                id="away-body"
                rows={5}
                placeholder="I'm away until Monday 16 December and will answer when I'm back."
                value={form.vacation_body}
                onChange={(e) =>
                  setForm({ ...form, vacation_body: e.target.value })
                }
              />
            </div>
            <SaveAsTemplate
              subject={form.vacation_subject}
              body={form.vacation_body}
            />
          </fieldset>
        </div>
      </Section>

      <div className="flex gap-2 border-t py-6">
        <Button type="submit" disabled={!changed || save.isPending}>
          Save forwarding and away reply
        </Button>
        {changed && (
          <Button
            type="button"
            variant="ghost"
            onClick={() => {
              setForm(data);
              setForwardText(data.forward_to.join(", "));
            }}
          >
            Undo changes
          </Button>
        )}
      </div>
    </form>
  );
}

const starter = `require ["fileinto", "imap4flags"];

# Mail from a list goes to its own folder.
if header :contains "list-id" "news.example.org" {
  fileinto "News";
  stop;
}

# Flag anything about invoices.
if header :contains "subject" "invoice" {
  addflag "\\\\Flagged";
}
`;

function Scripts() {
  const client = useQueryClient();
  const list = useQuery({
    queryKey: ["sieve"],
    queryFn: () =>
      api.get<{
        scripts: ScriptInfo[];
        extensions: string[];
        max_scripts: number;
      }>("/me/sieve"),
  });
  const [selected, setSelected] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [content, setContent] = useState("");
  const [problem, setProblem] = useState<string | null>(null);
  const [checked, setChecked] = useState(false);

  const scripts = list.data?.scripts ?? [];
  useEffect(() => {
    if (selected === null && scripts.length > 0)
      setSelected(scripts.find((s) => s.active)?.name ?? scripts[0].name);
  }, [scripts, selected]);

  const current = useQuery({
    queryKey: ["sieve", "script", selected],
    queryFn: () =>
      api.get<Script>(`/me/sieve/${encodeURIComponent(selected ?? "")}`),
    enabled: selected !== null && selected !== "",
  });
  useEffect(() => {
    if (current.data) {
      setName(current.data.name);
      setContent(current.data.content);
      setProblem(null);
      setChecked(false);
    }
  }, [current.data]);

  const refresh = () => client.invalidateQueries({ queryKey: ["sieve"] });
  const check = useMutation({
    mutationFn: () =>
      api.post<{ ok: boolean; error?: string }>("/me/sieve-check", { content }),
    onSuccess: (r) => {
      setProblem(r.ok ? null : (r.error ?? "The script has a mistake"));
      setChecked(r.ok);
    },
    onError: (e) => toast.error(e.message),
  });
  const save = useMutation({
    mutationFn: async () => {
      const target = name.trim();
      if (selected && selected !== "" && selected !== target) {
        await api.post(`/me/sieve/${encodeURIComponent(selected)}/rename`, {
          to: target,
        });
      }
      return api.put<Script>(`/me/sieve/${encodeURIComponent(target)}`, {
        content,
      });
    },
    onSuccess: (s) => {
      toast.success(`${s.name} saved`);
      setProblem(null);
      setSelected(s.name);
      refresh();
    },
    onError: (e) => setProblem(e.message),
  });
  const activate = useMutation({
    mutationFn: (n: string | null) => api.put("/me/sieve-active", { name: n }),
    onSuccess: (_, n) => {
      toast.success(
        n ? `${n} now filters your mail` : "No script filters your mail now",
      );
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (n: string) => api.del(`/me/sieve/${encodeURIComponent(n)}`),
    onSuccess: (_, n) => {
      toast.success(`${n} deleted`);
      setSelected(null);
      setName("");
      setContent("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  if (list.isLoading) return <Skeleton className="h-72 w-full" />;

  const editing = selected !== null;
  const isNew = selected === "";
  const info = scripts.find((s) => s.name === selected);
  const dirty =
    isNew ||
    (current.data !== undefined &&
      (current.data.content !== content || current.data.name !== name.trim()));

  return (
    <Section
      title="Sieve scripts"
      description={
        <>
          Your own rules, in the Sieve language. One script at a time filters
          your mail, after forwarding and the away reply. Mail apps can edit
          these too over ManageSieve, port <Mono>4190</Mono>.
        </>
      }
      action={
        <Button
          variant="outline"
          size="sm"
          disabled={scripts.length >= (list.data?.max_scripts ?? 20)}
          onClick={() => {
            setSelected("");
            setName(scripts.length === 0 ? "main" : "");
            setContent(starter);
            setProblem(null);
            setChecked(false);
          }}
        >
          <FilePlusIcon />
          New script
        </Button>
      }
    >
      {!editing && scripts.length === 0 ? (
        <Empty title="No scripts yet">
          Forwarding and the away reply above cover most needs. Write a script
          to sort or flag mail as it arrives.
        </Empty>
      ) : (
        <div className="grid gap-4 md:grid-cols-[13rem_1fr]">
          <ul className="h-fit divide-y rounded-lg border bg-card">
            {scripts.map((s) => (
              <li key={s.name}>
                <button
                  type="button"
                  onClick={() => setSelected(s.name)}
                  className={cn(
                    "flex w-full items-center gap-2 px-3 py-2 text-left text-sm hover:bg-accent/60",
                    s.name === selected && "bg-accent font-medium",
                  )}
                >
                  <span className="min-w-0 flex-1 truncate">{s.name}</span>
                  {s.active && (
                    <Badge
                      variant="secondary"
                      className="px-1.5 text-[0.6875rem]"
                    >
                      On
                    </Badge>
                  )}
                </button>
              </li>
            ))}
            {isNew && (
              <li className="bg-accent px-3 py-2 text-sm font-medium italic">
                New script
              </li>
            )}
          </ul>

          {editing && (
            <div className="min-w-0 space-y-3">
              <div className="flex flex-wrap items-end gap-3">
                <div className="min-w-48 flex-1 space-y-2">
                  <Label htmlFor="script-name">Name</Label>
                  <Input
                    id="script-name"
                    value={name}
                    onChange={(e) => setName(e.target.value)}
                    placeholder="main"
                  />
                </div>
                {info && (
                  <p className="pb-2 text-xs text-muted-foreground">
                    {bytes(info.size)}, saved {ago(info.updated_at)}
                  </p>
                )}
              </div>
              <Textarea
                aria-label="Script"
                spellCheck={false}
                rows={16}
                className="font-mono text-[0.8125rem] leading-relaxed"
                value={content}
                aria-invalid={problem !== null}
                onChange={(e) => {
                  setContent(e.target.value);
                  setChecked(false);
                }}
              />
              {problem && (
                <p
                  role="alert"
                  className="rounded-md border border-destructive/30 bg-destructive/5 px-3 py-2 font-mono text-[0.8125rem] text-destructive"
                >
                  {problem}
                </p>
              )}
              {checked && !problem && (
                <p className="flex items-center gap-1.5 text-sm text-muted-foreground">
                  <CheckIcon className="size-4 text-emerald-600" />
                  No mistakes found
                </p>
              )}
              <div className="flex flex-wrap items-center gap-2">
                <Button
                  onClick={() => save.mutate()}
                  disabled={!name.trim() || !dirty || save.isPending}
                >
                  Save
                </Button>
                <Button
                  variant="outline"
                  onClick={() => check.mutate()}
                  disabled={check.isPending || !content.trim()}
                >
                  Check
                </Button>
                {info && !info.active && (
                  <Button
                    variant="outline"
                    onClick={() => activate.mutate(info.name)}
                    disabled={dirty || activate.isPending}
                  >
                    Use this script
                  </Button>
                )}
                {info?.active && (
                  <Button
                    variant="outline"
                    onClick={() => activate.mutate(null)}
                    disabled={activate.isPending}
                  >
                    Stop using it
                  </Button>
                )}
                <span className="flex-1" />
                {info && !info.active && (
                  <Button
                    variant="ghost"
                    size="sm"
                    className="text-destructive"
                    onClick={() => remove.mutate(info.name)}
                    disabled={remove.isPending}
                  >
                    <Trash2Icon />
                    Delete
                  </Button>
                )}
                {isNew && (
                  <Button
                    variant="ghost"
                    size="sm"
                    onClick={() => setSelected(scripts[0]?.name ?? null)}
                  >
                    Cancel
                  </Button>
                )}
              </div>
            </div>
          )}
        </div>
      )}
      {list.data && (
        <details className="mt-4 text-sm text-muted-foreground">
          <summary className="cursor-pointer select-none">
            Extensions this server understands
          </summary>
          <p className="mt-2 font-mono text-[0.8125rem] leading-relaxed">
            {list.data.extensions.join(" ")}
          </p>
        </details>
      )}
    </Section>
  );
}

export function FiltersPage() {
  const rules = useQuery({
    queryKey: ["rules"],
    queryFn: () => api.get<{ rules: Rules; addresses: string[] }>("/me/rules"),
  });
  return (
    <div className="max-w-4xl">
      <PageHeader
        title="Forwarding and filters"
        description="What happens to mail when it reaches you: where else it goes, who gets an answer while you're away, and how it's sorted."
      />
      {rules.data ? (
        <RulesForm data={rules.data.rules} addresses={rules.data.addresses} />
      ) : (
        <Skeleton className="h-96 w-full" />
      )}
      <AddressReplies />
      <Scripts />
    </div>
  );
}
