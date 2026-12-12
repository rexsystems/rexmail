import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PencilIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, Section } from "@/components/page";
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
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { date } from "@/lib/format";

export interface AutoReply {
  id: number;
  address: string;
  subject: string;
  body: string;
  active: boolean;
  start_at: number | null;
  end_at: number | null;
  days: number;
}

export interface ReplyTemplate {
  id: number;
  name: string;
  subject: string;
  body: string;
}

interface Listing {
  replies: AutoReply[];
  templates: ReplyTemplate[];
  addresses: string[];
  max_replies: number;
  max_templates: number;
}

const selectClass =
  "h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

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

export function useReplies() {
  return useQuery({
    queryKey: ["auto-replies"],
    queryFn: () => api.get<Listing>("/me/auto-replies"),
  });
}

/** Where a reply stands right now, in words. */
function state(r: AutoReply): { label: string; on: boolean } {
  const now = Date.now() / 1000;
  if (!r.active) return { label: "Off", on: false };
  if (r.start_at !== null && now < r.start_at)
    return { label: `Starts ${date(r.start_at)}`, on: false };
  if (r.end_at !== null && now >= r.end_at)
    return { label: "Ended", on: false };
  if (r.end_at !== null)
    return { label: `Replying until ${date(r.end_at - 1)}`, on: true };
  return { label: "Replying", on: true };
}

/**
 * A menu of saved reply texts; picking one hands its subject and body to
 * the form it sits in.
 */
export function TemplatePicker({
  templates,
  onPick,
  id,
}: {
  templates: ReplyTemplate[];
  onPick: (t: ReplyTemplate) => void;
  id: string;
}) {
  if (templates.length === 0) return null;
  return (
    <div className="space-y-2">
      <Label htmlFor={id}>Start from a saved text</Label>
      <select
        id={id}
        className={selectClass}
        value=""
        onChange={(e) => {
          const t = templates.find((x) => String(x.id) === e.target.value);
          if (t) onPick(t);
        }}
      >
        <option value="">Choose a saved text…</option>
        {templates.map((t) => (
          <option key={t.id} value={t.id}>
            {t.name}
          </option>
        ))}
      </select>
    </div>
  );
}

/** Saves the text in a form under a name, for later. */
export function SaveAsTemplate({
  subject,
  body,
  id = "tpl-name",
}: {
  subject: string;
  body: string;
  id?: string;
}) {
  const client = useQueryClient();
  const [name, setName] = useState("");
  const save = useMutation({
    mutationFn: () =>
      api.put("/me/reply-templates", { name: name.trim(), subject, body }),
    onSuccess: () => {
      toast.success(`Saved as “${name.trim()}”`);
      setName("");
      client.invalidateQueries({ queryKey: ["auto-replies"] });
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <div className="flex items-end gap-2">
      <div className="flex-1 space-y-2">
        <Label htmlFor={id} className="text-muted-foreground">
          Keep this text to reuse
        </Label>
        <Input
          id={id}
          placeholder="Name, like Holiday or Support"
          value={name}
          onChange={(e) => setName(e.target.value)}
        />
      </div>
      <Button
        type="button"
        variant="outline"
        disabled={!name.trim() || !body.trim() || save.isPending}
        onClick={() => save.mutate()}
      >
        Save text
      </Button>
    </div>
  );
}

type Draft = Omit<AutoReply, "id">;

function Editor({
  initial,
  addresses,
  templates,
  onClose,
}: {
  initial: AutoReply | null;
  addresses: string[];
  templates: ReplyTemplate[];
  onClose: () => void;
}) {
  const client = useQueryClient();
  const [f, setF] = useState<Draft>(
    initial ?? {
      address: addresses[0] ?? "",
      subject: "",
      body: "",
      active: false,
      start_at: null,
      end_at: null,
      days: 3,
    },
  );
  const save = useMutation({
    mutationFn: () => {
      const { address, subject, body, active, start_at, end_at, days } = f;
      return api.put("/me/auto-replies", {
        address,
        subject,
        body,
        active,
        start_at,
        end_at,
        days,
      });
    },
    onSuccess: () => {
      toast.success(f.active ? "Saved and on" : "Saved, still off");
      client.invalidateQueries({ queryKey: ["auto-replies"] });
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });

  return (
    <form
      className="flex h-full flex-col"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <SheetHeader>
        <SheetTitle>
          {initial ? initial.address : "Reply for one address"}
        </SheetTitle>
        <SheetDescription>
          Answers mail sent to this address, from this address. Mailing lists,
          bulk mail, other robots and spam never get one.
        </SheetDescription>
      </SheetHeader>
      <div className="flex-1 space-y-5 overflow-y-auto p-5">
        {!initial && (
          <div className="space-y-2">
            <Label htmlFor="ar-address">Address</Label>
            <select
              id="ar-address"
              className={selectClass}
              value={f.address}
              onChange={(e) => setF({ ...f, address: e.target.value })}
            >
              {addresses.map((a) => (
                <option key={a} value={a}>
                  {a}
                </option>
              ))}
            </select>
          </div>
        )}
        <TemplatePicker
          id="ar-template"
          templates={templates}
          onPick={(t) => setF({ ...f, subject: t.subject, body: t.body })}
        />
        <div className="space-y-2">
          <Label htmlFor="ar-subject">Subject</Label>
          <Input
            id="ar-subject"
            placeholder="Automatic reply: their subject"
            value={f.subject}
            onChange={(e) => setF({ ...f, subject: e.target.value })}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="ar-body">Message</Label>
          <Textarea
            id="ar-body"
            rows={6}
            placeholder="Thanks for writing to support. We answer within one working day."
            value={f.body}
            onChange={(e) => setF({ ...f, body: e.target.value })}
          />
        </div>
        <div className="flex flex-wrap gap-4">
          <div className="space-y-2">
            <Label htmlFor="ar-from">From</Label>
            <Input
              id="ar-from"
              type="date"
              className="w-40"
              value={dayValue(f.start_at)}
              onChange={(e) =>
                setF({ ...f, start_at: dayStart(e.target.value) })
              }
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="ar-until">Until, including</Label>
            <Input
              id="ar-until"
              type="date"
              className="w-40"
              value={dayValue(f.end_at, true)}
              onChange={(e) => {
                const s = dayStart(e.target.value);
                setF({ ...f, end_at: s === null ? null : s + 86400 });
              }}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="ar-days">Each sender every</Label>
            <div className="flex items-center gap-2">
              <Input
                id="ar-days"
                type="number"
                min={1}
                max={60}
                className="w-20 font-mono tabular-nums"
                value={f.days}
                onChange={(e) => setF({ ...f, days: Number(e.target.value) })}
              />
              <span className="text-sm text-muted-foreground">days</span>
            </div>
          </div>
        </div>
        <p className="-mt-2 text-xs text-muted-foreground">
          Leave the dates empty to reply for as long as it's on.
        </p>
        <label className="flex items-center justify-between gap-4 rounded-lg border bg-card px-4 py-3">
          <span>
            <span className="block text-sm font-medium">Reply is on</span>
            <span className="block text-sm text-muted-foreground">
              Off until you switch it on, even after you save.
            </span>
          </span>
          <Switch
            checked={f.active}
            onCheckedChange={(active) => setF({ ...f, active })}
          />
        </label>
        <div className="border-t pt-5">
          <SaveAsTemplate id="ar-tpl-name" subject={f.subject} body={f.body} />
        </div>
      </div>
      <SheetFooter className="flex-row justify-end gap-2 border-t">
        <Button type="button" variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={!f.body.trim() || save.isPending}>
          Save
        </Button>
      </SheetFooter>
    </form>
  );
}

/** Replies for single addresses, and the saved texts, on the filters page. */
export function AddressReplies() {
  const client = useQueryClient();
  const q = useReplies();
  const [editing, setEditing] = useState<AutoReply | "new" | null>(null);

  const toggle = useMutation({
    mutationFn: (r: AutoReply) =>
      api.put("/me/auto-replies", { ...r, id: undefined, active: !r.active }),
    onSuccess: () => client.invalidateQueries({ queryKey: ["auto-replies"] }),
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/me/auto-replies/${id}`),
    onSuccess: () => client.invalidateQueries({ queryKey: ["auto-replies"] }),
    onError: (e) => toast.error(e.message),
  });
  const removeTemplate = useMutation({
    mutationFn: (id: number) => api.del(`/me/reply-templates/${id}`),
    onSuccess: () => client.invalidateQueries({ queryKey: ["auto-replies"] }),
    onError: (e) => toast.error(e.message),
  });

  const data = q.data;
  const free =
    data?.addresses.filter((a) => !data.replies.some((r) => r.address === a)) ??
    [];

  return (
    <>
      <Section
        title="Replies for one address"
        description="A different automatic answer for mail sent to one of your addresses, like help@ or a shop alias. For that mail it takes the place of the away reply. Each one starts off."
        action={
          <Button
            size="sm"
            variant="outline"
            disabled={!data || free.length === 0}
            onClick={() => setEditing("new")}
          >
            <PlusIcon /> New reply
          </Button>
        }
      >
        {!data ? null : data.replies.length === 0 ? (
          <Empty title="No replies for single addresses">
            Mail to any of your addresses gets the away reply above, if it's on,
            and nothing otherwise.
          </Empty>
        ) : (
          <div className="rounded-lg border">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>Address</TableHead>
                  <TableHead>Subject</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead className="w-12 text-right">On</TableHead>
                  <TableHead className="w-24" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {data.replies.map((r) => {
                  const s = state(r);
                  return (
                    <TableRow key={r.id}>
                      <TableCell>
                        <Mono>{r.address}</Mono>
                      </TableCell>
                      <TableCell className="max-w-60 truncate text-muted-foreground">
                        {r.subject || "Automatic reply: their subject"}
                      </TableCell>
                      <TableCell>
                        <Badge
                          variant={s.on ? "secondary" : "outline"}
                          className="gap-1"
                        >
                          {s.on && (
                            <span
                              className="size-1.5 rounded-full bg-emerald-500"
                              aria-hidden
                            />
                          )}
                          {s.label}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right">
                        <Switch
                          aria-label={`Reply for ${r.address}`}
                          checked={r.active}
                          disabled={toggle.isPending}
                          onCheckedChange={() => toggle.mutate(r)}
                        />
                      </TableCell>
                      <TableCell className="text-right">
                        <Button
                          size="icon"
                          variant="ghost"
                          aria-label={`Edit the reply for ${r.address}`}
                          onClick={() => setEditing(r)}
                        >
                          <PencilIcon />
                        </Button>
                        <Button
                          size="icon"
                          variant="ghost"
                          aria-label={`Remove the reply for ${r.address}`}
                          onClick={() => remove.mutate(r.id)}
                        >
                          <Trash2Icon />
                        </Button>
                      </TableCell>
                    </TableRow>
                  );
                })}
              </TableBody>
            </Table>
          </div>
        )}
      </Section>

      <Section
        title="Saved reply texts"
        description="Texts you keep to reuse in the away reply or a reply for one address. Saving one here sends nothing."
      >
        {!data ? null : data.templates.length === 0 ? (
          <Empty title="No saved texts yet">
            Write a reply, then keep it with “Save text” under the message.
          </Empty>
        ) : (
          <ul className="divide-y rounded-lg border">
            {data.templates.map((t) => (
              <li key={t.id} className="flex items-start gap-4 px-4 py-3">
                <div className="min-w-0 flex-1">
                  <p className="text-sm font-medium">{t.name}</p>
                  <p className="truncate text-sm text-muted-foreground">
                    {t.subject ? `${t.subject} · ` : ""}
                    {t.body}
                  </p>
                </div>
                <Button
                  size="icon"
                  variant="ghost"
                  aria-label={`Remove ${t.name}`}
                  onClick={() => removeTemplate.mutate(t.id)}
                >
                  <Trash2Icon />
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)}>
        <SheetContent className="sm:max-w-lg">
          {editing && data && (
            <Editor
              key={editing === "new" ? "new" : editing.id}
              initial={editing === "new" ? null : editing}
              addresses={editing === "new" ? free : data.addresses}
              templates={data.templates}
              onClose={() => setEditing(null)}
            />
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}
