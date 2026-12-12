import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDownIcon,
  ClockIcon,
  PaperclipIcon,
  SendIcon,
  XIcon,
} from "lucide-react";
import {
  createContext,
  use,
  useCallback,
  useMemo,
  useRef,
  useState,
} from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetTitle,
} from "@/components/ui/sheet";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { bytes, dateTime } from "@/lib/format";
import { fileToUpload, useIdentities } from "@/lib/mail";

export interface Draft {
  to?: string;
  cc?: string;
  bcc?: string;
  subject?: string;
  text?: string;
  from?: string;
  /** The message this answers. */
  inReplyTo?: { mailbox_id: number; uid: number };
  /** Attachments of this message go along (forwarding). */
  forwardFrom?: { mailbox_id: number; uid: number; count: number };
  /** The saved draft this edits. */
  draftUid?: number;
}

interface ComposeApi {
  open: (draft?: Draft) => void;
}

const ComposeContext = createContext<ComposeApi | null>(null);

export function useCompose(): ComposeApi {
  const c = use(ComposeContext);
  if (!c) throw new Error("useCompose outside ComposeProvider");
  return c;
}

function split(list: string): string[] {
  return list
    .split(/[,;]/)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** 8:00 local time, `days` days from today. */
function morning(days: number): number {
  const d = new Date();
  d.setDate(d.getDate() + days);
  d.setHours(8, 0, 0, 0);
  return Math.floor(d.getTime() / 1000);
}

/** 8:00 on the next Monday, never today. */
function nextMonday(): number {
  const day = new Date().getDay();
  return morning((8 - day) % 7 || 7);
}

/** A unix time as the value of a datetime-local input. */
function localInput(unix: number): string {
  const d = new Date(unix * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function ComposeProvider({ children }: { children: React.ReactNode }) {
  const [draft, setDraft] = useState<Draft | null>(null);
  const [key, setKey] = useState(0);
  const open = useCallback((d: Draft = {}) => {
    setDraft(d);
    setKey((k) => k + 1);
  }, []);
  const value = useMemo(() => ({ open }), [open]);
  return (
    <ComposeContext value={value}>
      {children}
      {draft && (
        <ComposeSheet
          key={key}
          initial={draft}
          onClose={() => setDraft(null)}
        />
      )}
    </ComposeContext>
  );
}

function ComposeSheet({
  initial,
  onClose,
}: {
  initial: Draft;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const identities = useIdentities();
  const [open, setOpen] = useState(true);
  const [to, setTo] = useState(initial.to ?? "");
  const [cc, setCc] = useState(initial.cc ?? "");
  const [bcc, setBcc] = useState(initial.bcc ?? "");
  const [showCopies, setShowCopies] = useState(
    Boolean(initial.cc || initial.bcc),
  );
  const [subject, setSubject] = useState(initial.subject ?? "");
  const [text, setText] = useState(initial.text ?? "");
  const [from, setFrom] = useState(initial.from ?? "");
  const [files, setFiles] = useState<File[]>([]);
  const [keepForwarded, setKeepForwarded] = useState(
    Boolean(initial.forwardFrom?.count),
  );
  const fileInput = useRef<HTMLInputElement>(null);
  const draftUid = useRef(initial.draftUid);
  const sent = useRef(false);
  const startText = useRef(initial.text ?? "");

  const dirty =
    to.trim() !== (initial.to ?? "").trim() ||
    subject !== (initial.subject ?? "") ||
    text !== startText.current ||
    cc !== (initial.cc ?? "") ||
    bcc !== (initial.bcc ?? "") ||
    files.length > 0;

  async function body() {
    return {
      from: from || undefined,
      to: split(to),
      cc: split(cc),
      bcc: split(bcc),
      subject,
      text,
      attachments: await Promise.all(files.map(fileToUpload)),
      in_reply_to: initial.inReplyTo,
      forward_from: keepForwarded ? initial.forwardFrom : undefined,
      draft_uid: draftUid.current,
    };
  }

  const [picking, setPicking] = useState(false);
  const [pickedAt, setPickedAt] = useState(() => localInput(morning(1)));

  const send = useMutation({
    mutationFn: async (sendAt?: number) =>
      api.post<{ scheduled?: number; send_at?: number }>("/mail/send", {
        ...(await body()),
        send_at: sendAt,
      }),
    onSuccess: (r) => {
      sent.current = true;
      if (r.send_at) toast.success(`Scheduled for ${dateTime(r.send_at)}`);
      else toast.success("Sent");
      client.invalidateQueries({ queryKey: ["mail"] });
      setOpen(false);
    },
    onError: (e) => toast.error(e.message),
  });

  const save = useMutation({
    mutationFn: async () =>
      api.post<{ uid: number }>("/mail/drafts", await body()),
    onSuccess: (r) => {
      draftUid.current = r.uid;
      client.invalidateQueries({ queryKey: ["mail"] });
    },
  });

  function close(next: boolean) {
    if (next) return;
    if (!sent.current && dirty && !send.isPending) {
      save.mutate(undefined, {
        onSuccess: () => toast("Saved to Drafts"),
        onError: (e) => toast.error(`The draft wasn't saved: ${e.message}`),
      });
    }
    setOpen(false);
  }

  const addresses = identities.data?.addresses ?? [];
  const total = files.reduce((n, f) => n + f.size, 0);

  return (
    <Sheet open={open} onOpenChange={close}>
      <SheetContent
        className="gap-0 sm:max-w-2xl"
        onAnimationEnd={() => {
          if (!open) onClose();
        }}
        onKeyDown={(e) => {
          if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
            e.preventDefault();
            send.mutate(undefined);
          }
        }}
      >
        <div className="border-b px-5 py-4">
          <SheetTitle>
            {initial.draftUid
              ? "Edit draft"
              : initial.inReplyTo
                ? "Reply"
                : "New message"}
          </SheetTitle>
          <SheetDescription className="sr-only">
            Write and send a message.
          </SheetDescription>
        </div>
        <form
          className="flex min-h-0 flex-1 flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            send.mutate(undefined);
          }}
        >
          <div className="divide-y border-b">
            {addresses.length > 1 && (
              <Row label="From" htmlFor="compose-from">
                <select
                  id="compose-from"
                  value={from || addresses[0]}
                  onChange={(e) => setFrom(e.target.value)}
                  className="h-10 w-full bg-transparent text-sm outline-none"
                >
                  {addresses.map((a) => (
                    <option key={a} value={a}>
                      {a}
                    </option>
                  ))}
                </select>
              </Row>
            )}
            <Row label="To" htmlFor="compose-to">
              <Input
                id="compose-to"
                value={to}
                onChange={(e) => setTo(e.target.value)}
                autoFocus={!initial.to}
                placeholder="name@example.com"
                autoComplete="email"
                className="h-10 border-0 bg-transparent px-0 shadow-none focus-visible:ring-0 dark:bg-transparent"
              />
              {!showCopies && (
                <Button
                  type="button"
                  variant="ghost"
                  size="sm"
                  className="text-muted-foreground"
                  onClick={() => setShowCopies(true)}
                >
                  Cc, Bcc
                </Button>
              )}
            </Row>
            {showCopies && (
              <>
                <Row label="Cc" htmlFor="compose-cc">
                  <Input
                    id="compose-cc"
                    value={cc}
                    onChange={(e) => setCc(e.target.value)}
                    className="h-10 border-0 bg-transparent px-0 shadow-none focus-visible:ring-0 dark:bg-transparent"
                  />
                </Row>
                <Row label="Bcc" htmlFor="compose-bcc">
                  <Input
                    id="compose-bcc"
                    value={bcc}
                    onChange={(e) => setBcc(e.target.value)}
                    className="h-10 border-0 bg-transparent px-0 shadow-none focus-visible:ring-0 dark:bg-transparent"
                  />
                </Row>
              </>
            )}
            <Row label="Subject" htmlFor="compose-subject">
              <Input
                id="compose-subject"
                value={subject}
                onChange={(e) => setSubject(e.target.value)}
                className="h-10 border-0 bg-transparent px-0 shadow-none focus-visible:ring-0 dark:bg-transparent"
              />
            </Row>
          </div>
          <Textarea
            aria-label="Message"
            value={text}
            onChange={(e) => setText(e.target.value)}
            autoFocus={Boolean(initial.to)}
            onFocus={(e) => {
              if (initial.inReplyTo && !e.currentTarget.dataset.placed) {
                e.currentTarget.dataset.placed = "1";
                e.currentTarget.setSelectionRange(0, 0);
              }
            }}
            className="min-h-0 flex-1 resize-none rounded-none border-0 bg-transparent px-5 py-4 leading-relaxed shadow-none focus-visible:ring-0 dark:bg-transparent"
          />
          {(files.length > 0 || (initial.forwardFrom?.count ?? 0) > 0) && (
            <ul className="flex flex-wrap gap-2 border-t px-5 py-3">
              {initial.forwardFrom &&
                initial.forwardFrom.count > 0 &&
                keepForwarded && (
                  <li className="flex items-center gap-1.5 rounded-md border bg-muted/50 py-1 pr-1 pl-2.5 text-xs">
                    {initial.forwardFrom.count === 1
                      ? "1 attachment"
                      : `${initial.forwardFrom.count} attachments`}{" "}
                    from the original
                    <Button
                      type="button"
                      variant="ghost"
                      size="icon-sm"
                      className="size-6"
                      aria-label="Leave out the original attachments"
                      onClick={() => setKeepForwarded(false)}
                    >
                      <XIcon />
                    </Button>
                  </li>
                )}
              {files.map((f, i) => (
                <li
                  key={`${f.name}-${i}`}
                  className="flex items-center gap-1.5 rounded-md border bg-muted/50 py-1 pr-1 pl-2.5 text-xs"
                >
                  <span className="max-w-48 truncate">{f.name}</span>
                  <span className="text-muted-foreground">{bytes(f.size)}</span>
                  <Button
                    type="button"
                    variant="ghost"
                    size="icon-sm"
                    className="size-6"
                    aria-label={`Remove ${f.name}`}
                    onClick={() =>
                      setFiles((all) => all.filter((_, j) => j !== i))
                    }
                  >
                    <XIcon />
                  </Button>
                </li>
              ))}
            </ul>
          )}
          {picking && (
            <div className="flex flex-wrap items-end gap-2 border-t bg-muted/40 px-5 py-3">
              <div className="grid gap-1.5">
                <Label htmlFor="send-at">Send on</Label>
                <Input
                  id="send-at"
                  type="datetime-local"
                  className="w-56"
                  value={pickedAt}
                  min={localInput(Math.floor(Date.now() / 1000))}
                  onChange={(e) => setPickedAt(e.target.value)}
                />
              </div>
              <Button
                type="button"
                disabled={send.isPending || !to.trim() || !pickedAt}
                onClick={() => {
                  const at = Math.floor(new Date(pickedAt).getTime() / 1000);
                  if (!Number.isFinite(at) || at <= Date.now() / 1000) {
                    toast.error("Pick a time in the future.");
                    return;
                  }
                  send.mutate(at);
                }}
              >
                <ClockIcon />
                Schedule
              </Button>
              <Button
                type="button"
                variant="ghost"
                onClick={() => setPicking(false)}
              >
                Cancel
              </Button>
            </div>
          )}
          <div className="flex items-center gap-2 border-t px-5 py-3">
            <div className="flex">
              <Button
                type="submit"
                className="rounded-r-none"
                disabled={send.isPending || !to.trim()}
              >
                <SendIcon />
                {send.isPending ? "Sending" : "Send"}
              </Button>
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button
                    type="button"
                    size="icon"
                    className="rounded-l-none border-l border-primary-foreground/20"
                    aria-label="Send later"
                    title="Send later"
                    disabled={send.isPending || !to.trim()}
                  >
                    <ChevronDownIcon />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="start" className="w-72">
                  <DropdownMenuLabel>Send later</DropdownMenuLabel>
                  <DropdownMenuItem onSelect={() => send.mutate(morning(1))}>
                    <span className="flex-1 whitespace-nowrap">
                      Tomorrow morning
                    </span>
                    <span className="text-xs text-muted-foreground">
                      {dateTime(morning(1))}
                    </span>
                  </DropdownMenuItem>
                  <DropdownMenuItem onSelect={() => send.mutate(nextMonday())}>
                    <span className="flex-1 whitespace-nowrap">
                      Monday morning
                    </span>
                    <span className="text-xs text-muted-foreground">
                      {dateTime(nextMonday())}
                    </span>
                  </DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem onSelect={() => setPicking(true)}>
                    <ClockIcon />
                    Pick a date and time
                  </DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
            <Button
              type="button"
              variant="outline"
              disabled={save.isPending}
              onClick={() =>
                save.mutate(undefined, {
                  onSuccess: () => toast("Saved to Drafts"),
                })
              }
            >
              Save draft
            </Button>
            <input
              ref={fileInput}
              type="file"
              multiple
              hidden
              onChange={(e) => {
                const picked = Array.from(e.target.files ?? []);
                setFiles((all) => [...all, ...picked]);
                e.target.value = "";
              }}
            />
            <Button
              type="button"
              variant="ghost"
              size="icon"
              aria-label="Attach files"
              title="Attach files"
              onClick={() => fileInput.current?.click()}
            >
              <PaperclipIcon />
            </Button>
            {total > 0 && (
              <span className="text-xs text-muted-foreground">
                {bytes(total)}
              </span>
            )}
            <span className="ml-auto hidden text-xs text-muted-foreground sm:inline">
              Ctrl+Enter sends
            </span>
          </div>
        </form>
      </SheetContent>
    </Sheet>
  );
}

function Row({
  label,
  htmlFor,
  children,
}: {
  label: string;
  htmlFor: string;
  children: React.ReactNode;
}) {
  return (
    <div className="flex items-center gap-3 px-5">
      <Label
        htmlFor={htmlFor}
        className="w-14 shrink-0 font-normal text-muted-foreground"
      >
        {label}
      </Label>
      {children}
    </div>
  );
}
