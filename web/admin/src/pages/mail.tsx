import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlarmClockIcon,
  AlarmClockOffIcon,
  ArchiveIcon,
  ArrowLeftIcon,
  DownloadIcon,
  EllipsisIcon,
  FlagIcon,
  FolderInputIcon,
  ForwardIcon,
  ImageOffIcon,
  LockIcon,
  MailIcon,
  MailOpenIcon,
  PaperclipIcon,
  PencilIcon,
  ReplyAllIcon,
  ReplyIcon,
  SearchIcon,
  ShieldAlertIcon,
  Trash2Icon,
  XIcon,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate, useParams } from "react-router";
import { toast } from "sonner";

import { AiTools } from "@/components/mail/ai";
import { HtmlBody, TextBody } from "@/components/mail/body";
import { type Draft, useCompose } from "@/components/mail/compose";
import { SnoozeMenu, snoozeTime } from "@/components/mail/snooze";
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
import { Skeleton } from "@/components/ui/skeleton";
import {
  Tooltip,
  TooltipContent,
  TooltipTrigger,
} from "@/components/ui/tooltip";
import { useAi } from "@/lib/ai";
import { api } from "@/lib/api";
import { bytes, dateTime } from "@/lib/format";
import {
  attachmentUrl,
  type Folder,
  type FullMessage,
  folderLabel,
  type ListItem,
  listDate,
  may,
  type Page,
  type Person,
  personFull,
  personLabel,
  rawUrl,
  useFolders,
  useIdentities,
} from "@/lib/mail";
import { cn } from "@/lib/utils";

type Filter = "all" | "unread" | "flagged";

function initial(p: Person | undefined) {
  const s = (p?.name || p?.address || "?").trim();
  return s.slice(0, 1).toUpperCase();
}

function Avatar({
  person,
  className,
}: {
  person: Person | undefined;
  className?: string;
}) {
  return (
    <span
      aria-hidden
      className={cn(
        "grid size-9 shrink-0 place-items-center rounded-full bg-secondary text-sm font-medium text-secondary-foreground",
        className,
      )}
    >
      {initial(person)}
    </span>
  );
}

function IconButton({
  label,
  onClick,
  children,
  disabled,
  pressed,
}: {
  label: string;
  onClick?: () => void;
  children: React.ReactNode;
  disabled?: boolean;
  pressed?: boolean;
}) {
  return (
    <Tooltip>
      <TooltipTrigger asChild>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label={label}
          aria-pressed={pressed}
          onClick={onClick}
          disabled={disabled}
        >
          {children}
        </Button>
      </TooltipTrigger>
      <TooltipContent>{label}</TooltipContent>
    </Tooltip>
  );
}

const PAGE = 50;

function quote(m: FullMessage): string {
  const who = personLabel(m.from[0]) || "someone";
  const body = (m.text ?? htmlToText(m.html ?? ""))
    .replace(/\r\n/g, "\n")
    .trimEnd();
  const quoted = body
    .split("\n")
    .map((l) => (l.startsWith(">") ? `>${l}` : `> ${l}`))
    .join("\n");
  return `\n\nOn ${dateTime(m.date)}, ${who} wrote:\n${quoted}\n`;
}

function htmlToText(html: string): string {
  const doc = new DOMParser().parseFromString(html, "text/html");
  doc.querySelectorAll("style,script").forEach((n) => n.remove());
  return (doc.body.innerText || doc.body.textContent || "").replace(
    /\n{3,}/g,
    "\n\n",
  );
}

function withPrefix(prefix: string, subject: string) {
  return new RegExp(`^${prefix}:`, "i").test(subject.trim())
    ? subject
    : `${prefix}: ${subject}`;
}

export function MailPage() {
  const params = useParams();
  const navigate = useNavigate();
  const client = useQueryClient();
  const compose = useCompose();
  const folders = useFolders();
  const identities = useIdentities();
  const ai = useAi();

  const folder: Folder | undefined = useMemo(() => {
    const list = folders.data ?? [];
    const id = Number(params.folder);
    return (
      list.find((f) => f.id === id) ?? list.find((f) => f.role === "inbox")
    );
  }, [folders.data, params.folder]);
  const uid = params.uid ? Number(params.uid) : null;

  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<Filter>("all");
  const [limit, setLimit] = useState(PAGE);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const searchRef = useRef<HTMLInputElement>(null);

  // A new folder starts fresh.
  const folderId = folder?.id;
  useEffect(() => {
    setLimit(PAGE);
    setSelected(new Set());
    setSearch("");
    setQuery("");
    setFilter("all");
  }, [folderId]);

  useEffect(() => {
    const t = setTimeout(() => setQuery(search.trim()), 250);
    return () => clearTimeout(t);
  }, [search]);

  const listKey = ["mail", "list", folderId, query, filter, limit] as const;
  const list = useQuery({
    queryKey: listKey,
    enabled: folderId !== undefined,
    queryFn: () => {
      const q = new URLSearchParams({ limit: String(limit) });
      if (query) q.set("q", query);
      if (filter === "unread") q.set("unread", "true");
      if (filter === "flagged") q.set("flagged", "true");
      return api.get<Page>(`/mail/mailboxes/${folderId}/messages?${q}`);
    },
    placeholderData: (prev) => prev,
    refetchInterval: 30_000,
  });
  const items = list.data?.messages ?? [];

  const message = useQuery({
    queryKey: ["mail", "message", folderId, uid],
    enabled: folderId !== undefined && uid !== null,
    queryFn: () =>
      api.get<FullMessage>(`/mail/mailboxes/${folderId}/messages/${uid}`),
    staleTime: 60_000,
  });

  const refresh = useCallback(
    () => client.invalidateQueries({ queryKey: ["mail"] }),
    [client],
  );

  const patchList = useCallback(
    (uids: number[], change: Partial<ListItem>) => {
      client.setQueriesData<Page>(
        { queryKey: ["mail", "list", folderId] },
        (old) =>
          old
            ? {
                ...old,
                messages: old.messages.map((m) =>
                  uids.includes(m.uid) ? { ...m, ...change } : m,
                ),
              }
            : old,
      );
    },
    [client, folderId],
  );

  const flags = useMutation({
    mutationFn: (v: { uids: number[]; add?: string[]; remove?: string[] }) =>
      api.post("/mail/flags", {
        mailbox_id: folderId,
        uids: v.uids,
        add: v.add ?? [],
        remove: v.remove ?? [],
      }),
    onMutate: (v) => {
      const change: Partial<Pick<ListItem, "seen" | "flagged" | "answered">> =
        {};
      for (const f of v.add ?? []) change[f as "seen"] = true;
      for (const f of v.remove ?? []) change[f as "seen"] = false;
      patchList(v.uids, change);
      client.setQueryData<FullMessage>(
        ["mail", "message", folderId, uid],
        (old) =>
          old && v.uids.includes(old.uid) ? { ...old, ...change } : old,
      );
    },
    onSettled: () =>
      client.invalidateQueries({ queryKey: ["mail", "folders"] }),
    onError: (e) => toast.error(e.message),
  });

  // Opening a message marks it read.
  const opened = message.data;
  useEffect(() => {
    if (
      opened &&
      !opened.seen &&
      opened.mailbox_id === folderId &&
      may(folder, "s")
    ) {
      flags.mutate({ uids: [opened.uid], add: ["seen"] });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [opened?.uid, opened?.mailbox_id]);

  const goTo = useCallback(
    (next: number | null) =>
      navigate(
        next === null ? `/mail/${folderId}` : `/mail/${folderId}/${next}`,
      ),
    [navigate, folderId],
  );

  /** The message to show after the open one leaves the list. */
  const neighbour = useCallback(
    (gone: number[]) => {
      if (uid === null || !gone.includes(uid)) return uid;
      const i = items.findIndex((m) => m.uid === uid);
      const rest = items.filter((m) => !gone.includes(m.uid));
      if (rest.length === 0) return null;
      return rest[Math.min(i, rest.length - 1)]?.uid ?? null;
    },
    [items, uid],
  );

  const move = useMutation({
    mutationFn: (v: { uids: number[]; to: number; label: string }) =>
      api.post<{ moved: number }>("/mail/move", {
        mailbox_id: folderId,
        uids: v.uids,
        to: v.to,
      }),
    onSuccess: (r, v) => {
      toast(
        `${r.moved === 1 ? "Message" : `${r.moved} messages`} moved to ${v.label}`,
      );
      setSelected(new Set());
      const next = neighbour(v.uids);
      if (next !== uid) goTo(next);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const remove = useMutation({
    mutationFn: (uids: number[]) =>
      api.post<{ count: number; deleted_for_good: boolean }>("/mail/delete", {
        mailbox_id: folderId,
        uids,
      }),
    onSuccess: (r, uids) => {
      const what = r.count === 1 ? "Message" : `${r.count} messages`;
      toast(r.deleted_for_good ? `${what} deleted` : `${what} moved to Trash`);
      setSelected(new Set());
      const next = neighbour(uids);
      if (next !== uid) goTo(next);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const snooze = useMutation({
    mutationFn: (v: { uids: number[]; until: number }) =>
      api.post<{ snoozed: number; until: number; folder_id: number }>(
        "/mail/snooze",
        { mailbox_id: folderId, uids: v.uids, until: v.until },
      ),
    onSuccess: (r, v) => {
      const what = r.snoozed === 1 ? "Message" : `${r.snoozed} messages`;
      toast(`${what} snoozed until ${snoozeTime(r.until)}`);
      setSelected(new Set());
      // Snoozing again from Snoozed only changes the time.
      if (r.folder_id !== folderId) {
        const next = neighbour(v.uids);
        if (next !== uid) goTo(next);
      }
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const unsnooze = useMutation({
    mutationFn: (uids: number[]) =>
      api.post<{ returned: number }>("/mail/unsnooze", {
        mailbox_id: folderId,
        uids,
      }),
    onSuccess: (r, uids) => {
      toast(
        r.returned === 1
          ? "Message is back where it was"
          : `${r.returned} messages are back where they were`,
      );
      setSelected(new Set());
      const next = neighbour(uids);
      if (next !== uid) goTo(next);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  // Which snooze menu is open: the one over the message or the one for
  // the selected messages. The keyboard opens them too.
  const [snoozeMenu, setSnoozeMenu] = useState<"reader" | "selection" | null>(
    null,
  );

  const byRole = useCallback(
    (role: string) => folders.data?.find((f) => f.role === role),
    [folders.data],
  );
  const archive = byRole("archive");
  const junk = byRole("junk");
  const own = useMemo(
    () =>
      new Set((identities.data?.addresses ?? []).map((a) => a.toLowerCase())),
    [identities.data],
  );

  const reply = useCallback(
    (m: FullMessage, all: boolean, draft?: string) => {
      const target = m.reply_to.length ? m.reply_to : m.from;
      const to = target.map(personFull);
      let cc: string[] = [];
      if (all) {
        const seen = new Set(target.map((p) => p.address.toLowerCase()));
        const others = [...m.to, ...m.cc].filter((p) => {
          const a = p.address.toLowerCase();
          if (own.has(a) || seen.has(a)) return false;
          seen.add(a);
          return true;
        });
        cc = others.map(personFull);
      }
      compose.open({
        to: to.join(", "),
        cc: cc.join(", "),
        subject: withPrefix("Re", m.subject),
        text: draft ? `${draft}${quote(m)}` : quote(m),
        inReplyTo: { mailbox_id: m.mailbox_id, uid: m.uid },
      });
    },
    [compose, own],
  );

  const forward = useCallback(
    (m: FullMessage) => {
      const head = [
        "",
        "",
        "---------- Forwarded message ----------",
        `From: ${m.from.map(personFull).join(", ")}`,
        `Date: ${dateTime(m.date)}`,
        `Subject: ${m.subject}`,
        `To: ${m.to.map(personFull).join(", ")}`,
        "",
        (m.text ?? htmlToText(m.html ?? "")).trimEnd(),
        "",
      ].join("\n");
      compose.open({
        subject: withPrefix("Fwd", m.subject),
        text: head,
        forwardFrom: {
          mailbox_id: m.mailbox_id,
          uid: m.uid,
          count: m.attachments.length,
        },
      });
    },
    [compose],
  );

  const editDraft = useCallback(
    (m: FullMessage) => {
      const d: Draft = {
        to: m.to.map(personFull).join(", "),
        cc: m.cc.map(personFull).join(", "),
        bcc: m.bcc.map(personFull).join(", "),
        subject: m.subject,
        text: m.text ?? "",
        from: m.from[0]?.address,
        draftUid: m.uid,
      };
      compose.open(d);
    },
    [compose],
  );

  // Keyboard: j/k move, e archive, # delete, b snooze, r reply, a reply
  // all, f forward, c compose, / search, u back to the list.
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const t = e.target as HTMLElement | null;
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (
        t &&
        (t.isContentEditable ||
          ["INPUT", "TEXTAREA", "SELECT"].includes(t.tagName))
      )
        return;
      if (document.querySelector("[role=dialog]")) return;
      const i = items.findIndex((m) => m.uid === uid);
      const m = message.data;
      switch (e.key) {
        case "j":
          if (items.length) goTo(items[Math.min(i + 1, items.length - 1)].uid);
          break;
        case "k":
          if (items.length) goTo(items[Math.max(i - 1, 0)].uid);
          break;
        case "e":
          if (uid !== null && archive && folderId !== archive.id)
            move.mutate({ uids: [uid], to: archive.id, label: "Archive" });
          break;
        case "#":
        case "Delete":
          if (uid !== null) remove.mutate([uid]);
          break;
        case "b":
          if (!folder || folder.owner || folder.role === "drafts") return;
          if (uid !== null && m) setSnoozeMenu("reader");
          else if (selected.size > 0) setSnoozeMenu("selection");
          else return;
          break;
        case "r":
          if (m) reply(m, false);
          break;
        case "a":
          if (m) reply(m, true);
          break;
        case "f":
          if (m) forward(m);
          break;
        case "c":
          compose.open();
          break;
        case "/":
          searchRef.current?.focus();
          break;
        case "u":
        case "Escape":
          if (uid !== null) goTo(null);
          break;
        default:
          return;
      }
      e.preventDefault();
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    items,
    uid,
    folder,
    selected,
    message.data,
    archive,
    folderId,
    goTo,
    move,
    remove,
    reply,
    forward,
    compose,
  ]);

  if (folders.isLoading || !folder) {
    return (
      <div className="space-y-3 p-6">
        <Skeleton className="h-6 w-40" />
        <Skeleton className="h-16 w-full" />
        <Skeleton className="h-16 w-full" />
      </div>
    );
  }

  const selecting = selected.size > 0;
  const selectedUids = [...selected];
  const otherFolders = (folders.data ?? []).filter(
    (f) => f.id !== folder.id && may(f, "i"),
  );
  // In a folder someone shares, moving and deleting need their leave.
  const canRemove = may(folder, "t") && may(folder, "e");
  const canMarkRead = may(folder, "s");
  // Only one's own mail is snoozed; drafts wait in Drafts anyway.
  const canSnooze = !folder.owner && folder.role !== "drafts";
  const inSnoozed = folder.role === "snoozed";

  const moveMenu = (uids: number[], trigger: React.ReactNode) => (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>{trigger}</DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-48">
        <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
          Move to
        </DropdownMenuLabel>
        {otherFolders.map((f) => (
          <DropdownMenuItem
            key={f.id}
            onSelect={() =>
              move.mutate({ uids, to: f.id, label: folderLabel(f) })
            }
          >
            {folderLabel(f)}
          </DropdownMenuItem>
        ))}
      </DropdownMenuContent>
    </DropdownMenu>
  );

  return (
    <div className="grid h-full min-h-0 lg:grid-cols-[minmax(20rem,26rem)_1fr]">
      {/* The list */}
      <section
        aria-label={`${folderLabel(folder)} messages`}
        className={cn(
          "flex min-h-0 flex-col border-r",
          uid !== null && "hidden lg:flex",
        )}
      >
        <div className="space-y-3 border-b px-4 pt-4 pb-3">
          <div className="flex items-baseline gap-3">
            <div className="min-w-0">
              <h1 className="text-lg font-semibold tracking-tight">
                {folderLabel(folder)}
              </h1>
              {folder.owner && (
                <p className="truncate text-xs text-muted-foreground">
                  Shared by {folder.owner}
                  {may(folder, "w") || may(folder, "t") ? "" : ", read only"}
                </p>
              )}
            </div>
            <span className="ml-auto text-xs text-muted-foreground tabular-nums">
              {folder.unread > 0
                ? `${folder.unread} unread of ${folder.total}`
                : `${folder.total} messages`}
            </span>
            <Button
              size="icon-sm"
              className="self-center lg:hidden"
              aria-label="Write"
              onClick={() => compose.open()}
            >
              <PencilIcon />
            </Button>
          </div>
          <div className="relative">
            <SearchIcon className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-muted-foreground" />
            <Input
              ref={searchRef}
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder={`Search ${folderLabel(folder)}`}
              aria-label="Search messages"
              className="pl-8"
            />
            {search && (
              <button
                type="button"
                aria-label="Clear search"
                onClick={() => setSearch("")}
                className="absolute top-1/2 right-2 -translate-y-1/2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
              >
                <XIcon className="size-4" />
              </button>
            )}
          </div>
          {selecting ? (
            <div className="flex h-8 items-center gap-1">
              <Button
                variant="ghost"
                size="icon-sm"
                aria-label="Clear selection"
                onClick={() => setSelected(new Set())}
              >
                <XIcon />
              </Button>
              <span className="mr-auto text-sm font-medium">
                {selected.size} selected
              </span>
              {canMarkRead && (
                <>
                  <IconButton
                    label="Mark as read"
                    onClick={() =>
                      flags.mutate({ uids: selectedUids, add: ["seen"] })
                    }
                  >
                    <MailOpenIcon />
                  </IconButton>
                  <IconButton
                    label="Mark as unread"
                    onClick={() =>
                      flags.mutate({ uids: selectedUids, remove: ["seen"] })
                    }
                  >
                    <MailIcon />
                  </IconButton>
                </>
              )}
              {canSnooze && (
                <SnoozeMenu
                  open={snoozeMenu === "selection"}
                  onOpenChange={(o) => setSnoozeMenu(o ? "selection" : null)}
                  onSnooze={(until) =>
                    snooze.mutate({ uids: selectedUids, until })
                  }
                  trigger={
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={inSnoozed ? "Snooze until another time" : "Snooze"}
                      title="Snooze (b)"
                    >
                      <AlarmClockIcon />
                    </Button>
                  }
                />
              )}
              {inSnoozed && (
                <IconButton
                  label="Unsnooze"
                  onClick={() => unsnooze.mutate(selectedUids)}
                >
                  <AlarmClockOffIcon />
                </IconButton>
              )}
              {canRemove && archive && folder.id !== archive.id && (
                <IconButton
                  label="Archive"
                  onClick={() =>
                    move.mutate({
                      uids: selectedUids,
                      to: archive.id,
                      label: "Archive",
                    })
                  }
                >
                  <ArchiveIcon />
                </IconButton>
              )}
              {canRemove &&
                moveMenu(
                  selectedUids,
                  <Button variant="ghost" size="icon-sm" aria-label="Move to">
                    <FolderInputIcon />
                  </Button>,
                )}
              {canRemove && (
                <IconButton
                  label={
                    folder.role === "trash" || folder.owner
                      ? "Delete for good"
                      : "Delete"
                  }
                  onClick={() => remove.mutate(selectedUids)}
                >
                  <Trash2Icon />
                </IconButton>
              )}
            </div>
          ) : (
            <div
              className="flex h-8 items-center gap-1"
              role="tablist"
              aria-label="Show"
            >
              {(["all", "unread", "flagged"] as const).map((f) => (
                <button
                  key={f}
                  type="button"
                  role="tab"
                  aria-selected={filter === f}
                  onClick={() => setFilter(f)}
                  className={cn(
                    "rounded-md px-2.5 py-1 text-sm text-muted-foreground transition-colors hover:text-foreground",
                    filter === f && "bg-secondary font-medium text-foreground",
                  )}
                >
                  {f === "all" ? "All" : f === "unread" ? "Unread" : "Flagged"}
                </button>
              ))}
            </div>
          )}
        </div>
        <div className="min-h-0 flex-1 overflow-y-auto">
          {list.isLoading ? (
            <div className="space-y-px">
              {Array.from({ length: 6 }, (_, i) => (
                <div key={i} className="space-y-2 px-4 py-3">
                  <Skeleton className="h-4 w-1/3" />
                  <Skeleton className="h-4 w-4/5" />
                </div>
              ))}
            </div>
          ) : items.length === 0 ? (
            <div className="px-6 py-16 text-center">
              <p className="text-sm font-medium">
                {query
                  ? "Nothing matches"
                  : filter === "unread"
                    ? "All read"
                    : filter === "flagged"
                      ? "Nothing flagged"
                      : "No messages here"}
              </p>
              <p className="mt-1 text-sm text-muted-foreground">
                {query
                  ? "Try other words, or search another folder."
                  : inSnoozed
                    ? "Snooze a message to put it away until later."
                    : "New mail shows up here on its own."}
              </p>
            </div>
          ) : (
            <ul>
              {items.map((m) => (
                <MessageRow
                  key={m.uid}
                  m={m}
                  sentFolder={
                    folder.role === "sent" || folder.role === "drafts"
                  }
                  active={m.uid === uid}
                  checked={selected.has(m.uid)}
                  selecting={selecting}
                  onOpen={() => goTo(m.uid)}
                  onCheck={(on) =>
                    setSelected((s) => {
                      const n = new Set(s);
                      if (on) n.add(m.uid);
                      else n.delete(m.uid);
                      return n;
                    })
                  }
                  onFlag={() =>
                    flags.mutate({
                      uids: [m.uid],
                      ...(m.flagged
                        ? { remove: ["flagged"] }
                        : { add: ["flagged"] }),
                    })
                  }
                />
              ))}
            </ul>
          )}
          {list.data && items.length < list.data.total && (
            <div className="p-4">
              <Button
                variant="outline"
                className="w-full"
                disabled={list.isFetching}
                onClick={() => setLimit((l) => l + PAGE)}
              >
                {list.isFetching
                  ? "Loading"
                  : `Show more (${list.data.total - items.length} left)`}
              </Button>
            </div>
          )}
        </div>
      </section>

      {/* The open message */}
      <section
        aria-label="Message"
        className={cn("min-h-0 min-w-0", uid === null && "hidden lg:block")}
      >
        {uid === null ? (
          <div className="grid h-full place-items-center p-8 text-center">
            <div className="max-w-xs space-y-1">
              <p className="text-sm font-medium">No message open</p>
              <p className="text-sm text-muted-foreground">
                Pick one from the list. Keys: <Kbd>j</Kbd> <Kbd>k</Kbd> to move,{" "}
                <Kbd>r</Kbd> to reply, <Kbd>e</Kbd> to archive, <Kbd>b</Kbd> to
                snooze, <Kbd>c</Kbd> to write.
              </p>
            </div>
          </div>
        ) : message.isLoading ? (
          <div className="space-y-4 p-6">
            <Skeleton className="h-7 w-2/3" />
            <Skeleton className="h-10 w-1/2" />
            <Skeleton className="h-64 w-full" />
          </div>
        ) : message.isError ? (
          <div className="grid h-full place-items-center p-8 text-center">
            <div className="space-y-2">
              <p className="text-sm font-medium">
                This message couldn't be opened
              </p>
              <p className="text-sm text-muted-foreground">
                {message.error.message}
              </p>
              <Button variant="outline" size="sm" onClick={() => goTo(null)}>
                Back to the list
              </Button>
            </div>
          </div>
        ) : message.data ? (
          <Reader
            m={message.data}
            folder={folder}
            onBack={() => goTo(null)}
            onReply={(all) => reply(message.data!, all)}
            onForward={() => forward(message.data!)}
            onEdit={() => editDraft(message.data!)}
            onArchive={
              canRemove && archive && folder.id !== archive.id
                ? () =>
                    move.mutate({
                      uids: [uid],
                      to: archive.id,
                      label: "Archive",
                    })
                : undefined
            }
            onJunk={
              canRemove && junk && folder.id !== junk.id
                ? () => move.mutate({ uids: [uid], to: junk.id, label: "Junk" })
                : undefined
            }
            onDelete={() => remove.mutate([uid])}
            snoozedUntil={
              items.find((i) => i.uid === uid)?.snoozed_until ?? null
            }
            snoozeMenu={
              canSnooze ? (
                <SnoozeMenu
                  open={snoozeMenu === "reader"}
                  onOpenChange={(o) => setSnoozeMenu(o ? "reader" : null)}
                  onSnooze={(until) => snooze.mutate({ uids: [uid], until })}
                  trigger={
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={inSnoozed ? "Snooze until another time" : "Snooze"}
                      title="Snooze (b)"
                    >
                      <AlarmClockIcon />
                    </Button>
                  }
                />
              ) : null
            }
            onUnsnooze={inSnoozed ? () => unsnooze.mutate([uid]) : undefined}
            aiTools={
              ai.data?.enabled && !message.data.draft ? (
                <AiTools
                  key={`${message.data.mailbox_id}-${message.data.uid}`}
                  m={message.data}
                  onDraft={(text) => reply(message.data!, false, text)}
                />
              ) : null
            }
            onFlag={() =>
              flags.mutate({
                uids: [uid],
                ...(message.data!.flagged
                  ? { remove: ["flagged"] }
                  : { add: ["flagged"] }),
              })
            }
            onUnread={() => {
              flags.mutate({ uids: [uid], remove: ["seen"] });
              goTo(null);
            }}
            moveMenu={moveMenu(
              [uid],
              <Button variant="ghost" size="icon-sm" aria-label="Move to">
                <FolderInputIcon />
              </Button>,
            )}
          />
        ) : null}
      </section>
    </div>
  );
}

function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="rounded border bg-muted px-1 font-mono text-[0.7rem] text-foreground">
      {children}
    </kbd>
  );
}

function MessageRow({
  m,
  sentFolder,
  active,
  checked,
  selecting,
  onOpen,
  onCheck,
  onFlag,
}: {
  m: ListItem;
  sentFolder: boolean;
  active: boolean;
  checked: boolean;
  selecting: boolean;
  onOpen: () => void;
  onCheck: (on: boolean) => void;
  onFlag: () => void;
}) {
  const who = sentFolder
    ? m.recipients || "(no recipients)"
    : personLabel(m.from) || "(unknown sender)";
  return (
    <li
      className={cn(
        "group relative border-b border-border/70 transition-colors hover:bg-accent/50",
        active && "bg-accent hover:bg-accent",
        checked && "bg-primary/[0.06]",
      )}
    >
      <div className="flex gap-3 px-4 py-3">
        <div className="relative mt-0.5 size-9 shrink-0">
          <Avatar
            person={sentFolder ? undefined : m.from}
            className={cn(
              (selecting || checked) && "invisible",
              "group-hover:invisible",
            )}
          />
          <input
            type="checkbox"
            checked={checked}
            onChange={(e) => onCheck(e.target.checked)}
            aria-label={`Select message from ${who}`}
            className={cn(
              "absolute inset-0 m-auto size-4 cursor-pointer accent-primary opacity-0 group-hover:opacity-100 focus-visible:opacity-100",
              (selecting || checked) && "opacity-100",
            )}
          />
        </div>
        <button
          type="button"
          onClick={onOpen}
          className="min-w-0 flex-1 text-left outline-none after:absolute after:inset-0 after:left-14 focus-visible:after:ring-2 focus-visible:after:ring-ring/50 focus-visible:after:ring-inset"
        >
          <div className="flex items-baseline gap-2">
            {!m.seen && (
              <span
                className="size-2 shrink-0 translate-y-[-1px] self-center rounded-full bg-primary"
                aria-label="Unread"
              />
            )}
            <span
              className={cn(
                "min-w-0 flex-1 truncate text-sm",
                !m.seen ? "font-semibold" : "font-medium text-foreground/90",
              )}
            >
              {m.draft && <span className="mr-1 text-destructive">Draft</span>}
              {who}
            </span>
            {m.snoozed_until ? (
              <time
                className="flex shrink-0 items-center gap-1 text-xs text-primary tabular-nums"
                dateTime={new Date(m.snoozed_until * 1000).toISOString()}
              >
                <AlarmClockIcon className="size-3" aria-hidden />
                until {snoozeTime(m.snoozed_until)}
              </time>
            ) : (
              <time className="shrink-0 text-xs text-muted-foreground tabular-nums">
                {listDate(m.date)}
              </time>
            )}
          </div>
          <div className="mt-0.5 flex items-center gap-1.5">
            <span
              className={cn(
                "min-w-0 flex-1 truncate text-sm",
                !m.seen ? "font-medium" : "text-foreground/85",
              )}
            >
              {m.subject || "(no subject)"}
            </span>
            {m.answered && (
              <ReplyIcon
                className="size-3.5 shrink-0 text-muted-foreground"
                aria-label="Answered"
              />
            )}
            {m.attachments > 0 && (
              <PaperclipIcon
                className="size-3.5 shrink-0 text-muted-foreground"
                aria-label="Has attachments"
              />
            )}
          </div>
          <p className="mt-0.5 line-clamp-1 text-[0.8125rem] text-muted-foreground">
            {m.preview || " "}
          </p>
        </button>
        <button
          type="button"
          onClick={onFlag}
          aria-label={m.flagged ? "Remove flag" : "Flag"}
          aria-pressed={m.flagged}
          className={cn(
            "relative z-10 self-end rounded-sm p-0.5 text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100 hover:text-foreground focus-visible:opacity-100",
            m.flagged && "text-primary opacity-100 hover:text-primary",
          )}
        >
          <FlagIcon className={cn("size-3.5", m.flagged && "fill-current")} />
        </button>
      </div>
    </li>
  );
}

function PeopleLine({ label, people }: { label: string; people: Person[] }) {
  if (!people.length) return null;
  return (
    <p className="truncate text-xs text-muted-foreground">
      <span className="mr-1">{label}</span>
      {people.map((p, i) => (
        <span
          key={`${p.address}-${i}`}
          title={p.address}
          className="text-foreground/80"
        >
          {i > 0 && ", "}
          {personLabel(p)}
        </span>
      ))}
    </p>
  );
}

function Reader({
  m,
  folder,
  onBack,
  onReply,
  onForward,
  onEdit,
  onArchive,
  onJunk,
  onDelete,
  onFlag,
  onUnread,
  moveMenu,
  snoozeMenu,
  snoozedUntil,
  onUnsnooze,
  aiTools,
}: {
  m: FullMessage;
  folder: Folder;
  onBack: () => void;
  onReply: (all: boolean) => void;
  onForward: () => void;
  onEdit: () => void;
  onArchive?: () => void;
  onJunk?: () => void;
  onDelete: () => void;
  onFlag: () => void;
  onUnread: () => void;
  moveMenu: React.ReactNode;
  snoozeMenu: React.ReactNode;
  snoozedUntil: number | null;
  onUnsnooze?: () => void;
  aiTools: React.ReactNode;
}) {
  const from = m.from[0];
  const many = m.to.length + m.cc.length > 1;
  return (
    <article className="flex h-full min-h-0 flex-col">
      <div className="flex h-12 shrink-0 items-center gap-0.5 border-b px-3">
        <Button
          variant="ghost"
          size="icon-sm"
          className="lg:hidden"
          aria-label="Back to the list"
          onClick={onBack}
        >
          <ArrowLeftIcon />
        </Button>
        {m.draft ? (
          <Button size="sm" onClick={onEdit}>
            <PencilIcon />
            Edit draft
          </Button>
        ) : (
          <>
            <IconButton label="Reply (r)" onClick={() => onReply(false)}>
              <ReplyIcon />
            </IconButton>
            {many && (
              <IconButton label="Reply all (a)" onClick={() => onReply(true)}>
                <ReplyAllIcon />
              </IconButton>
            )}
            <IconButton label="Forward (f)" onClick={onForward}>
              <ForwardIcon />
            </IconButton>
          </>
        )}
        <span className="mx-1.5 h-5 w-px bg-border" aria-hidden />
        {onArchive && (
          <IconButton label="Archive (e)" onClick={onArchive}>
            <ArchiveIcon />
          </IconButton>
        )}
        {snoozeMenu}
        {may(folder, "t") && may(folder, "e") && moveMenu}
        {onJunk && (
          <IconButton label="Junk" onClick={onJunk}>
            <ShieldAlertIcon />
          </IconButton>
        )}
        {may(folder, "t") && may(folder, "e") && (
          <IconButton
            label={
              folder.role === "trash" || folder.owner
                ? "Delete for good"
                : "Delete (#)"
            }
            onClick={onDelete}
          >
            <Trash2Icon />
          </IconButton>
        )}
        <div className="ml-auto flex items-center gap-0.5">
          <IconButton
            label={m.flagged ? "Remove flag" : "Flag"}
            onClick={onFlag}
            pressed={m.flagged}
          >
            <FlagIcon
              className={cn(m.flagged && "fill-current text-primary")}
            />
          </IconButton>
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <Button variant="ghost" size="icon-sm" aria-label="More">
                <EllipsisIcon />
              </Button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="end" className="w-52">
              <DropdownMenuItem onSelect={onUnread}>
                <MailIcon />
                Mark as unread
              </DropdownMenuItem>
              <DropdownMenuSeparator />
              <DropdownMenuItem asChild>
                <a href={rawUrl(m)} download>
                  <DownloadIcon />
                  Download original
                </a>
              </DropdownMenuItem>
            </DropdownMenuContent>
          </DropdownMenu>
        </div>
      </div>
      <div className="min-h-0 flex-1 overflow-y-auto">
        <div className="mx-auto max-w-3xl px-5 py-6 sm:px-8">
          <h2 className="text-xl leading-snug font-semibold tracking-tight text-balance">
            {m.subject || "(no subject)"}
          </h2>
          <div className="mt-5 flex items-start gap-3">
            <Avatar person={from} />
            <div className="min-w-0 flex-1 space-y-0.5">
              <div className="flex flex-wrap items-baseline gap-x-2">
                <span className="text-sm font-semibold">
                  {personLabel(from) || "(unknown sender)"}
                </span>
                {from?.name && (
                  <span className="truncate text-xs text-muted-foreground">
                    {from.address}
                  </span>
                )}
              </div>
              <PeopleLine label="to" people={m.to} />
              <PeopleLine label="cc" people={m.cc} />
            </div>
            <time
              className="shrink-0 text-xs text-muted-foreground"
              dateTime={new Date(m.date * 1000).toISOString()}
            >
              {dateTime(m.date)}
            </time>
          </div>
          {aiTools}
          {(snoozedUntil || onUnsnooze) && (
            <div className="mt-5 flex items-center gap-2 rounded-md bg-primary/[0.06] px-3 py-2 text-sm">
              <AlarmClockIcon className="size-4 shrink-0 text-primary" />
              <span className="flex-1">
                {snoozedUntil
                  ? `Snoozed until ${dateTime(snoozedUntil)}. It comes back unread, at the top.`
                  : "Not snoozed: it stays here until you move it."}
              </span>
              {onUnsnooze && snoozedUntil && (
                <Button variant="outline" size="sm" onClick={onUnsnooze}>
                  <AlarmClockOffIcon />
                  Unsnooze
                </Button>
              )}
            </div>
          )}
          {m.openpgp && (
            <p className="mt-5 flex items-center gap-2 rounded-md bg-muted px-3 py-2 text-xs text-muted-foreground">
              <LockIcon className="size-3.5 shrink-0" />
              {m.openpgp === "encrypted"
                ? "This message is encrypted; open it in a mail app with your private key."
                : "This message is signed with OpenPGP; a mail app with OpenPGP can check the signature."}
            </p>
          )}
          {m.blocked_images > 0 && (
            <p className="mt-5 flex items-center gap-2 rounded-md bg-muted px-3 py-2 text-xs text-muted-foreground">
              <ImageOffIcon className="size-3.5 shrink-0" />
              {m.blocked_images === 1
                ? "1 picture"
                : `${m.blocked_images} pictures`}{" "}
              from other servers stayed hidden, so the sender can't tell you
              opened this.
            </p>
          )}
          <div className="mt-5">
            {m.html ? (
              <HtmlBody html={m.html} />
            ) : (
              <TextBody text={m.text ?? ""} />
            )}
          </div>
          {m.attachments.length > 0 && (
            <div className="mt-6 border-t pt-4">
              <p className="mb-2 text-xs font-medium text-muted-foreground">
                {m.attachments.length === 1
                  ? "1 attachment"
                  : `${m.attachments.length} attachments`}
              </p>
              <ul className="flex flex-wrap gap-2">
                {m.attachments.map((a) => (
                  <li key={a.index}>
                    <a
                      href={attachmentUrl(m, a)}
                      download={a.name}
                      className="flex max-w-64 items-center gap-2 rounded-md border bg-card px-3 py-2 text-sm transition-colors hover:bg-accent"
                    >
                      <PaperclipIcon className="size-4 shrink-0 text-muted-foreground" />
                      <span className="min-w-0 flex-1 truncate">{a.name}</span>
                      <span className="shrink-0 text-xs text-muted-foreground">
                        {bytes(a.size)}
                      </span>
                    </a>
                  </li>
                ))}
              </ul>
            </div>
          )}
          {!m.draft && (
            <div className="mt-8 flex flex-wrap gap-2">
              <Button variant="outline" onClick={() => onReply(false)}>
                <ReplyIcon />
                Reply
              </Button>
              {many && (
                <Button variant="outline" onClick={() => onReply(true)}>
                  <ReplyAllIcon />
                  Reply all
                </Button>
              )}
              <Button variant="outline" onClick={onForward}>
                <ForwardIcon />
                Forward
              </Button>
            </div>
          )}
        </div>
      </div>
    </article>
  );
}
