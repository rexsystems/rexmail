import { keepPreviousData, useQuery } from "@tanstack/react-query";
import {
  AtSignIcon,
  BookTextIcon,
  CalendarDaysIcon,
  CornerDownLeftIcon,
  FolderIcon,
  GlobeIcon,
  MailIcon,
  PaperclipIcon,
  ScrollTextIcon,
  SearchIcon,
  SettingsIcon,
  UserIcon,
  UserRoundIcon,
} from "lucide-react";
import { Dialog } from "radix-ui";
import { createContext, type ReactNode, use, useEffect, useMemo, useRef, useState } from "react";
import { useNavigate } from "react-router";

import { useCompose } from "@/components/mail/compose";
import { api, type Me } from "@/lib/api";
import { date, dateTime } from "@/lib/format";
import { folderLabel, listDate, personLabel, type Person, type Role, useFolders } from "@/lib/mail";
import { cn } from "@/lib/utils";

export interface FoundMessage {
  mailbox_id: number;
  folder: string;
  role: Role | null;
  owner: string | null;
  uid: number;
  subject: string;
  from: Person;
  recipients: string;
  date: number;
  preview: string;
  attachments: number;
  seen: boolean;
  flagged: boolean;
}

export interface Found {
  messages: FoundMessage[];
  messages_total: number;
  contacts: { name: string; organization: string; emails: string[]; phones: string[]; collection: string }[];
  events: { title: string; location: string; starts: number | null; all_day: boolean; repeats: boolean; task: boolean; collection: string }[];
  accounts: { id: number; address: string; display_name: string; disabled: boolean }[];
  domains: string[];
  aliases: { address: string; target: string }[];
}

/** Asks the server once the typing pauses. */
export function useFound(text: string, limit?: number) {
  const [q, setQ] = useState(text.trim());
  useEffect(() => {
    const t = setTimeout(() => setQ(text.trim()), 200);
    return () => clearTimeout(t);
  }, [text]);
  const found = useQuery({
    queryKey: ["search", q, limit],
    enabled: q.length > 1,
    queryFn: () => {
      const p = new URLSearchParams({ q });
      if (limit) p.set("limit", String(limit));
      return api.get<Found>(`/search?${p}`);
    },
    placeholderData: keepPreviousData,
    staleTime: 10_000,
  });
  return { ...found, waiting: q !== text.trim() || found.isFetching };
}

type Who = "admin" | "manager" | "all";

/** Pages and settings, with the other words people may look for. */
const places: { to: string; label: string; words: string; who: Who }[] = [
  { to: "/", label: "Overview", words: "home dashboard status certificate queue uptime version", who: "admin" },
  { to: "/domains", label: "Domains", words: "dns records dkim spf dmarc mx add domain bimi brand logo vmc", who: "manager" },
  { to: "/dmarc", label: "DMARC reports", words: "dmarc rua aggregate reports dkim spf alignment spoofing sources", who: "manager" },
  { to: "/accounts", label: "Accounts", words: "users people mailboxes reset password new account admin role two-step quota", who: "manager" },
  { to: "/aliases", label: "Aliases", words: "extra address forward", who: "manager" },
  { to: "/addresses", label: "Address rules", words: "catch-all catchall plus tagged footer signature send as bcc recipient map alias domain", who: "manager" },
  { to: "/resources", label: "Rooms and equipment", words: "resource booking meeting", who: "manager" },
  { to: "/limits", label: "Quotas and limits", words: "storage sending rate per hour per day", who: "manager" },
  { to: "/relays", label: "Relay hosts", words: "smarthost outgoing smtp", who: "admin" },
  { to: "/forwarding", label: "Forwarding hosts", words: "forwarders trusted servers", who: "admin" },
  { to: "/tls", label: "TLS between servers", words: "encryption mta-sts dane policy", who: "admin" },
  { to: "/spam/server", label: "Spam and quarantine", words: "server block allow list bayes held", who: "admin" },
  { to: "/backups", label: "Backups", words: "restore archive s3 schedule passphrase export", who: "admin" },
  { to: "/logs", label: "Logs", words: "delivery deliveries sent received rejected", who: "admin" },
  { to: "/logs?log=sign-ins", label: "Sign-in log", words: "logins failed attempts ip blocked", who: "admin" },
  { to: "/audit", label: "Activity", words: "audit changes history", who: "admin" },
  { to: "/security", label: "Sign-in and security", words: "password two-step 2fa totp authenticator passkey app password name tls profile iphone", who: "all" },
  { to: "/api-keys", label: "API keys", words: "token script bearer send", who: "all" },
  { to: "/api-docs", label: "API documentation", words: "docs reference endpoints openapi swagger curl developer", who: "all" },
  { to: "/calendars", label: "Calendars and contacts", words: "caldav carddav address book events share", who: "all" },
  { to: "/import", label: "Import mail", words: "imap sync migrate move gmail", who: "all" },
  { to: "/temporary-addresses", label: "Temporary addresses", words: "disposable throwaway alias", who: "all" },
  { to: "/mailing-lists", label: "Mailing lists", words: "newsletter announce list subscribers campaign bulk", who: "all" },
  { to: "/encryption-keys", label: "Encryption keys", words: "openpgp pgp gpg gnupg public key wkd autocrypt encrypt", who: "all" },
  { to: "/ai", label: "AI help", words: "claude anthropic summarize summary draft reply assistant", who: "all" },
  { to: "/notifications", label: "Notifications", words: "push alert phone desktop browser app install new mail lock screen", who: "all" },
  { to: "/webhooks", label: "Webhooks", words: "webhook http post json automation zapier n8n notify integration delivered bounced deferred bounce events", who: "all" },
  { to: "/filters", label: "Forwarding and filters", words: "sieve rules vacation away out of office auto reply", who: "all" },
  { to: "/scheduled", label: "Scheduled mail", words: "send later delayed", who: "all" },
  { to: "/spam", label: "Spam filter", words: "junk score allow block list", who: "all" },
  { to: "/quarantine", label: "Quarantine", words: "held mail release", who: "all" },
];

/** Every word typed has to start a word of the text. */
function matches(text: string, typed: string[]): boolean {
  const words = text.toLowerCase().split(/[^\p{L}\p{N}@.]+/u);
  return typed.every((t) => words.some((w) => w.startsWith(t)));
}

interface Row {
  id: string;
  group: string;
  icon: typeof MailIcon;
  title: ReactNode;
  detail?: ReactNode;
  side?: ReactNode;
  go: () => void;
}

const SearchContext = createContext<() => void>(() => {});

/** Opens the search window. */
export function useSearch() {
  return use(SearchContext);
}

export function SearchProvider({ me, children }: { me: Me; children: ReactNode }) {
  const [open, setOpen] = useState(false);
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && !e.altKey && !e.shiftKey && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setOpen((o) => !o);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  const show = useMemo(() => () => setOpen(true), []);
  return (
    <SearchContext value={show}>
      {children}
      <Dialog.Root open={open} onOpenChange={setOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 z-50 bg-foreground/20 data-[state=open]:animate-in data-[state=open]:fade-in-0" />
          <Dialog.Content
            aria-describedby={undefined}
            className="fixed top-[8svh] left-1/2 z-50 flex max-h-[80svh] w-[calc(100%-1.5rem)] max-w-2xl -translate-x-1/2 flex-col overflow-hidden rounded-lg border bg-popover text-popover-foreground shadow-lg data-[state=open]:animate-in data-[state=open]:fade-in-0"
          >
            <Dialog.Title className="sr-only">Search</Dialog.Title>
            <SearchWindow me={me} close={() => setOpen(false)} />
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </SearchContext>
  );
}

function SearchWindow({ me, close }: { me: Me; close: () => void }) {
  const navigate = useNavigate();
  const compose = useCompose();
  const folders = useFolders();
  const [text, setText] = useState("");
  const [picked, setPicked] = useState(0);
  const listRef = useRef<HTMLDivElement>(null);
  const q = text.trim();
  const found = useFound(text);

  const admin = me.role === "admin";
  const manager = admin || me.manages.length > 0;
  const may = (w: Who) => w === "all" || (w === "manager" ? manager : admin);

  const to = (path: string) => () => {
    close();
    navigate(path);
  };
  const typed = q.toLowerCase().split(/\s+/).filter(Boolean);
  const rows: Row[] = [];

  for (const p of places) {
    if (!may(p.who) || (q && !matches(`${p.label} ${p.words}`, typed))) continue;
    rows.push({ id: `page${p.to}`, group: "Pages and settings", icon: p.to === "/api-docs" ? BookTextIcon : SettingsIcon, title: p.label, go: to(p.to) });
  }
  if (q) {
    for (const f of folders.data ?? []) {
      if (!matches(`${folderLabel(f)} ${f.owner ?? ""}`, typed)) continue;
      rows.push({ id: `folder${f.id}`, group: "Folders", icon: FolderIcon, title: folderLabel(f), detail: f.owner, go: to(`/mail/${f.id}`) });
    }
  }
  const r = q.length > 1 ? found.data : undefined;
  if (r) {
    for (const a of r.accounts)
      rows.push({
        id: `account${a.id}`,
        group: "Accounts",
        icon: UserIcon,
        title: a.address,
        detail: a.display_name,
        side: a.disabled ? "Off" : undefined,
        go: to(`/accounts?q=${encodeURIComponent(a.address)}`),
      });
    for (const d of r.domains) rows.push({ id: `domain${d}`, group: "Domains", icon: GlobeIcon, title: d, go: to(`/domains/${encodeURIComponent(d)}`) });
    for (const a of r.aliases)
      rows.push({
        id: `alias${a.address}`,
        group: "Aliases",
        icon: AtSignIcon,
        title: a.address,
        detail: `delivers to ${a.target}`,
        go: to(`/aliases?q=${encodeURIComponent(a.address)}`),
      });
    r.contacts.forEach((c, i) =>
      rows.push({
        id: `contact${i}`,
        group: "Contacts",
        icon: UserRoundIcon,
        title: c.name,
        detail: [c.organization, ...c.emails, ...c.phones].filter(Boolean).join(" · "),
        side: c.emails.length ? "Write" : c.collection,
        go: () => {
          close();
          if (c.emails.length) compose.open({ to: c.emails[0] });
          else navigate("/calendars");
        },
      }),
    );
    r.events.forEach((e, i) =>
      rows.push({
        id: `event${i}`,
        group: "Events and tasks",
        icon: CalendarDaysIcon,
        title: e.title || "(no title)",
        detail: [e.location, e.repeats ? "repeats" : "", e.collection].filter(Boolean).join(" · "),
        side: e.starts === null ? (e.task ? "Task" : undefined) : e.all_day ? date(e.starts) : dateTime(e.starts),
        go: to("/calendars"),
      }),
    );
    for (const m of r.messages)
      rows.push({
        id: `mail${m.mailbox_id}-${m.uid}`,
        group: "Mail",
        icon: MailIcon,
        title: (
          <span className={cn(!m.seen && "font-semibold")}>
            {m.subject || "(no subject)"}
            {m.attachments > 0 && <PaperclipIcon className="ml-1.5 inline size-3 text-muted-foreground" aria-label="Has attachments" />}
          </span>
        ),
        detail: `${personLabel(m.from)} · ${folderLabel({ name: m.folder, role: m.role })}${m.owner ? ` of ${m.owner}` : ""}${m.preview ? ` · ${m.preview}` : ""}`,
        side: listDate(m.date),
        go: to(`/mail/${m.mailbox_id}/${m.uid}`),
      });
    if (r.messages_total > r.messages.length)
      rows.push({
        id: "more",
        group: "Mail",
        icon: SearchIcon,
        title: `Show all ${r.messages_total} messages`,
        go: to(`/search?q=${encodeURIComponent(q)}`),
      });
  }
  if (q && admin) {
    rows.push({
      id: "log",
      group: "Logs",
      icon: ScrollTextIcon,
      title: `Look for “${q}” in the delivery log`,
      go: to(`/logs?q=${encodeURIComponent(q)}`),
    });
  }

  const at = Math.min(picked, Math.max(0, rows.length - 1));
  useEffect(() => setPicked(0), [q]);
  useEffect(() => {
    listRef.current?.querySelector('[aria-selected="true"]')?.scrollIntoView({ block: "nearest" });
  }, [at, q]);

  const onKey = (e: React.KeyboardEvent) => {
    if (e.nativeEvent.isComposing) return;
    if (e.key === "ArrowDown") setPicked(rows.length ? (at + 1) % rows.length : 0);
    else if (e.key === "ArrowUp") setPicked(rows.length ? (at + rows.length - 1) % rows.length : 0);
    else if (e.key === "Enter") rows[at]?.go();
    else return;
    e.preventDefault();
  };

  return (
    <>
      <div className="flex items-center gap-3 border-b px-4">
        <SearchIcon className="size-4 shrink-0 text-muted-foreground" />
        <input
          autoFocus
          value={text}
          onChange={(e) => setText(e.target.value)}
          onKeyDown={onKey}
          maxLength={100}
          placeholder={manager ? "Search mail, contacts, accounts, settings…" : "Search mail, contacts, events, settings…"}
          role="combobox"
          aria-expanded
          aria-controls="search-results"
          aria-activedescendant={rows[at] ? `search-${at}` : undefined}
          aria-label="Search everything"
          className="h-12 min-w-0 flex-1 bg-transparent text-base outline-none placeholder:text-muted-foreground"
        />
      </div>
      <div ref={listRef} id="search-results" role="listbox" aria-label="Results" className="min-h-0 flex-1 overflow-y-auto p-2">
        {rows.map((row, i) => (
          <div key={row.id}>
            {rows[i - 1]?.group !== row.group && <p className="px-2 pt-3 pb-1 text-xs font-medium text-muted-foreground first:pt-1">{row.group}</p>}
            <div
              id={`search-${i}`}
              role="option"
              aria-selected={i === at}
              onMouseMove={() => i !== at && setPicked(i)}
              onClick={row.go}
              className={cn("flex cursor-pointer items-center gap-3 rounded-md px-2 py-2 text-sm", i === at && "bg-accent text-accent-foreground")}
            >
              <row.icon className="size-4 shrink-0 text-muted-foreground" />
              <span className="min-w-0 flex-1">
                <span className="block truncate">{row.title}</span>
                {row.detail && <span className="block truncate text-xs text-muted-foreground">{row.detail}</span>}
              </span>
              {row.side && <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{row.side}</span>}
              {i === at && <CornerDownLeftIcon className="size-3.5 shrink-0 text-muted-foreground" />}
            </div>
          </div>
        ))}
        {found.isError && q.length > 1 && <p className="px-2 py-3 text-sm text-destructive">{found.error.message}</p>}
        {q.length > 1 && !found.waiting && !found.isError && !rows.some((x) => x.id !== "log") && (
          <p className="px-2 py-4 text-sm text-muted-foreground">Nothing found for “{q}”.</p>
        )}
        {q.length > 1 && found.waiting && !r && <p className="px-2 py-3 text-sm text-muted-foreground">Searching…</p>}
      </div>
      <SearchHints onPick={(h) => setText((t) => `${t.trimEnd()}${t.trim() ? " " : ""}${h}`)} />
    </>
  );
}

const hints = ["from:", "to:", "subject:", "has:attachment", "is:unread", "is:flagged", "after:2026-01-31", "before:2026-01-31"];

/** The operators mail search knows, one click away. */
export function SearchHints({ onPick }: { onPick: (hint: string) => void }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5 border-t px-4 py-2 text-xs text-muted-foreground">
      <span>For mail:</span>
      {hints.map((h) => (
        <button
          key={h}
          type="button"
          // Keeps the typing in the search field.
          onMouseDown={(e) => e.preventDefault()}
          onClick={() => onPick(h)}
          className="rounded-sm bg-muted px-1.5 py-0.5 font-mono text-[0.6875rem] hover:text-foreground"
        >
          {h}
        </button>
      ))}
    </div>
  );
}
