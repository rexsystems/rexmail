import { keepPreviousData, useInfiniteQuery } from "@tanstack/react-query";
import { RefreshCwIcon } from "lucide-react";
import { type ReactNode, useEffect, useState } from "react";
import { useSearchParams } from "react-router";

import { Empty, Mono, PageHeader } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { dateTime } from "@/lib/format";
import { cn } from "@/lib/utils";

interface Delivery {
  id: number;
  at: number;
  direction: "in" | "out" | "local";
  status: "delivered" | "deferred" | "rejected" | "held";
  sender: string;
  recipient: string;
  server: string;
  detail: string;
}

interface SignIn {
  id: number;
  at: number;
  ok: boolean;
  address: string;
  protocol: string;
  detail: string;
  ip: string;
}

interface LogPage<T> {
  entries: T[];
  next: number | null;
  keep_days: number;
}

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

const periods: Record<string, number> = { hour: 3600, day: 86400, week: 7 * 86400 };

const protocols: Record<string, string> = {
  web: "Web panel",
  sso: "Single sign-on",
  imap: "IMAP",
  smtp: "SMTP",
  jmap: "JMAP",
  dav: "Calendars and contacts",
  sieve: "ManageSieve",
};

/** The filters live in the address, so a search can be bookmarked. */
function useFilters() {
  const [params, setParams] = useSearchParams();
  const set = (key: string, value: string) =>
    setParams(
      (old) => {
        const next = new URLSearchParams(old);
        if (value) next.set(key, value);
        else next.delete(key);
        return next;
      },
      { replace: true },
    );
  return { get: (key: string) => params.get(key) ?? "", set };
}

type Filters = ReturnType<typeof useFilters>;

/** One log, newest first, loaded a page at a time. */
function useLog<T>(path: string, filters: Filters, keys: string[]) {
  const asked = Object.fromEntries(["q", "period", ...keys].map((k) => [k, filters.get(k)]));
  return useInfiniteQuery({
    queryKey: ["logs", path, asked],
    queryFn: ({ pageParam }) => {
      const query = new URLSearchParams();
      for (const k of ["q", ...keys]) if (asked[k]) query.set(k, asked[k]);
      const seconds = periods[asked.period];
      if (seconds) query.set("since", String(Math.floor(Date.now() / 1000) - seconds));
      if (pageParam) query.set("before", String(pageParam));
      return api.get<LogPage<T>>(`/logs/${path}?${query}`);
    },
    initialPageParam: 0,
    getNextPageParam: (last) => last.next,
    placeholderData: keepPreviousData,
  });
}

function Choice({ filters, name, label, options }: { filters: Filters; name: string; label: string; options: Record<string, string> }) {
  return (
    <select aria-label={label} className={selectClass} value={filters.get(name)} onChange={(e) => filters.set(name, e.target.value)}>
      {Object.entries(options).map(([value, text]) => (
        <option key={value} value={value}>
          {text}
        </option>
      ))}
    </select>
  );
}

function Search({ filters, placeholder }: { filters: Filters; placeholder: string }) {
  const q = filters.get("q");
  const [text, setText] = useState(q);
  useEffect(() => setText(q), [q]);
  // Asks the server once the typing pauses.
  useEffect(() => {
    if (text.trim() === q) return;
    const wait = setTimeout(() => filters.set("q", text.trim()), 300);
    return () => clearTimeout(wait);
  });
  return <Input type="search" aria-label="Search" className="min-w-56 flex-1" maxLength={200} placeholder={placeholder} value={text} onChange={(e) => setText(e.target.value)} />;
}

/** The filters above a log, the table and the button for older entries. */
function LogView<T extends { id: number }>({ log, filters, search, choices, head, row, none }: {
  log: ReturnType<typeof useLog<T>>;
  filters: Filters;
  search: string;
  choices: ReactNode;
  head: string[];
  row: (entry: T) => ReactNode;
  none: string;
}) {
  const entries = log.data?.pages.flatMap((p) => p.entries) ?? [];
  const days = log.data?.pages[0]?.keep_days;
  const filtered = ["q", "period", "status", "direction", "result", "protocol"].some((k) => filters.get(k));
  return (
    <>
      <div className="mt-2 mb-4 flex flex-wrap items-center gap-2">
        <Search filters={filters} placeholder={search} />
        {choices}
        <Choice filters={filters} name="period" label="Period" options={{ "": "Any time", hour: "Last hour", day: "Last 24 hours", week: "Last 7 days" }} />
        <Button variant="ghost" size="icon" aria-label="Refresh" title="Refresh" disabled={log.isFetching} onClick={() => log.refetch()}>
          <RefreshCwIcon />
        </Button>
      </div>
      {log.isLoading ? (
        <Skeleton className="h-80 w-full" />
      ) : log.isError ? (
        <Empty title="The log can't be read">{log.error.message}</Empty>
      ) : entries.length === 0 ? (
        <Empty title={filtered ? "Nothing matches" : none} />
      ) : (
        <div className={cn("overflow-hidden rounded-lg border bg-card transition-opacity", log.isPlaceholderData && "opacity-60")}>
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                {head.map((h) => (
                  <TableHead key={h}>{h}</TableHead>
                ))}
              </TableRow>
            </TableHeader>
            <TableBody>{entries.map(row)}</TableBody>
          </Table>
        </div>
      )}
      <div className="mt-3 flex items-center justify-between gap-4 text-xs text-muted-foreground">
        <span>{days === undefined ? "" : days > 0 ? `Entries are kept for ${days} ${days === 1 ? "day" : "days"}.` : "Entries are kept for good."}</span>
        {log.hasNextPage && (
          <Button variant="outline" size="sm" disabled={log.isFetchingNextPage} onClick={() => log.fetchNextPage()}>
            Show older
          </Button>
        )}
      </div>
    </>
  );
}

function DeliveryBadge({ d }: { d: Delivery }) {
  if (d.status === "delivered") return <Badge variant="success">{{ in: "Received", out: "Sent", local: "Delivered" }[d.direction]}</Badge>;
  if (d.status === "deferred") return <Badge variant="warning">Deferred</Badge>;
  if (d.status === "held") return <Badge variant="secondary">Quarantined</Badge>;
  return <Badge variant="destructive">Rejected</Badge>;
}

function Deliveries({ filters }: { filters: Filters }) {
  const log = useLog<Delivery>("deliveries", filters, ["status", "direction"]);
  return (
    <LogView
      log={log}
      filters={filters}
      search="Address, server or reply"
      none="No mail yet"
      head={["When", "Result", "From", "To", "Details"]}
      choices={
        <>
          <Choice
            filters={filters}
            name="status"
            label="Result"
            options={{ "": "Any result", delivered: "Delivered", deferred: "Deferred", rejected: "Rejected", held: "Quarantined" }}
          />
          <Choice filters={filters} name="direction" label="Direction" options={{ "": "All mail", in: "Incoming", out: "Outgoing", local: "Between accounts here" }} />
        </>
      }
      row={(d) => (
        <TableRow key={d.id}>
          <TableCell className="align-top text-muted-foreground tabular-nums">{dateTime(d.at)}</TableCell>
          <TableCell className="align-top">
            <DeliveryBadge d={d} />
          </TableCell>
          <TableCell className="max-w-52 truncate align-top" title={d.sender}>
            {d.sender || <span className="text-muted-foreground">Automatic mail</span>}
          </TableCell>
          <TableCell className="max-w-52 truncate align-top" title={d.recipient}>
            {d.recipient}
          </TableCell>
          <TableCell className="min-w-64 align-top break-words whitespace-normal text-muted-foreground">
            {d.detail}
            {d.server && <Mono className="block">{d.server}</Mono>}
          </TableCell>
        </TableRow>
      )}
    />
  );
}

function SignIns({ filters }: { filters: Filters }) {
  const log = useLog<SignIn>("logins", filters, ["result", "protocol"]);
  return (
    <LogView
      log={log}
      filters={filters}
      search="Address, IP address or reason"
      none="No sign-ins yet"
      head={["When", "Result", "Who", "With", "Details", "From"]}
      choices={
        <>
          <Choice filters={filters} name="result" label="Result" options={{ "": "Any result", ok: "Signed in", failed: "Failed" }} />
          <Choice filters={filters} name="protocol" label="Signed in with" options={{ "": "Everywhere", ...protocols }} />
        </>
      }
      row={(s) => (
        <TableRow key={s.id}>
          <TableCell className="text-muted-foreground tabular-nums">{dateTime(s.at)}</TableCell>
          <TableCell>{s.ok ? <Badge variant="success">Signed in</Badge> : <Badge variant="destructive">Failed</Badge>}</TableCell>
          <TableCell className="max-w-60 truncate" title={s.address}>
            {s.address || <span className="text-muted-foreground">Not an address</span>}
          </TableCell>
          <TableCell>{protocols[s.protocol] ?? s.protocol}</TableCell>
          <TableCell className="min-w-40 whitespace-normal text-muted-foreground">{s.detail}</TableCell>
          <TableCell>
            <Mono className="text-muted-foreground">{s.ip}</Mono>
          </TableCell>
        </TableRow>
      )}
    />
  );
}

export function LogsPage() {
  const [params, setParams] = useSearchParams();
  const filters = useFilters();
  const tab = params.get("log") === "sign-ins" ? "sign-ins" : "deliveries";
  return (
    <>
      <PageHeader title="Logs" description="What became of every message, and who signed in or tried to. Changes to settings are under Activity." />
      {/* Another log has other filters, so switching starts afresh. */}
      <Tabs value={tab} onValueChange={(t) => setParams(t === "sign-ins" ? { log: t } : {}, { replace: true })}>
        <TabsList>
          <TabsTrigger value="deliveries">Deliveries</TabsTrigger>
          <TabsTrigger value="sign-ins">Sign-ins</TabsTrigger>
        </TabsList>
        <TabsContent value="deliveries">
          <Deliveries filters={filters} />
        </TabsContent>
        <TabsContent value="sign-ins">
          <SignIns filters={filters} />
        </TabsContent>
      </Tabs>
    </>
  );
}
