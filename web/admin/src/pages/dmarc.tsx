import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronDownIcon, ChevronRightIcon } from "lucide-react";
import { Fragment, useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api } from "@/lib/api";
import { date, dateTime } from "@/lib/format";

interface Source {
  source_ip: string;
  messages: number;
  dkim_fail: number;
  spf_fail: number;
  dmarc_fail: number;
  header_from: string[];
  reporters: string[];
}

interface Summary {
  since: number;
  until: number;
  reports: number;
  messages: number;
  dkim_pass: number;
  spf_pass: number;
  dmarc_pass: number;
  dkim_rate: number | null;
  spf_rate: number | null;
  dmarc_rate: number | null;
  quarantined: number;
  rejected: number;
  sources: Source[];
}

interface Report {
  id: number;
  domain: string;
  policy_domain: string;
  org_name: string;
  email: string;
  report_id: string;
  date_begin: number;
  date_end: number;
  policy: {
    p: string;
    sp: string;
    pct: number | null;
    adkim: string;
    aspf: string;
  };
  messages: number;
  failed: number;
  received_at: number;
}

interface Row {
  source_ip: string;
  count: number;
  disposition: string;
  dkim: string;
  spf: string;
  dmarc: string;
  header_from: string;
  envelope_from: string;
  reasons: string[];
  auth: { method: string; domain: string; detail: string; result: string }[];
}

interface Settings {
  domain: string;
  report_address: string | null;
  rua: string | null;
  authorization_record: { kind: string; name: string; content: string } | null;
  keep_days: number;
}

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

/** A date input's value for a Unix time, in local time. */
function day(unix: number): string {
  const d = new Date(unix * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

/** The start of a date input's day, or of the next day, as Unix time. */
function unix(value: string, endOfDay: boolean): number {
  const d = new Date(`${value}T00:00:00`);
  if (endOfDay) d.setDate(d.getDate() + 1);
  return Math.floor(d.getTime() / 1000);
}

function percent(rate: number | null): string {
  return rate === null ? "–" : `${(rate * 100).toFixed(1)}%`;
}

const count = new Intl.NumberFormat();

function Tile({
  label,
  value,
  detail,
}: {
  label: string;
  value: string;
  detail: string;
}) {
  return (
    <div className="rounded-lg border bg-card px-4 py-3">
      <p className="text-xs text-muted-foreground">{label}</p>
      <p className="mt-1 text-2xl font-semibold tabular-nums">{value}</p>
      <p className="mt-0.5 text-xs text-muted-foreground">{detail}</p>
    </div>
  );
}

/** Whether a source is a problem, said in words and not by color alone. */
function SourceStatus({ s }: { s: Source }) {
  if (s.dmarc_fail > 0) {
    return <Badge variant="destructive">Failing</Badge>;
  }
  if (s.dkim_fail > 0 || s.spf_fail > 0) {
    return <Badge variant="warning">Partly</Badge>;
  }
  return <Badge variant="success">Passing</Badge>;
}

function Result({ value }: { value: string }) {
  return (
    <Badge variant={value === "pass" ? "success" : "destructive"}>
      {value || "none"}
    </Badge>
  );
}

function ReportAddress({ domain }: { domain: string }) {
  const client = useQueryClient();
  const settings = useQuery({
    queryKey: ["dmarc-settings", domain],
    queryFn: () =>
      api.get<Settings>(`/domains/${encodeURIComponent(domain)}/dmarc`),
  });
  const [address, setAddress] = useState<string | null>(null);
  const save = useMutation({
    mutationFn: (value: string) =>
      api.put<Settings>(`/domains/${encodeURIComponent(domain)}/dmarc`, {
        report_address: value.trim() || null,
      }),
    onSuccess: (s) => {
      client.setQueryData(["dmarc-settings", domain], s);
      setAddress(null);
      toast.success(
        s.report_address
          ? `Reports sent to ${s.report_address} will show here`
          : "Reports are no longer collected",
      );
    },
    onError: (e) => toast.error(e.message),
  });
  if (!settings.data) return <Skeleton className="h-24 w-full" />;
  const s = settings.data;
  const value = address ?? s.report_address ?? "";
  return (
    <Section
      title="Where reports arrive"
      description={
        <>
          A mailbox on this server that collects the reports for {domain}.
          Mail to it is still delivered as usual; the reports in it are read
          and kept for {s.keep_days > 0 ? `${s.keep_days} days` : "good"}.
        </>
      }
    >
      <form
        className="flex flex-wrap items-end gap-3"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate(value);
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="dmarc-address">Report address</Label>
          <Input
            id="dmarc-address"
            type="email"
            className="w-72"
            placeholder={`dmarc@${domain}`}
            value={value}
            onChange={(e) => setAddress(e.target.value)}
          />
        </div>
        <Button type="submit" disabled={save.isPending}>
          Save
        </Button>
      </form>
      {s.rua && (
        <p className="mt-3 text-sm text-muted-foreground">
          Your DMARC record needs <Mono>rua={s.rua}</Mono>; the domain's DNS
          page shows the whole record.
          {s.authorization_record && (
            <>
              {" "}
              As the address is in another domain, that domain must also
              publish <Mono>{s.authorization_record.name}</Mono>{" "}
              <Mono>TXT "{s.authorization_record.content}"</Mono>, or
              reporters won't send to it.
            </>
          )}
        </p>
      )}
    </Section>
  );
}

function ReportRows({ id }: { id: number }) {
  const detail = useQuery({
    queryKey: ["dmarc-report", id],
    queryFn: () => api.get<Report & { rows: Row[] }>(`/dmarc/reports/${id}`),
  });
  if (!detail.data) return <Skeleton className="h-16 w-full" />;
  return (
    <Table>
      <TableHeader>
        <TableRow>
          <TableHead>Source</TableHead>
          <TableHead className="text-right">Messages</TableHead>
          <TableHead>DMARC</TableHead>
          <TableHead>DKIM</TableHead>
          <TableHead>SPF</TableHead>
          <TableHead>Done</TableHead>
          <TableHead>From</TableHead>
          <TableHead>Checks</TableHead>
        </TableRow>
      </TableHeader>
      <TableBody>
        {detail.data.rows.map((r, i) => (
          <TableRow key={i}>
            <TableCell>
              <Mono>{r.source_ip}</Mono>
            </TableCell>
            <TableCell className="text-right tabular-nums">
              {count.format(r.count)}
            </TableCell>
            <TableCell>
              <Result value={r.dmarc} />
            </TableCell>
            <TableCell>
              <Result value={r.dkim} />
            </TableCell>
            <TableCell>
              <Result value={r.spf} />
            </TableCell>
            <TableCell>{r.disposition}</TableCell>
            <TableCell>{r.header_from}</TableCell>
            <TableCell className="text-xs text-muted-foreground">
              {r.auth
                .map(
                  (a) =>
                    `${a.method} ${a.domain}${a.detail ? ` (${a.detail})` : ""}: ${a.result}`,
                )
                .concat(r.reasons)
                .join("; ")}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  );
}

export function DmarcPage() {
  const now = Math.floor(Date.now() / 1000);
  const domains = useQuery({
    queryKey: ["domains"],
    queryFn: () => api.get<{ name: string }[]>("/domains"),
  });
  const [domain, setDomain] = useState("");
  const [from, setFrom] = useState(day(now - 30 * 86400));
  const [to, setTo] = useState(day(now));
  const [open, setOpen] = useState<number | null>(null);
  const range = new URLSearchParams({
    since: String(unix(from, false)),
    until: String(unix(to, true)),
  });
  if (domain) range.set("domain", domain);
  const valid = !!from && !!to && from <= to;
  const summary = useQuery({
    queryKey: ["dmarc-summary", range.toString()],
    queryFn: () => api.get<Summary>(`/dmarc/summary?${range}`),
    enabled: valid,
  });
  const reports = useQuery({
    queryKey: ["dmarc-reports", range.toString()],
    queryFn: () =>
      api.get<{ reports: Report[]; keep_days: number }>(
        `/dmarc/reports?${range}`,
      ),
    enabled: valid,
  });
  const s = summary.data;
  const failing = s?.sources.filter((x) => x.dmarc_fail > 0).length ?? 0;

  return (
    <>
      <PageHeader
        title="DMARC reports"
        description="What Gmail, Outlook and other providers saw of mail sent in your domains' names: which servers sent it, and whether it passed DKIM, SPF and DMARC."
      />
      <div className="mb-6 flex flex-wrap items-end gap-3">
        <div className="space-y-2">
          <Label htmlFor="dmarc-domain">Domain</Label>
          <select
            id="dmarc-domain"
            className={selectClass}
            value={domain}
            onChange={(e) => {
              setDomain(e.target.value);
              setOpen(null);
            }}
          >
            <option value="">All domains</option>
            {domains.data?.map((d) => (
              <option key={d.name} value={d.name}>
                {d.name}
              </option>
            ))}
          </select>
        </div>
        <div className="space-y-2">
          <Label htmlFor="dmarc-from">From</Label>
          <Input
            id="dmarc-from"
            type="date"
            value={from}
            max={to}
            onChange={(e) => setFrom(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="dmarc-to">To</Label>
          <Input
            id="dmarc-to"
            type="date"
            value={to}
            min={from}
            onChange={(e) => setTo(e.target.value)}
          />
        </div>
      </div>

      {!s ? (
        <Skeleton className="h-28 w-full" />
      ) : (
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <Tile
            label="Messages reported"
            value={count.format(s.messages)}
            detail={`in ${count.format(s.reports)} reports`}
          />
          <Tile
            label="Passed DMARC"
            value={percent(s.dmarc_rate)}
            detail={`${count.format(s.messages - s.dmarc_pass)} failed`}
          />
          <Tile
            label="DKIM aligned"
            value={percent(s.dkim_rate)}
            detail={`SPF aligned ${percent(s.spf_rate)}`}
          />
          <Tile
            label="Quarantined or rejected"
            value={count.format(s.quarantined + s.rejected)}
            detail={`${count.format(s.rejected)} rejected`}
          />
        </div>
      )}

      {domain && <ReportAddress domain={domain} />}

      <Section
        className={domain ? undefined : "mt-6"}
        title="Sending servers"
        description={
          failing > 0
            ? `${failing} of them sent mail that failed DMARC. If one is yours (a newsletter tool, a CRM), let it sign with DKIM for your domain; if not, somebody is using your name.`
            : "The addresses that sent mail in your domains' names, busiest first."
        }
      >
        {!s ? (
          <Skeleton className="h-32 w-full" />
        ) : s.sources.length === 0 ? (
          <Empty title="No reports for this time">
            Providers send a report a day to the address in your DMARC
            record's <Mono>rua</Mono> tag. Pick a domain to set where they
            arrive.
          </Empty>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Address</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="text-right">Messages</TableHead>
                <TableHead className="text-right">DMARC fail</TableHead>
                <TableHead className="text-right">DKIM fail</TableHead>
                <TableHead className="text-right">SPF fail</TableHead>
                <TableHead>From</TableHead>
                <TableHead>Reported by</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {s.sources.map((x) => (
                <TableRow key={x.source_ip}>
                  <TableCell>
                    <Mono>{x.source_ip}</Mono>
                  </TableCell>
                  <TableCell>
                    <SourceStatus s={x} />
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {count.format(x.messages)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {count.format(x.dmarc_fail)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {count.format(x.dkim_fail)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {count.format(x.spf_fail)}
                  </TableCell>
                  <TableCell className="text-sm">
                    {x.header_from.join(", ")}
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {x.reporters.join(", ")}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>

      <Section
        title="Reports"
        description={
          reports.data && reports.data.keep_days > 0
            ? `Reports are kept for ${reports.data.keep_days} days.`
            : undefined
        }
      >
        {!reports.data ? (
          <Skeleton className="h-32 w-full" />
        ) : reports.data.reports.length === 0 ? (
          <Empty title="No reports">None arrived for this time.</Empty>
        ) : (
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead className="w-8" />
                <TableHead>Reporter</TableHead>
                <TableHead>Domain</TableHead>
                <TableHead>Period</TableHead>
                <TableHead>Policy</TableHead>
                <TableHead className="text-right">Messages</TableHead>
                <TableHead className="text-right">Failed</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {reports.data.reports.map((r) => (
                <Fragment key={r.id}>
                  <TableRow
                    className="cursor-pointer"
                    onClick={() => setOpen(open === r.id ? null : r.id)}
                  >
                    <TableCell>
                      <button
                        type="button"
                        aria-label={`Rows of the report from ${r.org_name}`}
                        aria-expanded={open === r.id}
                        className="text-muted-foreground"
                      >
                        {open === r.id ? (
                          <ChevronDownIcon className="size-4" />
                        ) : (
                          <ChevronRightIcon className="size-4" />
                        )}
                      </button>
                    </TableCell>
                    <TableCell>
                      <div className="font-medium">{r.org_name}</div>
                      <div
                        className="text-xs text-muted-foreground"
                        title={`Received ${dateTime(r.received_at)}`}
                      >
                        {r.email}
                      </div>
                    </TableCell>
                    <TableCell>{r.policy_domain}</TableCell>
                    <TableCell className="text-sm">
                      {date(r.date_begin)} – {date(r.date_end)}
                    </TableCell>
                    <TableCell className="text-sm">
                      p={r.policy.p || "?"}
                      {r.policy.pct !== null && r.policy.pct !== 100
                        ? ` pct=${r.policy.pct}`
                        : ""}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {count.format(r.messages)}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">
                      {r.failed > 0 ? (
                        <Badge variant="destructive">
                          {count.format(r.failed)}
                        </Badge>
                      ) : (
                        "0"
                      )}
                    </TableCell>
                  </TableRow>
                  {open === r.id && (
                    <TableRow>
                      <TableCell colSpan={7} className="bg-muted/30">
                        <ReportRows id={r.id} />
                      </TableCell>
                    </TableRow>
                  )}
                </Fragment>
              ))}
            </TableBody>
          </Table>
        )}
      </Section>
    </>
  );
}
