import { useQuery } from "@tanstack/react-query";
import { ArrowLeftIcon, RefreshCwIcon } from "lucide-react";
import { Link, useParams } from "react-router";

import { CopyButton } from "@/components/copy-button";
import { PageHeader } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type DnsRecord, type DomainDns, type RecordStatus } from "@/lib/api";
import { cn } from "@/lib/utils";

const statusLook: Record<RecordStatus, { label: string; variant: "success" | "warning" | "destructive" | "secondary" }> = {
  ok: { label: "In place", variant: "success" },
  missing: { label: "Missing", variant: "destructive" },
  different: { label: "Different", variant: "warning" },
  unknown: { label: "Not checked", variant: "secondary" },
};

function Field({ label, value, mono, copy }: { label: string; value: string; mono?: boolean; copy?: boolean }) {
  return (
    <div className="min-w-0">
      <p className="mb-1 text-xs text-muted-foreground">{label}</p>
      <div className="flex items-start gap-1">
        <p className={cn("min-w-0 flex-1 text-sm break-all", mono && "font-mono text-[0.8125rem]")}>{value}</p>
        {copy && (
          <div className="-mt-1.5">
            <CopyButton value={value} label={`Copy ${label.toLowerCase()}`} />
          </div>
        )}
      </div>
    </div>
  );
}

function RecordRow({ record, domain }: { record: DnsRecord; domain: string }) {
  const look =
    record.optional && record.status === "missing" ? ({ label: "Recommended", variant: "secondary" } as const) : statusLook[record.status];
  const host = record.name === domain ? "@" : record.name.endsWith(`.${domain}`) ? record.name.slice(0, -domain.length - 1) : record.name;
  return (
    <li className="grid gap-4 px-5 py-4 md:grid-cols-[4.5rem_minmax(0,14rem)_minmax(0,1fr)_6.5rem] md:items-start">
      <div>
        <p className="mb-1 text-xs text-muted-foreground md:hidden">Type</p>
        <span className="font-mono text-sm font-medium">{record.kind}</span>
        {record.priority !== null && <span className="ml-1.5 text-xs text-muted-foreground">{record.priority}</span>}
      </div>
      <Field label="Name" value={host} mono copy />
      <div className="min-w-0 space-y-2">
        <Field label="Value" value={record.content} mono copy />
        {record.status === "different" && record.now.length > 0 && (
          <p className="text-xs text-muted-foreground">
            DNS has now: <span className="font-mono break-all">{record.now.join(", ")}</span>
          </p>
        )}
        {record.why && <p className="text-xs text-muted-foreground">{record.why}</p>}
      </div>
      <Badge variant={look.variant} className="md:justify-self-end">
        {look.label}
      </Badge>
    </li>
  );
}

export function DomainDnsPage() {
  const { name = "" } = useParams();
  const { data, isLoading, isFetching, refetch } = useQuery({
    queryKey: ["dns", name],
    queryFn: () => api.get<DomainDns>(`/domains/${encodeURIComponent(name)}/dns`),
  });
  const open = data?.records.filter((r) => r.status === "missing" || r.status === "different") ?? [];
  const required = data?.records.filter((r) => !r.optional).length ?? 0;
  const todo = open.filter((r) => !r.optional).length;
  const extra = open.length - todo;

  return (
    <>
      <Link to="/domains" className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground">
        <ArrowLeftIcon className="size-4" />
        Domains
      </Link>
      <PageHeader
        title={name}
        description={
          !data
            ? "Checking DNS…"
            : !data.checked
              ? "DNS couldn't be checked from the server just now. These are the records the domain needs."
              : todo === 0
                ? `Every record mail needs is in place, so it will be delivered and signed.${extra ? ` ${extra} more would let mail apps find their settings on their own.` : ""}`
                : `${todo} of the ${required} records mail needs have to change at your DNS provider. Copy each value as shown.`
        }
      >
        <Button variant="outline" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCwIcon className={cn(isFetching && "animate-spin")} />
          Check again
        </Button>
      </PageHeader>
      {isLoading || !data ? (
        <Skeleton className="h-72 w-full" />
      ) : (
        <ul className="divide-y overflow-hidden rounded-lg border bg-card">
          {data.records.map((r, i) => (
            <RecordRow key={`${r.kind}-${r.name}-${i}`} record={r} domain={data.domain} />
          ))}
        </ul>
      )}
    </>
  );
}
