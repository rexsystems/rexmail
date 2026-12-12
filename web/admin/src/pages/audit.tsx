import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";

import { Empty, Mono, PageHeader } from "@/components/page";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, type AuditEntry } from "@/lib/api";
import { dateTime } from "@/lib/format";

export function AuditPage() {
  const { data, isLoading } = useQuery({ queryKey: ["audit"], queryFn: () => api.get<AuditEntry[]>("/audit?limit=500") });
  const [filter, setFilter] = useState("");
  const shown = useMemo(() => {
    const f = filter.toLowerCase();
    return (data ?? []).filter((e) => !f || `${e.actor} ${e.action} ${e.detail} ${e.ip ?? ""}`.toLowerCase().includes(f));
  }, [data, filter]);

  return (
    <>
      <PageHeader title="Activity" description="Sign-ins and every change made in this panel or from the command line, newest first.">
        <Input className="w-64" placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} />
      </PageHeader>
      {isLoading ? (
        <Skeleton className="h-80 w-full" />
      ) : !shown.length ? (
        <Empty title={filter ? "Nothing matches" : "No activity yet"} />
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>When</TableHead>
                <TableHead>Who</TableHead>
                <TableHead>What</TableHead>
                <TableHead>From</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((e, i) => (
                <TableRow key={i}>
                  <TableCell className="text-muted-foreground tabular-nums">{dateTime(e.at)}</TableCell>
                  <TableCell>{e.actor}</TableCell>
                  <TableCell className="max-w-md truncate whitespace-normal">
                    <span className="font-medium">{e.action}</span>
                    {e.detail && <span className="text-muted-foreground"> · {e.detail}</span>}
                  </TableCell>
                  <TableCell>
                    <Mono className="text-muted-foreground">{e.ip || "local"}</Mono>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </>
  );
}
