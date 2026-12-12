import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useState } from "react";
import { toast } from "sonner";

import { Meter } from "@/components/meter";
import { Empty, PageHeader, Section } from "@/components/page";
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
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api } from "@/lib/api";
import { bytes } from "@/lib/format";

const GB = 1024 ** 3;

interface DomainLimits {
  domain: string;
  accounts: number;
  used_bytes: number;
  quota_bytes: number;
  default_quota_bytes: number;
  max_accounts: number;
  send_per_hour: number;
  send_per_day: number;
}

interface Limits {
  defaults: { send_per_hour: number; send_per_day: number };
  domains: DomainLimits[];
  /** False for a domain admin, who only reads these. */
  can_change: boolean;
}

/** A number field where empty means "no limit". */
function LimitInput({
  id,
  value,
  onChange,
  unit,
  step = "1",
}: {
  id: string;
  value: string;
  onChange: (v: string) => void;
  unit: string;
  step?: string;
}) {
  return (
    <div className="flex items-center gap-2">
      <Input
        id={id}
        type="number"
        min="0"
        step={step}
        className="w-28 tabular-nums"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder="No limit"
      />
      <span className="text-sm text-muted-foreground">{unit}</span>
    </div>
  );
}

const toField = (n: number, scale = 1) =>
  n ? String(+(n / scale).toFixed(2)) : "";
const fromField = (s: string, scale = 1) =>
  s.trim() ? Math.max(0, Math.round(Number(s) * scale)) : 0;
const show = (n: number) => (n ? n.toLocaleString() : "No limit");

export function LimitsPage() {
  const client = useQueryClient();
  const data = useQuery({
    queryKey: ["limits"],
    queryFn: () => api.get<Limits>("/limits"),
  });
  const [editing, setEditing] = useState<DomainLimits | null>(null);

  return (
    <>
      <PageHeader
        title="Quotas and sending limits"
        description="How much mail each domain may keep and how much it may send to other servers. A full mailbox refuses new mail from other servers until its owner makes room."
      />
      {data.isLoading || !data.data ? (
        <Skeleton className="h-64 w-full" />
      ) : (
        <>
          {data.data.can_change ? (
            <Defaults
              initial={data.data.defaults}
              onSaved={() => client.invalidateQueries({ queryKey: ["limits"] })}
            />
          ) : (
            <p className="mb-8 rounded-lg border bg-card px-4 py-3 text-sm text-muted-foreground">
              A server admin sets these limits. Each mailbox's own storage limit
              is on the Accounts page, inside what the domain has.
            </p>
          )}
          <Section
            title="Domains"
            description="Storage counts every mailbox of the domain together. Sending limits count recipients on other servers for the whole domain."
          >
            {data.data.domains.length === 0 ? (
              <Empty title="No domains yet" />
            ) : (
              <div className="overflow-hidden rounded-lg border">
                <Table>
                  <TableHeader>
                    <TableRow>
                      <TableHead>Domain</TableHead>
                      <TableHead>Accounts</TableHead>
                      <TableHead className="w-56">Storage</TableHead>
                      <TableHead className="text-right">Per hour</TableHead>
                      <TableHead className="text-right">Per day</TableHead>
                      <TableHead className="w-20" />
                    </TableRow>
                  </TableHeader>
                  <TableBody>
                    {data.data.domains.map((d) => (
                      <TableRow key={d.domain}>
                        <TableCell className="font-medium">
                          {d.domain}
                        </TableCell>
                        <TableCell className="tabular-nums text-muted-foreground">
                          {d.accounts}
                          {d.max_accounts ? ` of ${d.max_accounts}` : ""}
                        </TableCell>
                        <TableCell>
                          <div className="space-y-1.5">
                            <p className="text-sm tabular-nums text-muted-foreground">
                              {bytes(d.used_bytes)}
                              {d.quota_bytes ? (
                                <span className="text-muted-foreground/70">
                                  {" "}
                                  of {bytes(d.quota_bytes)}
                                </span>
                              ) : null}
                            </p>
                            {d.quota_bytes > 0 && (
                              <Meter
                                used={d.used_bytes}
                                max={d.quota_bytes}
                                className="w-40"
                              />
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-right tabular-nums text-muted-foreground">
                          {show(d.send_per_hour)}
                        </TableCell>
                        <TableCell className="text-right tabular-nums text-muted-foreground">
                          {show(d.send_per_day)}
                        </TableCell>
                        <TableCell className="text-right">
                          {data.data.can_change && (
                            <Button
                              size="sm"
                              variant="ghost"
                              onClick={() => setEditing(d)}
                            >
                              Edit
                            </Button>
                          )}
                        </TableCell>
                      </TableRow>
                    ))}
                  </TableBody>
                </Table>
              </div>
            )}
          </Section>
        </>
      )}
      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)}>
        <SheetContent>
          {editing && (
            <DomainForm
              key={editing.domain}
              domain={editing}
              onClose={() => setEditing(null)}
              onSaved={() => client.invalidateQueries({ queryKey: ["limits"] })}
            />
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}

function Defaults({
  initial,
  onSaved,
}: {
  initial: Limits["defaults"];
  onSaved: () => void;
}) {
  const [hour, setHour] = useState(toField(initial.send_per_hour));
  const [day, setDay] = useState(toField(initial.send_per_day));
  const save = useMutation({
    mutationFn: () =>
      api.put("/limits/defaults", {
        send_per_hour: fromField(hour),
        send_per_day: fromField(day),
      }),
    onSuccess: () => {
      toast.success("Default sending limits saved");
      onSaved();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <Section
      title="Sending limits for each person"
      description="Apply to every account without limits of its own. Each recipient on another server counts once; mail between people on this server is never limited."
    >
      <form
        className="flex flex-wrap items-end gap-6 rounded-lg border bg-card p-4"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="default-hour">Per hour</Label>
          <LimitInput
            id="default-hour"
            value={hour}
            onChange={setHour}
            unit="recipients"
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="default-day">Per day</Label>
          <LimitInput
            id="default-day"
            value={day}
            onChange={setDay}
            unit="recipients"
          />
        </div>
        <Button type="submit" disabled={save.isPending} className="ml-auto">
          Save limits
        </Button>
      </form>
    </Section>
  );
}

function DomainForm({
  domain,
  onClose,
  onSaved,
}: {
  domain: DomainLimits;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [quota, setQuota] = useState(toField(domain.quota_bytes, GB));
  const [mailbox, setMailbox] = useState(
    toField(domain.default_quota_bytes, GB),
  );
  const [accounts, setAccounts] = useState(toField(domain.max_accounts));
  const [hour, setHour] = useState(toField(domain.send_per_hour));
  const [day, setDay] = useState(toField(domain.send_per_day));
  const save = useMutation({
    mutationFn: () =>
      api.put(`/domains/${encodeURIComponent(domain.domain)}/limits`, {
        quota_bytes: fromField(quota, GB),
        default_quota_bytes: fromField(mailbox, GB),
        max_accounts: fromField(accounts),
        send_per_hour: fromField(hour),
        send_per_day: fromField(day),
      }),
    onSuccess: () => {
      toast.success(`Limits for ${domain.domain} saved`);
      onSaved();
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
        <SheetTitle>{domain.domain}</SheetTitle>
        <SheetDescription>Leave a field empty for no limit.</SheetDescription>
      </SheetHeader>
      <div className="space-y-6 p-5">
        <fieldset className="space-y-4">
          <legend className="pb-1 text-sm font-medium">Storage</legend>
          <div className="space-y-2">
            <Label htmlFor="dl-quota">For the whole domain</Label>
            <LimitInput
              id="dl-quota"
              value={quota}
              onChange={setQuota}
              unit="GB"
              step="0.5"
            />
            <p className="text-xs text-muted-foreground">
              {bytes(domain.used_bytes)} used now.
            </p>
          </div>
          <div className="space-y-2">
            <Label htmlFor="dl-mailbox">New mailboxes get</Label>
            <LimitInput
              id="dl-mailbox"
              value={mailbox}
              onChange={setMailbox}
              unit="GB"
              step="0.5"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="dl-accounts">Most accounts</Label>
            <LimitInput
              id="dl-accounts"
              value={accounts}
              onChange={setAccounts}
              unit={`accounts · ${domain.accounts} now`}
            />
          </div>
        </fieldset>
        <fieldset className="space-y-4">
          <legend className="pb-1 text-sm font-medium">
            Sending, for the whole domain
          </legend>
          <div className="space-y-2">
            <Label htmlFor="dl-hour">Per hour</Label>
            <LimitInput
              id="dl-hour"
              value={hour}
              onChange={setHour}
              unit="recipients"
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="dl-day">Per day</Label>
            <LimitInput
              id="dl-day"
              value={day}
              onChange={setDay}
              unit="recipients"
            />
          </div>
        </fieldset>
      </div>
      <SheetFooter className="mt-auto flex-row justify-end border-t">
        <Button type="button" variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={save.isPending}>
          Save limits
        </Button>
      </SheetFooter>
    </form>
  );
}
