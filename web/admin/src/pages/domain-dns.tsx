import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeftIcon, RefreshCwIcon, Trash2Icon, TriangleAlertIcon, UploadIcon } from "lucide-react";
import { useRef, useState } from "react";
import { Link, useParams } from "react-router";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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

interface Bimi {
  domain: string;
  logo: "uploaded" | "url" | null;
  logo_url: string | null;
  svg_size?: number;
  vmc_url: string;
  updated_at?: number;
  record: { kind: string; name: string; content: string } | null;
  warnings?: string[];
}

/** The domain's brand logo for mail apps that show one (BIMI). */
function BimiSection({ domain }: { domain: string }) {
  const client = useQueryClient();
  const path = `/domains/${encodeURIComponent(domain)}/bimi`;
  const bimi = useQuery({ queryKey: ["bimi", domain], queryFn: () => api.get<Bimi>(path) });
  const [logoUrl, setLogoUrl] = useState<string | null>(null);
  const [vmcUrl, setVmcUrl] = useState<string | null>(null);
  const file = useRef<HTMLInputElement>(null);
  const done = (b: Bimi) => {
    client.setQueryData(["bimi", domain], b);
    client.invalidateQueries({ queryKey: ["dns", domain] });
    setLogoUrl(null);
    setVmcUrl(null);
    for (const w of b.warnings ?? []) toast.warning(w);
  };
  const save = useMutation({
    mutationFn: (body: { logo_svg?: string; logo_url?: string; vmc_url?: string }) => api.put<Bimi>(path, body),
    onSuccess: (b) => {
      done(b);
      toast.success("Logo saved");
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api.del<Bimi>(path),
    onSuccess: (b) => {
      done(b);
      toast.success("Logo removed");
    },
    onError: (e) => toast.error(e.message),
  });
  const upload = async (f: File) => {
    if (f.size > 32 * 1024) {
      toast.error("The logo is larger than 32 KB");
      return;
    }
    save.mutate({ logo_svg: await f.text() });
  };
  const b = bimi.data;
  const external = logoUrl ?? (b?.logo === "url" ? (b.logo_url ?? "") : "");
  const vmc = vmcUrl ?? b?.vmc_url ?? "";
  return (
    <Section
      className="mt-8"
      title="Brand logo (BIMI)"
      description={
        <>
          Gmail, Apple Mail, Yahoo and others can show your logo next to mail from {domain}. They show it only when the
          domain's DMARC policy is <Mono>p=quarantine</Mono> or <Mono>p=reject</Mono> for all mail, and Gmail and Apple
          also want a mark certificate (VMC or CMC) bought from a certificate authority.
        </>
      }
      action={
        b?.logo && (
          <Button variant="ghost" size="sm" onClick={() => remove.mutate()} disabled={remove.isPending}>
            <Trash2Icon />
            Remove
          </Button>
        )
      }
    >
      {!b ? (
        <Skeleton className="h-32 w-full" />
      ) : (
        <div className="space-y-5">
          <div className="flex flex-wrap items-start gap-5">
            <div className="grid size-24 shrink-0 place-items-center overflow-hidden rounded-full border bg-muted/40 text-xs text-muted-foreground">
              {b.logo === "uploaded" && b.logo_url ? (
                <img src={`/.well-known/bimi/${encodeURIComponent(domain)}.svg?v=${b.updated_at ?? 0}`} alt={`${domain} logo`} className="size-full object-cover" />
              ) : b.logo === "url" ? (
                "Elsewhere"
              ) : (
                "No logo"
              )}
            </div>
            <div className="min-w-0 flex-1 space-y-2 text-sm">
              {b.logo_url && (
                <p className="break-all">
                  Logo at <Mono>{b.logo_url}</Mono>
                </p>
              )}
              <input
                ref={file}
                type="file"
                accept=".svg,image/svg+xml"
                className="hidden"
                onChange={(e) => {
                  const f = e.target.files?.[0];
                  e.target.value = "";
                  if (f) void upload(f);
                }}
              />
              <Button variant="outline" size="sm" onClick={() => file.current?.click()} disabled={save.isPending}>
                <UploadIcon />
                Upload an SVG logo
              </Button>
              <p className="text-xs text-muted-foreground">
                SVG, 32 KB at most, square, with a <Mono>{"<title>"}</Mono>. Scripts, links, embedded images and
                animation are refused. The full SVG Tiny PS profile BIMI asks for isn't checked here, so export the logo
                as "SVG Tiny PS" from your design tool.
              </p>
            </div>
          </div>
          <form
            className="grid gap-3 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-end"
            onSubmit={(e) => {
              e.preventDefault();
              const body: { logo_url?: string; vmc_url: string } = { vmc_url: vmc.trim() };
              if (external.trim() && external.trim() !== b.logo_url) body.logo_url = external.trim();
              save.mutate(body);
            }}
          >
            <div className="space-y-2">
              <Label htmlFor="bimi-url">Or a logo elsewhere</Label>
              <Input
                id="bimi-url"
                type="url"
                placeholder="https://cdn.example.com/logo.svg"
                value={external}
                onChange={(e) => setLogoUrl(e.target.value)}
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="bimi-vmc">Mark certificate (optional)</Label>
              <Input
                id="bimi-vmc"
                type="url"
                placeholder="https://cdn.example.com/vmc.pem"
                value={vmc}
                onChange={(e) => setVmcUrl(e.target.value)}
              />
            </div>
            <Button type="submit" disabled={save.isPending || (!b.logo && !external.trim())}>
              Save
            </Button>
          </form>
          {b.record && (
            <p className="text-sm text-muted-foreground">
              The record <Mono>{b.record.name}</Mono> is listed with the others above.
            </p>
          )}
        </div>
      )}
    </Section>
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
      {data?.warnings.map((w) => (
        <p key={w} className="mb-4 flex items-start gap-2 rounded-lg border border-warning/40 bg-warning/10 px-4 py-3 text-sm">
          <TriangleAlertIcon className="mt-0.5 size-4 shrink-0 text-warning" />
          <span>
            <span className="font-medium">Warning: </span>
            {w}
          </span>
        </p>
      ))}
      {isLoading || !data ? (
        <Skeleton className="h-72 w-full" />
      ) : (
        <ul className="divide-y overflow-hidden rounded-lg border bg-card">
          {data.records.map((r, i) => (
            <RecordRow key={`${r.kind}-${r.name}-${i}`} record={r} domain={data.domain} />
          ))}
        </ul>
      )}
      <BimiSection domain={name} />
      <p className="mt-6 max-w-prose text-sm text-muted-foreground">
        Optional, for OpenPGP keys people publish under Encryption keys: mail apps look them up in the Web Key Directory
        at <span className="font-mono text-xs">openpgpkey.{name}</span>. Point that name at this server (a CNAME to{" "}
        <span className="font-mono text-xs">{window.location.hostname}</span>) and make sure the server's certificate
        covers it.
      </p>
    </>
  );
}
