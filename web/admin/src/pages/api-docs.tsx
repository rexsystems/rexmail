import { useQuery } from "@tanstack/react-query";
import { ChevronRightIcon, DownloadIcon } from "lucide-react";
import { useMemo, useState } from "react";
import { Link } from "react-router";

import { CopyButton } from "@/components/copy-button";
import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

interface Schema {
  type?: string;
  description?: string;
  enum?: string[];
  default?: unknown;
  nullable?: boolean;
  items?: Schema;
  properties?: Record<string, Schema>;
  required?: string[];
}

interface Operation {
  summary: string;
  description?: string;
  operationId: string;
  tags: string[];
  "x-scope": Scope;
  parameters?: { name: string; in: "path" | "query"; required: boolean; description?: string; schema: Schema }[];
  requestBody?: { content: Record<string, { schema: Schema; example?: unknown }> };
  responses: Record<string, { content?: Record<string, { example?: unknown }> }>;
}

interface Spec {
  tags: { name: string }[];
  paths: Record<string, Record<string, Operation>>;
}

type Scope = "send" | "read" | "write";

interface Endpoint {
  method: string;
  path: string;
  op: Operation;
}

const scopeLabel: Record<Scope, string> = { send: "Send mail", read: "Read admin data", write: "Change admin data" };

const methodClass: Record<string, string> = {
  GET: "text-success",
  POST: "text-primary",
  PUT: "text-warning",
  PATCH: "text-warning",
  DELETE: "text-destructive",
};

const pretty = (v: unknown) => JSON.stringify(v, null, 2);

function Code({ children, label }: { children: string; label: string }) {
  return (
    <div className="relative rounded-md border bg-background">
      <pre className="overflow-x-auto p-3 pr-11 font-mono text-xs leading-relaxed">{children}</pre>
      <div className="absolute top-1 right-1">
        <CopyButton value={children} label={label} />
      </div>
    </div>
  );
}

function typeName(s: Schema): string {
  if (s.type === "array") return `list of ${s.items?.type === "object" ? "objects" : `${s.items?.type ?? "value"}s`}`;
  return `${s.type ?? "any"}${s.nullable ? " or null" : ""}`;
}

function Field({ name, schema, required }: { name: string; schema: Schema; required: boolean }) {
  const inner = schema.items?.properties ? schema.items : schema.properties ? schema : null;
  return (
    <li className="py-2">
      <p className="flex flex-wrap items-baseline gap-x-2 text-sm">
        <Mono className="font-medium">{name}</Mono>
        <span className="text-xs text-muted-foreground">{typeName(schema)}</span>
        {required && <span className="text-xs text-primary">required</span>}
        {schema.default !== undefined && <span className="text-xs text-muted-foreground">default {String(schema.default)}</span>}
      </p>
      {schema.description && <p className="mt-0.5 text-sm text-muted-foreground">{schema.description.replaceAll("`", "")}</p>}
      {schema.enum && (
        <p className="mt-0.5 text-xs text-muted-foreground">
          One of <Mono className="text-xs">{schema.enum.join(", ")}</Mono>
        </p>
      )}
      {inner?.properties && (
        <ul className="mt-1 ml-3 divide-y border-l pl-3">
          {Object.entries(inner.properties).map(([n, s]) => (
            <Field key={n} name={n} schema={s} required={inner.required?.includes(n) ?? false} />
          ))}
        </ul>
      )}
    </li>
  );
}

/** Quotes text for a POSIX shell. */
const quote = (s: string) => `'${s.replaceAll("'", "'\\''")}'`;

function curl({ method, path, op }: Endpoint): string {
  const query = (op.parameters ?? []).filter((p) => p.in === "query" && p.required).map((p) => `${p.name}=${p.name}`);
  const body = op.requestBody?.content["application/json"]?.example;
  const url = `${location.origin}/api${path.replace("{id}", "1")}${query.length ? `?${query.join("&")}` : ""}`;
  const lines = [`curl ${method === "GET" ? "" : `-X ${method} `}${quote(url)}`, `-H "Authorization: Bearer $REXMAIL_KEY"`];
  if (op.requestBody) lines.push(`-H "Content-Type: application/json"`, `-d ${quote(JSON.stringify(body ?? {}))}`);
  return lines.join(" \\\n  ");
}

function EndpointRow({ endpoint }: { endpoint: Endpoint }) {
  const { method, path, op } = endpoint;
  const [open, setOpen] = useState(false);
  const body = op.requestBody?.content["application/json"]?.schema;
  const [status, answer] = Object.entries(op.responses).find(([s]) => s !== "default") ?? ["200", {}];
  const type = Object.keys(answer.content ?? {})[0];
  const example = answer.content?.[type ?? ""]?.example;
  const id = `op-${op.operationId}`;
  return (
    <li>
      <button type="button" aria-expanded={open} aria-controls={id} onClick={() => setOpen(!open)} className="flex w-full items-center gap-3 px-4 py-2.5 text-left hover:bg-accent/60">
        <ChevronRightIcon className={cn("size-4 shrink-0 text-muted-foreground transition-transform", open && "rotate-90")} />
        <Mono className={cn("w-14 shrink-0 text-xs font-semibold", methodClass[method])}>{method}</Mono>
        <span className="min-w-0 flex-1 sm:flex sm:items-baseline sm:gap-3">
          <Mono className="block break-all sm:shrink-0">/api{path}</Mono>
          <span className="block truncate text-sm text-muted-foreground">{op.summary}</span>
        </span>
      </button>
      {open && (
        <div id={id} className="grid gap-5 border-t bg-muted/30 px-4 py-4 sm:pl-11">
          <div className="space-y-2">
            {op.description && <p className="max-w-prose text-sm">{op.description.replaceAll("`", "")}</p>}
            <Badge variant="outline">Needs: {scopeLabel[op["x-scope"]]}</Badge>
          </div>
          {(["path", "query"] as const).map((where) => {
            const list = (op.parameters ?? []).filter((p) => p.in === where);
            if (!list.length) return null;
            return (
              <div key={where}>
                <h3 className="text-xs font-medium text-muted-foreground">{where === "path" ? "In the address" : "Query"}</h3>
                <ul className="divide-y">
                  {list.map((p) => (
                    <Field key={p.name} name={p.name} schema={{ ...p.schema, description: p.description }} required={p.required} />
                  ))}
                </ul>
              </div>
            );
          })}
          {body?.properties && (
            <div>
              <h3 className="text-xs font-medium text-muted-foreground">Body (JSON)</h3>
              <ul className="divide-y">
                {Object.entries(body.properties).map(([n, s]) => (
                  <Field key={n} name={n} schema={s} required={body.required?.includes(n) ?? false} />
                ))}
              </ul>
            </div>
          )}
          <div className="min-w-0 space-y-1.5">
            <h3 className="text-xs font-medium text-muted-foreground">Example</h3>
            <Code label="Copy the example">{curl(endpoint)}</Code>
          </div>
          <div className="min-w-0 space-y-1.5">
            <h3 className="text-xs font-medium text-muted-foreground">Answer: {status}</h3>
            {example !== undefined ? <Code label="Copy the answer">{pretty(example)}</Code> : <p className="text-sm text-muted-foreground">{type && type !== "application/json" ? type : "JSON"}</p>}
          </div>
        </div>
      )}
    </li>
  );
}

export function ApiDocsPage() {
  const { data, isLoading, isError, error } = useQuery({
    queryKey: ["openapi"],
    queryFn: () => api.get<Spec>("/openapi.json"),
    staleTime: Number.POSITIVE_INFINITY,
  });
  const [filter, setFilter] = useState("");
  const groups = useMemo(() => {
    const words = filter.toLowerCase().split(/\s+/).filter(Boolean);
    const all: Endpoint[] = Object.entries(data?.paths ?? {}).flatMap(([path, ops]) => Object.entries(ops).map(([m, op]) => ({ method: m.toUpperCase(), path, op })));
    const shown = all.filter((e) => {
      const fields = Object.keys(e.op.requestBody?.content["application/json"]?.schema.properties ?? {}).join(" ");
      const text = `${e.method} /api${e.path} ${e.op.summary} ${e.op.description ?? ""} ${e.op.tags.join(" ")} ${fields}`.toLowerCase();
      return words.every((w) => text.includes(w));
    });
    return (data?.tags ?? []).map((t) => ({ name: t.name, list: shown.filter((e) => e.op.tags[0] === t.name) })).filter((g) => g.list.length);
  }, [data, filter]);

  return (
    <>
      <PageHeader title="API documentation" description="Send mail and manage this server from your own scripts and services.">
        <Button variant="outline" asChild>
          <a href="/api/openapi.json" download="rexmail-openapi.json">
            <DownloadIcon />
            OpenAPI file
          </a>
        </Button>
      </PageHeader>

      <Section title="Getting started">
        <ol className="max-w-prose list-decimal space-y-1.5 pl-5 text-sm">
          <li>
            Make a key under{" "}
            <Link to="/api-keys" className="text-primary underline underline-offset-2">
              API keys
            </Link>{" "}
            and tick only what the script needs.
          </li>
          <li>
            Send it with every request in the <Mono>Authorization</Mono> header.
          </li>
        </ol>
        <div className="mt-4 max-w-3xl">
          <Code label="Copy the example">{`export REXMAIL_KEY="rxk_…"
curl ${location.origin}/api/v1/send \\
  -H "Authorization: Bearer $REXMAIL_KEY" \\
  -H "Content-Type: application/json" \\
  -d '{"to": ["client@example.com"], "subject": "Your invoice", "text": "Hello!"}'`}</Code>
        </div>
        <dl className="mt-5 grid max-w-3xl gap-x-6 gap-y-3 text-sm sm:grid-cols-[10rem_1fr]">
          <dt className="font-medium">What a key may do</dt>
          <dd className="text-muted-foreground">Send mail, read admin data, or change admin data (reading included). Only server admins can make the last two.</dd>
          <dt className="font-medium">Requests and answers</dt>
          <dd className="text-muted-foreground">JSON both ways. Times are Unix times in seconds, sizes are bytes.</dd>
          <dt className="font-medium">Errors</dt>
          <dd className="text-muted-foreground">
            <Mono>{`{"error": "account not found"}`}</Mono> with a fitting status: 400 for a mistake in the request, 401 for a wrong or expired key, 403 when the key may not do this, 404
            when it isn't there, 409 when it clashes with something.
          </dd>
          <dt className="font-medium">Reading mail</dt>
          <dd className="text-muted-foreground">
            Use JMAP (RFC 8620 and 8621) at <Mono>{location.origin}/.well-known/jmap</Mono>, or IMAP, with an{" "}
            <Link to="/security" className="text-primary underline underline-offset-2">
              app password
            </Link>
            .
          </dd>
        </dl>
      </Section>

      <Section
        title="Endpoints"
        action={<Input type="search" aria-label="Filter endpoints" className="w-64" placeholder="Filter, like “password”" value={filter} onChange={(e) => setFilter(e.target.value)} />}
      >
        {isLoading ? (
          <Skeleton className="h-64 w-full" />
        ) : isError ? (
          <Empty title="The documentation can't be loaded">{error.message}</Empty>
        ) : groups.length === 0 ? (
          <Empty title="Nothing matches" />
        ) : (
          <div className="space-y-7">
            {groups.map((g) => (
              <div key={g.name}>
                <h3 className="mb-2 text-sm font-medium">{g.name}</h3>
                <ul className="divide-y overflow-hidden rounded-lg border bg-card">
                  {g.list.map((e) => (
                    <EndpointRow key={e.op.operationId} endpoint={e} />
                  ))}
                </ul>
              </div>
            ))}
          </div>
        )}
      </Section>
    </>
  );
}
