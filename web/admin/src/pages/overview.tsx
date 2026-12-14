import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";

import { Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Skeleton } from "@/components/ui/skeleton";
import { api, type Overview } from "@/lib/api";
import { ago, bytes, date, duration } from "@/lib/format";

type Tone = "success" | "warning" | "destructive" | "secondary";

function HealthRow({
  label,
  value,
  detail,
  tone,
  status,
  to,
}: {
  label: string;
  value: React.ReactNode;
  detail?: React.ReactNode;
  tone: Tone;
  status: string;
  to?: string;
}) {
  const body = (
    <>
      <div className="min-w-0">
        <p className="text-sm font-medium">{label}</p>
        {detail && <p className="mt-0.5 truncate text-sm text-muted-foreground">{detail}</p>}
      </div>
      <div className="text-right text-sm tabular-nums">{value}</div>
      <Badge variant={tone} className="justify-self-end">
        {status}
      </Badge>
    </>
  );
  const cls = "grid grid-cols-[minmax(0,1fr)_auto_6.5rem] items-center gap-4 px-5 py-3.5";
  return to ? (
    <Link to={to} className={`${cls} transition-colors hover:bg-muted/50`}>
      {body}
    </Link>
  ) : (
    <div className={cls}>{body}</div>
  );
}

export function OverviewPage() {
  const { data, isLoading } = useQuery({
    queryKey: ["overview"],
    queryFn: () => api.get<Overview>("/overview"),
    refetchInterval: 30_000,
  });

  if (isLoading || !data) {
    return (
      <>
        <PageHeader title="Overview" />
        <Skeleton className="h-64 w-full" />
      </>
    );
  }

  const cert = data.certificate;
  const certTone: Tone = !cert
    ? "secondary"
    : cert.days_left < 0
      ? "destructive"
      : cert.self_signed || cert.days_left < 14
        ? "warning"
        : "success";
  const certStatus = !cert ? "Unknown" : cert.days_left < 0 ? "Expired" : cert.self_signed ? "Self-signed" : "Valid";

  return (
    <>
      <PageHeader
        title={data.hostname}
        description={
          <>
            rexmail {data.version}, running for {duration(data.uptime_seconds)}.
          </>
        }
      />

      <Section title="Health">
        <div className="divide-y overflow-hidden rounded-lg border bg-card">
          <HealthRow
            label="TLS certificate"
            detail={cert ? (cert.self_signed ? "Mail clients will warn until a real certificate is in place" : cert.issuer) : "No certificate loaded"}
            value={cert && !cert.self_signed ? <span className="text-muted-foreground">until {date(cert.not_after)}</span> : null}
            tone={certTone}
            status={certStatus}
          />
          <HealthRow
            label="Two-step sign-in"
            detail={
              data.without_2fa === 0
                ? "Every account has an authenticator app or a passkey"
                : `${data.without_2fa} of ${data.accounts} accounts sign in with a password only`
            }
            value={
              <span className="text-muted-foreground">
                {data.accounts - data.without_2fa}/{data.accounts}
              </span>
            }
            tone={data.without_2fa === 0 ? "success" : "warning"}
            status={data.without_2fa === 0 ? "All set" : "Incomplete"}
            to="/accounts"
          />
          <HealthRow
            label="Outgoing queue"
            detail={data.queue === 0 ? "Nothing waiting to be delivered" : "Messages waiting for another try"}
            value={<span className="text-muted-foreground">{data.queue}</span>}
            tone={data.queue === 0 ? "success" : data.queue > 50 ? "warning" : "secondary"}
            status={data.queue === 0 ? "Empty" : "Waiting"}
          />
          <HealthRow
            label="AI help (Claude)"
            detail={
              data.ai.enabled
                ? `${data.ai.model}, ${data.ai.daily_limit} requests a day each; ${data.ai.people} ${data.ai.people === 1 ? "person has" : "people have"} turned it on`
                : data.ai.configured
                  ? `Turned on in the settings, but off: ${data.ai.problem ?? "unknown problem"}`
                  : "Off. Turn it on under [ai] in the server's settings."
            }
            value={null}
            tone={data.ai.enabled ? "success" : data.ai.configured ? "destructive" : "secondary"}
            status={data.ai.enabled ? "On" : data.ai.configured ? "No key" : "Off"}
          />
          <HealthRow
            label="Turned-off accounts"
            detail={data.disabled === 0 ? "None" : "They keep their mail but can't sign in"}
            value={<span className="text-muted-foreground">{data.disabled}</span>}
            tone="secondary"
            status={data.disabled === 0 ? "None" : `${data.disabled} off`}
            to="/accounts"
          />
        </div>
      </Section>

      <div className="grid gap-x-12 lg:grid-cols-[minmax(0,1fr)_minmax(0,1.25fr)]">
        <Section title="On this server">
          <dl className="grid grid-cols-[auto_1fr] gap-x-8 gap-y-2.5 text-sm">
            <dt className="text-muted-foreground">Domains</dt>
            <dd className="tabular-nums">
              <Link to="/domains" className="hover:underline">
                {data.domains}
              </Link>
            </dd>
            <dt className="text-muted-foreground">Accounts</dt>
            <dd className="tabular-nums">
              <Link to="/accounts" className="hover:underline">
                {data.accounts}
              </Link>
              <span className="text-muted-foreground">
                {" "}
                · {data.admins} admin{data.admins === 1 ? "" : "s"}
              </span>
            </dd>
            <dt className="text-muted-foreground">Aliases</dt>
            <dd className="tabular-nums">{data.aliases}</dd>
            <dt className="text-muted-foreground">Mail stored</dt>
            <dd className="tabular-nums">{bytes(data.used_bytes)}</dd>
          </dl>
          <h3 className="mt-8 mb-2.5 text-xs font-medium text-muted-foreground">Listening on</h3>
          <ul className="space-y-1.5 text-sm">
            {data.listeners.map((l) => (
              <li key={l.name} className="flex justify-between gap-4">
                <span>{l.name}</span>
                <Mono className="text-muted-foreground">{l.addr}</Mono>
              </li>
            ))}
          </ul>
        </Section>

        <Section
          title="Recent activity"
          action={
            <Link to="/audit" className="text-sm text-primary hover:underline">
              All activity
            </Link>
          }
        >
          {data.recent.length === 0 ? (
            <p className="text-sm text-muted-foreground">Nothing yet.</p>
          ) : (
            <ol className="space-y-3">
              {data.recent.map((e, i) => (
                <li key={i} className="grid grid-cols-[minmax(0,1fr)_auto] gap-x-4 text-sm">
                  <p className="truncate">
                    <span className="font-medium">{e.action}</span>
                    {e.detail && <span className="text-muted-foreground"> · {e.detail}</span>}
                  </p>
                  <time className="text-xs text-muted-foreground tabular-nums">{ago(e.at)}</time>
                  <p className="truncate text-xs text-muted-foreground">{e.actor}</p>
                </li>
              ))}
            </ol>
          )}
        </Section>
      </div>
    </>
  );
}
