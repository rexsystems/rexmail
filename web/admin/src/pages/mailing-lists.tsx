import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeftIcon, DownloadIcon, EyeIcon, SendIcon, Trash2Icon, UsersIcon } from "lucide-react";
import { useState } from "react";
import { Link, useNavigate, useParams } from "react-router";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { HtmlBody, TextBody } from "@/components/mail/body";
import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { ago, date } from "@/lib/format";

interface MailingList {
  id: number;
  address: string;
  name: string;
  description: string;
  owner: string;
  double_opt_in: boolean;
  from_name: string;
  footer: string;
  created_at: number;
  counts: { confirmed: number; pending: number; unsubscribed: number; bounced: number };
}

interface Overview {
  lists: MailingList[];
  public_url: string;
  limits: { per_minute: number; max_per_hour: number; max_subscribers: number; max_per_account: number };
}

interface Subscriber {
  id: number;
  address: string;
  status: "pending" | "confirmed" | "unsubscribed" | "bounced";
  created_at: number;
  confirmed_at: number | null;
  source: string;
  bounces: number;
}

interface Campaign {
  id: number;
  subject: string;
  status: "sending" | "sent" | "cancelled";
  created_at: number;
  sent_at: number | null;
  recipients: number;
  sent: number;
  has_html: boolean;
}

const statusBadge: Record<Subscriber["status"], React.ReactNode> = {
  confirmed: <Badge variant="success">Confirmed</Badge>,
  pending: <Badge variant="outline">Waiting to confirm</Badge>,
  unsubscribed: <Badge variant="secondary">Left</Badge>,
  bounced: <Badge variant="destructive">Bounced</Badge>,
};

export function MailingListsPage() {
  const client = useQueryClient();
  const navigate = useNavigate();
  const overview = useQuery({ queryKey: ["lists"], queryFn: () => api.get<Overview>("/me/lists") });
  const [address, setAddress] = useState("");
  const [name, setName] = useState("");
  const create = useMutation({
    mutationFn: () => api.post<{ list: MailingList }>("/me/lists", { address: address.trim(), name: name.trim() }),
    onSuccess: (r) => {
      toast.success("List made");
      client.invalidateQueries({ queryKey: ["lists"] });
      navigate(`/mailing-lists/${r.list.id}`);
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <>
      <PageHeader
        title="Mailing lists"
        description="Send announcements and newsletters to people who asked for them. Each person gets their own copy with a link to leave; replies to the list address are refused."
      />
      <form
        className="mb-6 grid gap-3 rounded-lg border bg-card p-4 sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto] sm:items-end"
        onSubmit={(e) => {
          e.preventDefault();
          create.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="list-address">List address</Label>
          <Input
            id="list-address"
            type="email"
            required
            placeholder="news@example.com"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="list-name">Name</Label>
          <Input id="list-name" placeholder="Example news" value={name} onChange={(e) => setName(e.target.value)} />
        </div>
        <Button type="submit" disabled={create.isPending}>
          Make a list
        </Button>
      </form>
      {overview.isLoading || !overview.data ? (
        <Skeleton className="h-32 w-full" />
      ) : overview.data.lists.length === 0 ? (
        <Empty title="No lists yet">The address must be free and on one of this server's domains.</Empty>
      ) : (
        <ul className="divide-y rounded-lg border">
          {overview.data.lists.map((l) => (
            <li key={l.id}>
              <Link
                to={`/mailing-lists/${l.id}`}
                className="flex flex-wrap items-center justify-between gap-3 p-4 hover:bg-muted/40"
              >
                <div className="min-w-0">
                  <p className="font-medium">{l.name || l.address}</p>
                  <p className="text-sm text-muted-foreground">
                    <Mono>{l.address}</Mono> · owned by {l.owner}
                  </p>
                </div>
                <p className="flex items-center gap-1.5 text-sm text-muted-foreground">
                  <UsersIcon className="size-4" />
                  {l.counts.confirmed} subscribed
                  {l.counts.pending > 0 && ` · ${l.counts.pending} waiting`}
                </p>
              </Link>
            </li>
          ))}
        </ul>
      )}
      {overview.data && (
        <p className="mt-4 text-xs text-muted-foreground">
          Posts go out at most {overview.data.limits.per_minute} a minute and {overview.data.limits.max_per_hour} an
          hour for each list, up to {overview.data.limits.max_subscribers} people a list. They don't count toward your
          own sending limits.
        </p>
      )}
    </>
  );
}

export function MailingListPage() {
  const { id = "" } = useParams();
  const client = useQueryClient();
  const navigate = useNavigate();
  const list = useQuery({
    queryKey: ["list", id],
    queryFn: () => api.get<{ list: MailingList }>(`/me/lists/${id}`).then((r) => r.list),
  });
  const overview = useQuery({ queryKey: ["lists"], queryFn: () => api.get<Overview>("/me/lists") });
  const remove = useMutation({
    mutationFn: () => api.del(`/me/lists/${id}`),
    onSuccess: () => {
      toast.success("List removed");
      client.invalidateQueries({ queryKey: ["lists"] });
      navigate("/mailing-lists");
    },
    onError: (e) => toast.error(e.message),
  });
  const l = list.data;
  return (
    <>
      <Link
        to="/mailing-lists"
        className="mb-4 inline-flex items-center gap-1.5 text-sm text-muted-foreground hover:text-foreground"
      >
        <ArrowLeftIcon className="size-4" />
        Mailing lists
      </Link>
      {!l ? (
        <Skeleton className="h-72 w-full" />
      ) : (
        <>
          <PageHeader
            title={l.name || l.address}
            description={
              <>
                <Mono>{l.address}</Mono> · {l.counts.confirmed} subscribed, {l.counts.pending} waiting to confirm,{" "}
                {l.counts.unsubscribed} left, {l.counts.bounced} bounced
              </>
            }
          >
            <Button
              variant="outline"
              onClick={() => {
                if (window.confirm(`Remove ${l.address} with its subscribers and posts?`)) remove.mutate();
              }}
            >
              <Trash2Icon />
              Remove
            </Button>
          </PageHeader>
          <Tabs defaultValue="subscribers">
            <TabsList className="mb-4">
              <TabsTrigger value="subscribers">Subscribers</TabsTrigger>
              <TabsTrigger value="posts">Posts</TabsTrigger>
              <TabsTrigger value="settings">Settings</TabsTrigger>
              <TabsTrigger value="form">Sign-up form</TabsTrigger>
            </TabsList>
            <TabsContent value="subscribers">
              <Subscribers list={l} />
            </TabsContent>
            <TabsContent value="posts">
              <Posts list={l} />
            </TabsContent>
            <TabsContent value="settings">
              <Settings list={l} />
            </TabsContent>
            <TabsContent value="form">
              <SignUpForm list={l} publicUrl={overview.data?.public_url ?? window.location.origin} />
            </TabsContent>
          </Tabs>
        </>
      )}
    </>
  );
}

function Subscribers({ list }: { list: MailingList }) {
  const client = useQueryClient();
  const [q, setQ] = useState("");
  const [status, setStatus] = useState("");
  const [paste, setPaste] = useState("");
  const [consent, setConsent] = useState(false);
  const subs = useQuery({
    queryKey: ["list-subscribers", list.id, q, status],
    queryFn: () =>
      api.get<{ subscribers: Subscriber[]; more: boolean }>(
        `/me/lists/${list.id}/subscribers?q=${encodeURIComponent(q)}&status=${status}`,
      ),
  });
  const refresh = () => {
    client.invalidateQueries({ queryKey: ["list-subscribers", list.id] });
    client.invalidateQueries({ queryKey: ["list", String(list.id)] });
  };
  const add = useMutation({
    mutationFn: () =>
      api.post<{ added: number; skipped: number }>(`/me/lists/${list.id}/subscribers`, {
        addresses: paste,
        consent,
      }),
    onSuccess: (r) => {
      toast.success(
        `${r.added} added${r.skipped ? `, ${r.skipped} skipped (already on the list, left, bounced or not an address)` : ""}`,
      );
      setPaste("");
      setConsent(false);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (s: Subscriber) => api.del(`/me/lists/${list.id}/subscribers/${s.id}`),
    onSuccess: refresh,
    onError: (e) => toast.error(e.message),
  });
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-2">
        <Input className="max-w-xs" placeholder="Find an address" value={q} onChange={(e) => setQ(e.target.value)} />
        <select
          className="h-9 rounded-md border border-input bg-transparent px-2.5 text-sm"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          aria-label="Status"
        >
          <option value="">Everyone</option>
          <option value="confirmed">Confirmed</option>
          <option value="pending">Waiting to confirm</option>
          <option value="unsubscribed">Left</option>
          <option value="bounced">Bounced</option>
        </select>
        <Button variant="outline" asChild>
          <a href={`/api/me/lists/${list.id}/subscribers.csv`} download>
            <DownloadIcon />
            Export CSV
          </a>
        </Button>
      </div>
      {subs.isLoading || !subs.data ? (
        <Skeleton className="h-32 w-full" />
      ) : subs.data.subscribers.length === 0 ? (
        <Empty title="Nobody here">Share the sign-up form, or add people who agreed below.</Empty>
      ) : (
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Address</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Since</TableHead>
              <TableHead>How</TableHead>
              <TableHead />
            </TableRow>
          </TableHeader>
          <TableBody>
            {subs.data.subscribers.map((s) => (
              <TableRow key={s.id}>
                <TableCell>
                  <Mono>{s.address}</Mono>
                </TableCell>
                <TableCell>{statusBadge[s.status]}</TableCell>
                <TableCell>{date(s.confirmed_at ?? s.created_at)}</TableCell>
                <TableCell>{s.source === "import" ? "Added here" : "Sign-up form"}</TableCell>
                <TableCell className="text-right">
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Remove ${s.address}`}
                    title="Remove"
                    onClick={() => remove.mutate(s)}
                  >
                    <Trash2Icon />
                  </Button>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      )}
      {subs.data?.more && <p className="mt-2 text-xs text-muted-foreground">Showing the newest 100; search to find others.</p>}
      <Section
        className="mt-8"
        title="Add people"
        description="Paste addresses, one per line or separated by commas. They are added as confirmed, so only add people who agreed to get this list. People who left or bounced aren't added back."
      >
        <form
          className="space-y-3"
          onSubmit={(e) => {
            e.preventDefault();
            add.mutate();
          }}
        >
          <Textarea rows={5} value={paste} onChange={(e) => setPaste(e.target.value)} placeholder="ana@example.org" />
          <div className="flex items-center gap-3">
            <Switch id="list-consent" checked={consent} onCheckedChange={setConsent} />
            <Label htmlFor="list-consent">I have their consent to send them this list</Label>
          </div>
          <Button type="submit" disabled={!consent || !paste.trim() || add.isPending}>
            Add
          </Button>
        </form>
      </Section>
    </>
  );
}

function Posts({ list }: { list: MailingList }) {
  const client = useQueryClient();
  const [subject, setSubject] = useState("");
  const [text, setText] = useState("");
  const [html, setHtml] = useState("");
  const [preview, setPreview] = useState<{ text: string | null; html: string | null } | null>(null);
  const campaigns = useQuery({
    queryKey: ["list-campaigns", list.id],
    queryFn: () => api.get<{ campaigns: Campaign[] }>(`/me/lists/${list.id}/campaigns`),
    refetchInterval: (q) => (q.state.data?.campaigns.some((c) => c.status === "sending") ? 5000 : false),
  });
  const body = { subject, text, html };
  const showPreview = useMutation({
    mutationFn: () => api.post<{ text: string | null; html: string | null }>(`/me/lists/${list.id}/preview`, body),
    onSuccess: setPreview,
    onError: (e) => toast.error(e.message),
  });
  const test = useMutation({
    mutationFn: () => api.post<{ to: string }>(`/me/lists/${list.id}/test`, body),
    onSuccess: (r) => toast.success(`A test went to ${r.to}`),
    onError: (e) => toast.error(e.message),
  });
  const send = useMutation({
    mutationFn: () => api.post<{ campaign: Campaign }>(`/me/lists/${list.id}/campaigns`, body),
    onSuccess: (r) => {
      toast.success(`Sending to ${r.campaign.recipients} people`);
      setSubject("");
      setText("");
      setHtml("");
      setPreview(null);
      client.invalidateQueries({ queryKey: ["list-campaigns", list.id] });
    },
    onError: (e) => toast.error(e.message),
  });
  const cancel = useMutation({
    mutationFn: (c: Campaign) => api.post(`/me/lists/${list.id}/campaigns/${c.id}/cancel`),
    onSuccess: () => client.invalidateQueries({ queryKey: ["list-campaigns", list.id] }),
    onError: (e) => toast.error(e.message),
  });
  const ready = subject.trim() !== "" && text.trim() !== "";
  return (
    <>
      <form
        className="space-y-3 rounded-lg border bg-card p-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (window.confirm(`Send "${subject}" to ${list.counts.confirmed} people?`)) send.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="post-subject">Subject</Label>
          <Input id="post-subject" value={subject} onChange={(e) => setSubject(e.target.value)} maxLength={300} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="post-text">Text</Label>
          <Textarea id="post-text" rows={8} value={text} onChange={(e) => setText(e.target.value)} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="post-html">HTML (optional)</Label>
          <Textarea
            id="post-html"
            rows={5}
            className="font-mono text-xs"
            value={html}
            onChange={(e) => setHtml(e.target.value)}
            placeholder="<p>Mail apps that show HTML use this; the text is for the rest.</p>"
          />
        </div>
        <p className="text-xs text-muted-foreground">
          The list's footer and a link to leave are added at the end of each message.
        </p>
        <div className="flex flex-wrap gap-2">
          <Button type="button" variant="outline" disabled={!ready} onClick={() => showPreview.mutate()}>
            <EyeIcon />
            Preview
          </Button>
          <Button type="button" variant="outline" disabled={!ready || test.isPending} onClick={() => test.mutate()}>
            <SendIcon />
            Send me a test
          </Button>
          <Button type="submit" disabled={!ready || send.isPending || list.counts.confirmed === 0}>
            Send to {list.counts.confirmed} people
          </Button>
        </div>
      </form>
      {preview && (
        <Section className="mt-6" title="Preview" description="As subscribers will see it, with a sample link to leave.">
          <div className="rounded-lg border p-4">
            {preview.html ? <HtmlBody html={preview.html} /> : <TextBody text={preview.text ?? ""} />}
          </div>
        </Section>
      )}
      <Section className="mt-6" title="Sent posts">
        {!campaigns.data ? (
          <Skeleton className="h-24 w-full" />
        ) : campaigns.data.campaigns.length === 0 ? (
          <Empty title="Nothing sent yet" />
        ) : (
          <ul className="divide-y rounded-lg border">
            {campaigns.data.campaigns.map((c) => (
              <li key={c.id} className="flex flex-wrap items-center justify-between gap-3 p-4">
                <div className="min-w-0">
                  <p className="font-medium">{c.subject}</p>
                  <p className="text-sm text-muted-foreground">
                    {c.status === "sending"
                      ? `Sending: ${c.sent} of ${c.recipients}`
                      : c.status === "sent"
                        ? `Sent to ${c.sent} people ${ago(c.sent_at ?? c.created_at)}`
                        : `Stopped after ${c.sent} of ${c.recipients}`}
                  </p>
                </div>
                {c.status === "sending" && (
                  <Button variant="outline" size="sm" onClick={() => cancel.mutate(c)}>
                    Stop
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </Section>
    </>
  );
}

function Settings({ list }: { list: MailingList }) {
  const client = useQueryClient();
  const [s, setS] = useState({
    name: list.name,
    description: list.description,
    from_name: list.from_name,
    footer: list.footer,
    double_opt_in: list.double_opt_in,
  });
  const save = useMutation({
    mutationFn: () => api.patch(`/me/lists/${list.id}`, s),
    onSuccess: () => {
      toast.success("Saved");
      client.invalidateQueries({ queryKey: ["list", String(list.id)] });
      client.invalidateQueries({ queryKey: ["lists"] });
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <form
      className="max-w-xl space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <div className="space-y-2">
        <Label htmlFor="ls-name">Name</Label>
        <Input id="ls-name" value={s.name} onChange={(e) => setS({ ...s, name: e.target.value })} />
      </div>
      <div className="space-y-2">
        <Label htmlFor="ls-from">Sender name</Label>
        <Input
          id="ls-from"
          placeholder={s.name || list.address}
          value={s.from_name}
          onChange={(e) => setS({ ...s, from_name: e.target.value })}
        />
      </div>
      <div className="space-y-2">
        <Label htmlFor="ls-desc">Description</Label>
        <Textarea
          id="ls-desc"
          rows={3}
          value={s.description}
          onChange={(e) => setS({ ...s, description: e.target.value })}
        />
        <p className="text-xs text-muted-foreground">Shown on the sign-up page.</p>
      </div>
      <div className="space-y-2">
        <Label htmlFor="ls-footer">Footer</Label>
        <Textarea id="ls-footer" rows={3} value={s.footer} onChange={(e) => setS({ ...s, footer: e.target.value })} />
        <p className="text-xs text-muted-foreground">
          At the end of every post, before the link to leave; many countries ask for a postal address here.
        </p>
      </div>
      <div className="flex items-start gap-3">
        <Switch
          id="ls-optin"
          checked={s.double_opt_in}
          onCheckedChange={(v) => setS({ ...s, double_opt_in: v })}
          className="mt-0.5"
        />
        <div className="space-y-0.5">
          <Label htmlFor="ls-optin">Ask new subscribers to confirm</Label>
          <p className="text-xs text-muted-foreground">
            They get a message with a link first, so nobody can sign someone else up.
          </p>
        </div>
      </div>
      <Button type="submit" disabled={save.isPending}>
        Save
      </Button>
    </form>
  );
}

function SignUpForm({ list, publicUrl }: { list: MailingList; publicUrl: string }) {
  const page = `${publicUrl}/lists/subscribe?list=${encodeURIComponent(list.address)}`;
  const snippet = `<form method="post" action="${publicUrl}/lists/subscribe">
  <input type="hidden" name="list" value="${list.address}">
  <input type="email" name="email" required placeholder="you@example.com" aria-label="Your mail address">
  <input type="text" name="website" tabindex="-1" autocomplete="off" style="display:none">
  <button type="submit">Subscribe</button>
</form>`;
  return (
    <>
      <Section title="Sign-up page" description="A page on this server where people can subscribe.">
        <div className="flex items-center gap-1">
          <Mono className="truncate text-sm">{page}</Mono>
          <CopyButton value={page} label="Copy the address" />
        </div>
      </Section>
      <Section
        title="For your website"
        description="Paste this form into any page. It answers the same whatever is typed, so it doesn't show who is subscribed."
        action={<CopyButton value={snippet} label="Copy the form" />}
      >
        <pre className="overflow-x-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed">
          {snippet}
        </pre>
      </Section>
    </>
  );
}
