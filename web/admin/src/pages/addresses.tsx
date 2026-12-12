import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader } from "@/components/page";
import { Badge } from "@/components/ui/badge";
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
import { Switch } from "@/components/ui/switch";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { date } from "@/lib/format";
import { useIsServerAdmin } from "@/lib/session";

type PlusMode = "off" | "inbox" | "folder" | "subject";

interface DomainOptions {
  domain: string;
  catch_all: string | null;
  plus_mode: PlusMode;
  footer_on: boolean;
  footer_text: string;
  footer_html: string;
}

interface Domain {
  name: string;
}

interface AccountRow {
  address: string;
}

const plusModes: { value: PlusMode; label: string; help: string }[] = [
  {
    value: "off",
    label: "Off",
    help: "name+tag@ is an unknown address and is refused.",
  },
  {
    value: "inbox",
    label: "Inbox",
    help: "name+tag@ arrives in name@'s inbox.",
  },
  {
    value: "folder",
    label: "Folder",
    help: "Filed in a folder named after the tag, made when missing.",
  },
  {
    value: "subject",
    label: "Subject",
    help: "Arrives in the inbox with [tag] in front of the subject.",
  },
];

const selectClass =
  "h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

const formClass = "mb-6 grid items-end gap-3 rounded-lg border bg-card p-4";

export function AddressesPage() {
  const admin = useIsServerAdmin();
  return (
    <>
      <PageHeader
        title="Address rules"
        description="Catch-alls, tagged addresses, footers, alias domains and who may send as which address. Everything here is off until you turn it on."
      />
      <Tabs defaultValue="domains">
        <TabsList className="mb-4">
          <TabsTrigger value="domains">Domains</TabsTrigger>
          <TabsTrigger value="alias-domains">Alias domains</TabsTrigger>
          <TabsTrigger value="send-as">Send as</TabsTrigger>
          <TabsTrigger value="recipient-maps">Recipient maps</TabsTrigger>
          {admin && <TabsTrigger value="bcc">BCC maps</TabsTrigger>}
        </TabsList>
        <TabsContent value="domains">
          <DomainsTab />
        </TabsContent>
        <TabsContent value="alias-domains">
          <AliasDomainsTab admin={admin} />
        </TabsContent>
        <TabsContent value="send-as">
          <SendAsTab />
        </TabsContent>
        <TabsContent value="recipient-maps">
          <RecipientMapsTab />
        </TabsContent>
        {admin && (
          <TabsContent value="bcc">
            <BccTab />
          </TabsContent>
        )}
      </Tabs>
    </>
  );
}

function useDomains() {
  return useQuery({
    queryKey: ["domains"],
    queryFn: () => api.get<Domain[]>("/domains"),
  });
}

function useAccounts() {
  return useQuery({
    queryKey: ["accounts"],
    queryFn: () => api.get<AccountRow[]>("/accounts"),
  });
}

function Off() {
  return <span className="text-muted-foreground">Off</span>;
}

// ----- domains -----

function DomainsTab() {
  const domains = useDomains();
  const [editing, setEditing] = useState<DomainOptions | null>(null);
  if (domains.isLoading || !domains.data)
    return <Skeleton className="h-40 w-full" />;
  if (domains.data.length === 0)
    return <Empty title="No domains yet">Add a domain first.</Empty>;
  return (
    <>
      <div className="overflow-hidden rounded-lg border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Domain</TableHead>
              <TableHead>Catch-all</TableHead>
              <TableHead>Tagged addresses</TableHead>
              <TableHead>Footer</TableHead>
              <TableHead className="w-20" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {domains.data.map((d) => (
              <DomainRow key={d.name} name={d.name} onEdit={setEditing} />
            ))}
          </TableBody>
        </Table>
      </div>
      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)}>
        <SheetContent className="sm:max-w-lg">
          {editing && (
            <EditDomain options={editing} onClose={() => setEditing(null)} />
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}

function DomainRow({
  name,
  onEdit,
}: {
  name: string;
  onEdit: (o: DomainOptions) => void;
}) {
  const o = useQuery({
    queryKey: ["domain-options", name],
    queryFn: () => api.get<DomainOptions>(`/domains/${name}/options`),
  });
  const mode = plusModes.find((m) => m.value === o.data?.plus_mode);
  return (
    <TableRow>
      <TableCell>
        <Mono className="font-medium">{name}</Mono>
      </TableCell>
      <TableCell className="text-sm">
        {o.data?.catch_all ? <Mono>{o.data.catch_all}</Mono> : <Off />}
      </TableCell>
      <TableCell className="text-sm">
        {!o.data || o.data.plus_mode === "off" ? <Off /> : mode?.label}
      </TableCell>
      <TableCell className="text-sm">
        {o.data?.footer_on ? <Badge variant="secondary">On</Badge> : <Off />}
      </TableCell>
      <TableCell className="text-right">
        <Button
          variant="outline"
          size="sm"
          disabled={!o.data}
          onClick={() => o.data && onEdit(o.data)}
        >
          Edit
        </Button>
      </TableCell>
    </TableRow>
  );
}

function EditDomain({
  options,
  onClose,
}: {
  options: DomainOptions;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const accounts = useAccounts();
  const [catchAll, setCatchAll] = useState(options.catch_all ?? "");
  const [plus, setPlus] = useState<PlusMode>(options.plus_mode);
  const [footerOn, setFooterOn] = useState(options.footer_on);
  const [text, setText] = useState(options.footer_text);
  const [html, setHtml] = useState(options.footer_html);
  const onDomain = (accounts.data ?? []).filter((a) =>
    a.address.endsWith(`@${options.domain}`),
  );
  const save = useMutation({
    mutationFn: () =>
      api.put<DomainOptions>(`/domains/${options.domain}/options`, {
        catch_all: catchAll || null,
        plus_mode: plus,
        footer_on: footerOn,
        footer_text: text,
        footer_html: html,
      }),
    onSuccess: () => {
      toast.success(`Saved ${options.domain}`);
      client.invalidateQueries({
        queryKey: ["domain-options", options.domain],
      });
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
        <SheetTitle>{options.domain}</SheetTitle>
        <SheetDescription>
          What happens to mail for addresses nobody has, and what goes at the
          end of mail that leaves.
        </SheetDescription>
      </SheetHeader>
      <div className="flex-1 space-y-6 overflow-y-auto p-5">
        <div className="space-y-2">
          <Label htmlFor="ed-catch">Catch-all</Label>
          <select
            id="ed-catch"
            className={selectClass}
            value={catchAll}
            onChange={(e) => setCatchAll(e.target.value)}
          >
            <option value="">Off: unknown addresses are refused</option>
            {onDomain.map((a) => (
              <option key={a.address} value={a.address}>
                {a.address}
              </option>
            ))}
          </select>
          <p className="text-xs text-muted-foreground">
            Mail for any address that doesn't exist goes to this account. It
            also gets most of the spam aimed at made-up names.
          </p>
        </div>

        <fieldset className="space-y-2">
          <legend className="text-sm font-medium">Tagged addresses</legend>
          <div className="grid gap-2">
            {plusModes.map((m) => (
              <label
                key={m.value}
                className="flex cursor-pointer items-start gap-3 rounded-md border p-3 text-sm has-[:checked]:border-primary has-[:checked]:bg-accent/40"
              >
                <input
                  type="radio"
                  name="plus"
                  className="mt-0.5 accent-primary"
                  checked={plus === m.value}
                  onChange={() => setPlus(m.value)}
                />
                <span>
                  <span className="font-medium">{m.label}</span>
                  <span className="block text-muted-foreground">{m.help}</span>
                </span>
              </label>
            ))}
          </div>
        </fieldset>

        <div className="space-y-3">
          <label className="flex items-center justify-between gap-3 text-sm font-medium">
            Footer on mail that leaves the server
            <Switch checked={footerOn} onCheckedChange={setFooterOn} />
          </label>
          <div className="space-y-2">
            <Label htmlFor="ed-text">Text</Label>
            <Textarea
              id="ed-text"
              rows={4}
              value={text}
              onChange={(e) => setText(e.target.value)}
              placeholder={`Example Ltd · 1 Main Street · example.com`}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="ed-html">HTML (optional)</Label>
            <Textarea
              id="ed-html"
              rows={3}
              className="font-mono text-xs"
              value={html}
              onChange={(e) => setHtml(e.target.value)}
              placeholder="<p>Example Ltd · 1 Main Street</p>"
            />
          </div>
          <p className="text-xs text-muted-foreground">
            Added before the DKIM signature, only to mail sent to other servers.
            HTML mail gets the HTML version; anything else gets the text as a
            part of its own.
          </p>
        </div>
      </div>
      <SheetFooter className="flex-row justify-end gap-2 border-t">
        <Button type="button" variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={save.isPending}>
          Save
        </Button>
      </SheetFooter>
    </form>
  );
}

// ----- alias domains -----

interface AliasDomain {
  name: string;
  target: string;
  created_at: number;
}

function AliasDomainsTab({ admin }: { admin: boolean }) {
  const client = useQueryClient();
  const domains = useDomains();
  const list = useQuery({
    queryKey: ["alias-domains"],
    queryFn: () => api.get<AliasDomain[]>("/alias-domains"),
  });
  const [name, setName] = useState("");
  const [target, setTarget] = useState("");
  const chosen = target || domains.data?.[0]?.name || "";
  const refresh = () =>
    client.invalidateQueries({ queryKey: ["alias-domains"] });
  const add = useMutation({
    mutationFn: () =>
      api.post("/alias-domains", { name: name.trim(), target: chosen }),
    onSuccess: () => {
      toast.success(`${name.trim()} now reaches ${chosen}`);
      setName("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (a: AliasDomain) => api.del(`/alias-domains/${a.name}`),
    onSuccess: (_, a) => {
      toast.success(`${a.name} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <>
      {admin && (
        <form
          className={`${formClass} sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]`}
          onSubmit={(e) => {
            e.preventDefault();
            add.mutate();
          }}
        >
          <div className="space-y-2">
            <Label htmlFor="ad-name">Alias domain</Label>
            <Input
              id="ad-name"
              required
              placeholder="example.net"
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </div>
          <div className="space-y-2">
            <Label htmlFor="ad-target">Reaches the same addresses at</Label>
            <select
              id="ad-target"
              className={selectClass}
              value={chosen}
              onChange={(e) => setTarget(e.target.value)}
            >
              {domains.data?.map((d) => (
                <option key={d.name} value={d.name}>
                  {d.name}
                </option>
              ))}
            </select>
          </div>
          <Button type="submit" disabled={add.isPending || !name.trim()}>
            Add alias domain
          </Button>
          <p className="text-xs text-muted-foreground sm:col-span-3">
            Anyone at the real domain can also send as the same name at the
            alias domain. Point the alias domain's MX record at this server.
          </p>
        </form>
      )}
      {list.isLoading || !list.data ? (
        <Skeleton className="h-32 w-full" />
      ) : list.data.length === 0 ? (
        <Empty title="No alias domains">
          Each domain only takes mail for its own name.
        </Empty>
      ) : (
        <SimpleTable
          head={["Alias domain", "Real domain", "Added"]}
          rows={list.data.map((a) => ({
            key: a.name,
            cells: [
              <Mono className="font-medium">{a.name}</Mono>,
              <Mono>{a.target}</Mono>,
              <span className="text-muted-foreground">
                {date(a.created_at)}
              </span>,
            ],
            onRemove: admin ? () => remove.mutate(a) : undefined,
            label: a.name,
          }))}
        />
      )}
    </>
  );
}

// ----- send as -----

interface Grant {
  account: string;
  address: string;
  created_at: number;
}

function SendAsTab() {
  const client = useQueryClient();
  const accounts = useAccounts();
  const list = useQuery({
    queryKey: ["send-as"],
    queryFn: () => api.get<Grant[]>("/send-as"),
  });
  const [account, setAccount] = useState("");
  const [address, setAddress] = useState("");
  const chosen = account || accounts.data?.[0]?.address || "";
  const refresh = () => client.invalidateQueries({ queryKey: ["send-as"] });
  const add = useMutation({
    mutationFn: () =>
      api.post("/send-as", { account: chosen, address: address.trim() }),
    onSuccess: () => {
      toast.success(`${chosen} may send as ${address.trim()}`);
      setAddress("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (g: Grant) =>
      api.del(
        `/send-as?account=${encodeURIComponent(g.account)}&address=${encodeURIComponent(g.address)}`,
      ),
    onSuccess: (_, g) => {
      toast.success(`${g.account} no longer sends as ${g.address}`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <>
      <form
        className={`${formClass} sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]`}
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="sa-account">Account</Label>
          <select
            id="sa-account"
            className={selectClass}
            value={chosen}
            onChange={(e) => setAccount(e.target.value)}
          >
            {accounts.data?.map((a) => (
              <option key={a.address} value={a.address}>
                {a.address}
              </option>
            ))}
          </select>
        </div>
        <div className="space-y-2">
          <Label htmlFor="sa-address">May send as</Label>
          <Input
            id="sa-address"
            required
            placeholder="info@example.com"
            value={address}
            onChange={(e) => setAddress(e.target.value)}
          />
        </div>
        <Button type="submit" disabled={add.isPending || !address.trim()}>
          Allow
        </Button>
        <p className="text-xs text-muted-foreground sm:col-span-3">
          For shared addresses like info@ or another person's address. Replies
          still go to whoever receives that address.
        </p>
      </form>
      {list.isLoading || !list.data ? (
        <Skeleton className="h-32 w-full" />
      ) : list.data.length === 0 ? (
        <Empty title="Nobody sends as another address">
          Each account sends only as its own address and aliases.
        </Empty>
      ) : (
        <SimpleTable
          head={["Account", "May send as", "Since"]}
          rows={list.data.map((g) => ({
            key: `${g.account} ${g.address}`,
            cells: [
              <Mono className="font-medium">{g.account}</Mono>,
              <Mono>{g.address}</Mono>,
              <span className="text-muted-foreground">
                {date(g.created_at)}
              </span>,
            ],
            onRemove: () => remove.mutate(g),
            label: `${g.account} as ${g.address}`,
          }))}
        />
      )}
    </>
  );
}

// ----- recipient maps -----

interface RecipientMap {
  original: string;
  target: string;
  created_at: number;
}

function RecipientMapsTab() {
  const client = useQueryClient();
  const list = useQuery({
    queryKey: ["recipient-maps"],
    queryFn: () => api.get<RecipientMap[]>("/recipient-maps"),
  });
  const [original, setOriginal] = useState("");
  const [target, setTarget] = useState("");
  const refresh = () =>
    client.invalidateQueries({ queryKey: ["recipient-maps"] });
  const add = useMutation({
    mutationFn: () =>
      api.post("/recipient-maps", {
        original: original.trim(),
        target: target.trim(),
      }),
    onSuccess: () => {
      toast.success(`Mail for ${original.trim()} now goes to ${target.trim()}`);
      setOriginal("");
      setTarget("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (m: RecipientMap) =>
      api.del(`/recipient-maps/${encodeURIComponent(m.original)}`),
    onSuccess: (_, m) => {
      toast.success(`${m.original} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <>
      <form
        className={`${formClass} sm:grid-cols-[minmax(0,1fr)_minmax(0,1fr)_auto]`}
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="rm-from">Mail for</Label>
          <Input
            id="rm-from"
            required
            placeholder="old-name@example.com"
            value={original}
            onChange={(e) => setOriginal(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="rm-to">Goes to</Label>
          <Input
            id="rm-to"
            required
            placeholder="new-name@example.com"
            value={target}
            onChange={(e) => setTarget(e.target.value)}
          />
        </div>
        <Button
          type="submit"
          disabled={add.isPending || !original.trim() || !target.trim()}
        >
          Add map
        </Button>
        <p className="text-xs text-muted-foreground sm:col-span-3">
          Unlike an alias, a map only routes mail in: the new owner can't send
          as the old address. Both addresses stay on this server.
        </p>
      </form>
      {list.isLoading || !list.data ? (
        <Skeleton className="h-32 w-full" />
      ) : list.data.length === 0 ? (
        <Empty title="No recipient maps">
          Mail goes to the address it was sent to.
        </Empty>
      ) : (
        <SimpleTable
          head={["Mail for", "Goes to", "Added"]}
          rows={list.data.map((m) => ({
            key: m.original,
            cells: [
              <Mono className="font-medium">{m.original}</Mono>,
              <Mono>{m.target}</Mono>,
              <span className="text-muted-foreground">
                {date(m.created_at)}
              </span>,
            ],
            onRemove: () => remove.mutate(m),
            label: m.original,
          }))}
        />
      )}
    </>
  );
}

// ----- BCC maps -----

interface BccMap {
  id: number;
  kind: "sender" | "recipient";
  pattern: string;
  bcc: string;
  active: boolean;
  created_at: number;
}

function BccTab() {
  const client = useQueryClient();
  const list = useQuery({
    queryKey: ["bcc-maps"],
    queryFn: () => api.get<BccMap[]>("/bcc-maps"),
  });
  const [kind, setKind] = useState<BccMap["kind"]>("recipient");
  const [pattern, setPattern] = useState("");
  const [bcc, setBcc] = useState("");
  const refresh = () => client.invalidateQueries({ queryKey: ["bcc-maps"] });
  const add = useMutation({
    mutationFn: () =>
      api.post<BccMap>("/bcc-maps", {
        kind,
        pattern: pattern.trim(),
        bcc: bcc.trim(),
      }),
    onSuccess: (m) => {
      toast.success(`Copies of ${m.pattern} go to ${m.bcc}`);
      setPattern("");
      setBcc("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const toggle = useMutation({
    mutationFn: (m: BccMap) =>
      api.patch(`/bcc-maps/${m.id}`, { active: m.active }),
    onSuccess: refresh,
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (m: BccMap) => api.del(`/bcc-maps/${m.id}`),
    onSuccess: (_, m) => {
      toast.success(`Map to ${m.bcc} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <>
      <form
        className={`${formClass} sm:grid-cols-[10rem_minmax(0,1fr)_minmax(0,1fr)_auto]`}
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="bcc-kind">Copy mail</Label>
          <select
            id="bcc-kind"
            className={selectClass}
            value={kind}
            onChange={(e) => setKind(e.target.value as BccMap["kind"])}
          >
            <option value="recipient">Received by</option>
            <option value="sender">Sent by</option>
          </select>
        </div>
        <div className="space-y-2">
          <Label htmlFor="bcc-pattern">Address or @domain</Label>
          <Input
            id="bcc-pattern"
            required
            placeholder="sales@example.com or @example.com"
            value={pattern}
            onChange={(e) => setPattern(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="bcc-to">Copy to</Label>
          <Input
            id="bcc-to"
            required
            placeholder="archive@example.com"
            value={bcc}
            onChange={(e) => setBcc(e.target.value)}
          />
        </div>
        <Button
          type="submit"
          disabled={add.isPending || !pattern.trim() || !bcc.trim()}
        >
          Add map
        </Button>
        <p className="text-xs text-muted-foreground sm:col-span-4">
          Copies are hidden from the people on the mail. Many places require you
          to tell staff their mail is copied; check before you turn one on.
        </p>
      </form>
      {list.isLoading || !list.data ? (
        <Skeleton className="h-32 w-full" />
      ) : list.data.length === 0 ? (
        <Empty title="No BCC maps">Nothing is copied anywhere.</Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Mail</TableHead>
                <TableHead>Of</TableHead>
                <TableHead>Copied to</TableHead>
                <TableHead>Active</TableHead>
                <TableHead className="w-12" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.data.map((m) => (
                <TableRow key={m.id}>
                  <TableCell className="text-sm">
                    {m.kind === "recipient" ? "Received" : "Sent"}
                  </TableCell>
                  <TableCell>
                    <Mono className="font-medium">{m.pattern}</Mono>
                  </TableCell>
                  <TableCell>
                    <Mono>{m.bcc}</Mono>
                  </TableCell>
                  <TableCell>
                    <Switch
                      aria-label={`Map to ${m.bcc} active`}
                      checked={m.active}
                      disabled={toggle.isPending}
                      onCheckedChange={(v) =>
                        toggle.mutate({ ...m, active: v })
                      }
                    />
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Remove map to ${m.bcc}`}
                      onClick={() => remove.mutate(m)}
                    >
                      <Trash2Icon />
                    </Button>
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

function SimpleTable({
  head,
  rows,
}: {
  head: string[];
  rows: {
    key: string;
    cells: React.ReactNode[];
    onRemove?: () => void;
    label: string;
  }[];
}) {
  return (
    <div className="overflow-hidden rounded-lg border">
      <Table>
        <TableHeader>
          <TableRow>
            {head.map((h) => (
              <TableHead key={h}>{h}</TableHead>
            ))}
            <TableHead className="w-12" />
          </TableRow>
        </TableHeader>
        <TableBody>
          {rows.map((r) => (
            <TableRow key={r.key}>
              {r.cells.map((c, i) => (
                <TableCell key={i} className="text-sm">
                  {c}
                </TableCell>
              ))}
              <TableCell className="text-right">
                {r.onRemove && (
                  <Button
                    variant="ghost"
                    size="icon"
                    aria-label={`Remove ${r.label}`}
                    onClick={r.onRemove}
                  >
                    <Trash2Icon />
                  </Button>
                )}
              </TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  );
}
