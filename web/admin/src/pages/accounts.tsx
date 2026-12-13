import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  EllipsisIcon,
  KeyRoundIcon,
  PencilIcon,
  PlusIcon,
  ShieldOffIcon,
  Trash2Icon,
} from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { useSearchParams } from "react-router";
import { toast } from "sonner";

import { Empty, PageHeader } from "@/components/page";
import { SecretOnce } from "@/components/secret-once";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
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
import { TlsChoices } from "@/pages/tls";
import { api, type Account, type Domain } from "@/lib/api";
import { bytes } from "@/lib/format";
import { useMe } from "@/lib/session";

const GB = 1024 ** 3;

interface AccountLimits {
  limits: { send_per_hour: number | null; send_per_day: number | null };
  usage: {
    sent_hour: number;
    sent_day: number;
    send_per_hour: number;
    send_per_day: number;
  };
}

function Usage({ used, quota }: { used: number; quota: number }) {
  if (!quota)
    return <span className="text-muted-foreground">{bytes(used)}</span>;
  const pct = Math.min(100, (used / quota) * 100);
  return (
    <div className="flex items-center justify-end gap-2.5">
      <span className="text-muted-foreground tabular-nums">
        {bytes(used)}{" "}
        <span className="text-muted-foreground/70">of {bytes(quota)}</span>
      </span>
      <span className="h-1.5 w-14 overflow-hidden rounded-full bg-muted">
        <span
          className={
            pct > 90
              ? "block h-full bg-destructive"
              : pct > 75
                ? "block h-full bg-warning"
                : "block h-full bg-primary/70"
          }
          style={{ width: `${pct}%` }}
        />
      </span>
    </div>
  );
}

function SecondFactor({ a }: { a: Account }) {
  if (a.passkeys > 0 && a.totp)
    return (
      <span className="text-sm">
        App and {a.passkeys} passkey{a.passkeys > 1 ? "s" : ""}
      </span>
    );
  if (a.passkeys > 0)
    return (
      <span className="text-sm">
        {a.passkeys} passkey{a.passkeys > 1 ? "s" : ""}
      </span>
    );
  if (a.totp) return <span className="text-sm">Authenticator app</span>;
  return <span className="text-sm text-warning">Password only</span>;
}

type Dialog =
  | { kind: "new" }
  | { kind: "edit"; account: Account }
  | { kind: "password"; account: Account }
  | { kind: "reset2fa"; account: Account }
  | { kind: "delete"; account: Account }
  | null;

export function AccountsPage() {
  const client = useQueryClient();
  const { data: me } = useMe();
  const full = me?.role === "admin";
  const { data, isLoading } = useQuery({
    queryKey: ["accounts"],
    queryFn: () => api.get<Account[]>("/accounts"),
  });
  const [dialog, setDialog] = useState<Dialog>(null);
  // The search window links to one account with ?q=.
  const [params] = useSearchParams();
  const asked = params.get("q") ?? "";
  const [filter, setFilter] = useState(asked);
  useEffect(() => setFilter(asked), [asked]);
  const [shownPassword, setShownPassword] = useState<{
    address: string;
    password: string;
  } | null>(null);

  const refresh = () => {
    client.invalidateQueries({ queryKey: ["accounts"] });
    client.invalidateQueries({ queryKey: ["overview"] });
    client.invalidateQueries({ queryKey: ["domains"] });
  };

  const shown = useMemo(
    () =>
      (data ?? []).filter(
        (a) =>
          !filter ||
          a.address.includes(filter.toLowerCase()) ||
          a.display_name.toLowerCase().includes(filter.toLowerCase()),
      ),
    [data, filter],
  );

  const resetPassword = useMutation({
    mutationFn: (a: Account) =>
      api.post<{ password: string | null }>(`/accounts/${a.id}/password`, {}),
    onSuccess: (res, a) => {
      if (res.password)
        setShownPassword({ address: a.address, password: res.password });
      toast.success(
        `New password set for ${a.address}. They were signed out everywhere.`,
      );
    },
    onError: (e) => toast.error(e.message),
  });
  const reset2fa = useMutation({
    mutationFn: (a: Account) => api.post(`/accounts/${a.id}/reset-2fa`, {}),
    onSuccess: (_, a) => {
      toast.success(`Two-step sign-in turned off for ${a.address}`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (a: Account) => api.del(`/accounts/${a.id}`),
    onSuccess: (_, a) => {
      toast.success(`${a.address} deleted`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  return (
    <>
      <PageHeader
        title="Accounts"
        description={
          full
            ? "Mailboxes on this server. Each one can sign in to mail apps and to this panel."
            : `Mailboxes on ${me?.manages.join(", ")}. Each one can sign in to mail apps and to this panel.`
        }
      >
        <Button onClick={() => setDialog({ kind: "new" })}>
          <PlusIcon />
          New account
        </Button>
      </PageHeader>

      {shownPassword && (
        <div className="mb-6">
          <SecretOnce
            value={shownPassword.password}
            note={`Password for ${shownPassword.address}. It's shown only now, so pass it on before you leave this page.`}
          />
        </div>
      )}

      {isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : !data?.length ? (
        <Empty title="No accounts yet">
          Add a domain first, then create the first mailbox on it.
        </Empty>
      ) : (
        <>
          {(data.length > 8 || filter || asked) && (
            <Input
              className="mb-3 max-w-xs"
              placeholder="Filter by address or name"
              value={filter}
              onChange={(e) => setFilter(e.target.value)}
            />
          )}
          <div className="overflow-hidden rounded-lg border bg-card">
            <Table>
              <TableHeader>
                <TableRow className="hover:bg-transparent">
                  <TableHead>Account</TableHead>
                  <TableHead>Role</TableHead>
                  <TableHead>Second step</TableHead>
                  <TableHead className="text-right">Storage</TableHead>
                  <TableHead className="w-12" />
                </TableRow>
              </TableHeader>
              <TableBody>
                {shown.map((a) => (
                  <TableRow
                    key={a.id}
                    className={a.disabled ? "text-muted-foreground" : undefined}
                  >
                    <TableCell>
                      <div className="leading-tight">
                        <p className="font-medium">
                          {a.address}
                          {a.id === me?.id && (
                            <span className="ml-2 text-xs font-normal text-muted-foreground">
                              you
                            </span>
                          )}
                        </p>
                        {a.display_name && (
                          <p className="text-xs text-muted-foreground">
                            {a.display_name}
                          </p>
                        )}
                      </div>
                    </TableCell>
                    <TableCell>
                      <div className="flex gap-1.5">
                        {a.role === "admin" ? (
                          <Badge variant="default">Admin</Badge>
                        ) : a.manages.length > 0 ? (
                          <Badge
                            variant="secondary"
                            title={`Manages ${a.manages.join(", ")}`}
                          >
                            Domain admin
                          </Badge>
                        ) : a.resource ? (
                          <Badge variant="outline">
                            {a.resource.kind === "room"
                              ? "Room"
                              : a.resource.kind === "equipment"
                                ? "Equipment"
                                : "Resource"}
                          </Badge>
                        ) : (
                          <Badge variant="outline">User</Badge>
                        )}
                        {a.disabled && <Badge variant="secondary">Off</Badge>}
                      </div>
                    </TableCell>
                    <TableCell>
                      <SecondFactor a={a} />
                    </TableCell>
                    <TableCell className="text-right">
                      <Usage used={a.used_bytes} quota={a.quota_bytes} />
                    </TableCell>
                    <TableCell>
                      <DropdownMenu>
                        <DropdownMenuTrigger
                          asChild
                          disabled={
                            !full &&
                            (a.role === "admin" || a.manages.length > 0)
                          }
                        >
                          <Button
                            variant="ghost"
                            size="icon-sm"
                            aria-label={`Actions for ${a.address}`}
                            className={
                              !full &&
                              (a.role === "admin" || a.manages.length > 0)
                                ? "invisible"
                                : undefined
                            }
                          >
                            <EllipsisIcon />
                          </Button>
                        </DropdownMenuTrigger>
                        <DropdownMenuContent align="end" className="w-52">
                          <DropdownMenuItem
                            onSelect={() =>
                              setDialog({ kind: "edit", account: a })
                            }
                          >
                            <PencilIcon />
                            Edit
                          </DropdownMenuItem>
                          <DropdownMenuItem
                            onSelect={() =>
                              setDialog({ kind: "password", account: a })
                            }
                          >
                            <KeyRoundIcon />
                            Set a new password
                          </DropdownMenuItem>
                          <DropdownMenuItem
                            disabled={!a.totp && a.passkeys === 0}
                            onSelect={() =>
                              setDialog({ kind: "reset2fa", account: a })
                            }
                          >
                            <ShieldOffIcon />
                            Reset two-step sign-in
                          </DropdownMenuItem>
                          <DropdownMenuSeparator />
                          <DropdownMenuItem
                            variant="destructive"
                            disabled={a.id === me?.id}
                            onSelect={() =>
                              setDialog({ kind: "delete", account: a })
                            }
                          >
                            <Trash2Icon />
                            Delete account
                          </DropdownMenuItem>
                        </DropdownMenuContent>
                      </DropdownMenu>
                    </TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </div>
        </>
      )}

      <NewAccountSheet
        full={full}
        open={dialog?.kind === "new"}
        onClose={() => setDialog(null)}
        onCreated={(address, password) => {
          refresh();
          if (password) setShownPassword({ address, password });
        }}
      />
      <EditAccountSheet
        full={full}
        account={dialog?.kind === "edit" ? dialog.account : null}
        self={dialog?.kind === "edit" && dialog.account.id === me?.id}
        onClose={() => setDialog(null)}
        onSaved={refresh}
      />

      <Confirm
        open={dialog?.kind === "password"}
        onClose={() => setDialog(null)}
        title={`Set a new password for ${dialog?.kind === "password" ? dialog.account.address : ""}?`}
        body="A new password is made up and shown once. They're signed out of this panel everywhere; mail apps will ask for the new password."
        action="Make new password"
        onConfirm={() =>
          dialog?.kind === "password" && resetPassword.mutate(dialog.account)
        }
      />
      <Confirm
        open={dialog?.kind === "reset2fa"}
        onClose={() => setDialog(null)}
        title={`Reset two-step sign-in for ${dialog?.kind === "reset2fa" ? dialog.account.address : ""}?`}
        body="Their authenticator app and every passkey are removed, so they can sign in with the password alone and set them up again. Do this only once you're sure who's asking."
        action="Reset"
        destructive
        onConfirm={() =>
          dialog?.kind === "reset2fa" && reset2fa.mutate(dialog.account)
        }
      />
      <Confirm
        open={dialog?.kind === "delete"}
        onClose={() => setDialog(null)}
        title={`Delete ${dialog?.kind === "delete" ? dialog.account.address : ""}?`}
        body="The mailbox and every message in it are deleted for good. Mail sent to this address will bounce."
        action="Delete account"
        destructive
        onConfirm={() =>
          dialog?.kind === "delete" && remove.mutate(dialog.account)
        }
      />
    </>
  );
}

function Confirm(props: {
  open: boolean;
  onClose: () => void;
  title: string;
  body: string;
  action: string;
  destructive?: boolean;
  onConfirm: () => void;
}) {
  return (
    <AlertDialog open={props.open} onOpenChange={(o) => !o && props.onClose()}>
      <AlertDialogContent>
        <AlertDialogHeader>
          <AlertDialogTitle>{props.title}</AlertDialogTitle>
          <AlertDialogDescription>{props.body}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>Cancel</AlertDialogCancel>
          <AlertDialogAction
            destructive={props.destructive}
            onClick={props.onConfirm}
          >
            {props.action}
          </AlertDialogAction>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  );
}

function NewAccountSheet({
  full,
  open,
  onClose,
  onCreated,
}: {
  full: boolean;
  open: boolean;
  onClose: () => void;
  onCreated: (address: string, password: string | null) => void;
}) {
  const [address, setAddress] = useState("");
  const [name, setName] = useState("");
  const [password, setPassword] = useState("");
  const [quota, setQuota] = useState("");
  const [admin, setAdmin] = useState(false);
  const create = useMutation({
    mutationFn: () =>
      api.post<{ account: Account; password: string | null }>("/accounts", {
        address: address.trim(),
        display_name: name.trim(),
        password: password || null,
        admin,
        quota_bytes: quota ? Math.round(Number(quota) * GB) : 0,
      }),
    onSuccess: (res) => {
      toast.success(`${res.account.address} created`);
      onCreated(res.account.address, res.password);
      setAddress("");
      setName("");
      setPassword("");
      setQuota("");
      setAdmin(false);
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });

  return (
    <Sheet open={open} onOpenChange={(o) => !o && onClose()}>
      <SheetContent>
        <form
          className="flex h-full flex-col"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate();
          }}
        >
          <SheetHeader>
            <SheetTitle>New account</SheetTitle>
            <SheetDescription>
              The address has to be on one of your domains.
            </SheetDescription>
          </SheetHeader>
          <div className="space-y-5 p-5">
            <div className="space-y-2">
              <Label htmlFor="new-address">Mail address</Label>
              <Input
                id="new-address"
                type="email"
                required
                autoFocus
                value={address}
                onChange={(e) => setAddress(e.target.value)}
                placeholder="ana@example.com"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="new-name">Name</Label>
              <Input
                id="new-name"
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Ana Popescu"
              />
            </div>
            <div className="space-y-2">
              <Label htmlFor="new-password">Password</Label>
              <Input
                id="new-password"
                type="password"
                autoComplete="new-password"
                minLength={12}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
              />
              <p className="text-xs text-muted-foreground">
                Leave it empty and a strong one is made up and shown once.
              </p>
            </div>
            <div className="space-y-2">
              <Label htmlFor="new-quota">Storage limit</Label>
              <div className="flex items-center gap-2">
                <Input
                  id="new-quota"
                  type="number"
                  min="0"
                  step="0.5"
                  className="w-28"
                  value={quota}
                  onChange={(e) => setQuota(e.target.value)}
                  placeholder="None"
                />
                <span className="text-sm text-muted-foreground">GB</span>
              </div>
            </div>
            {full && (
              <label className="flex items-start justify-between gap-4 rounded-lg border p-3">
                <span className="space-y-0.5">
                  <span className="block text-sm font-medium">Admin</span>
                  <span className="block text-xs text-muted-foreground">
                    Can manage domains, accounts and this server.
                  </span>
                </span>
                <Switch checked={admin} onCheckedChange={setAdmin} />
              </label>
            )}
          </div>
          <SheetFooter className="flex-row justify-end border-t">
            <Button type="button" variant="ghost" onClick={onClose}>
              Cancel
            </Button>
            <Button type="submit" disabled={create.isPending}>
              Create account
            </Button>
          </SheetFooter>
        </form>
      </SheetContent>
    </Sheet>
  );
}

function EditAccountSheet({
  full,
  account,
  self,
  onClose,
  onSaved,
}: {
  full: boolean;
  account: Account | null;
  self: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  return (
    <Sheet open={account !== null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent>
        {account && (
          <EditForm
            full={full}
            key={account.id}
            account={account}
            self={self}
            onClose={onClose}
            onSaved={onSaved}
          />
        )}
      </SheetContent>
    </Sheet>
  );
}

function EditForm({
  full,
  account,
  self,
  onClose,
  onSaved,
}: {
  full: boolean;
  account: Account;
  self: boolean;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [name, setName] = useState(account.display_name);
  const [quota, setQuota] = useState(
    account.quota_bytes ? String(+(account.quota_bytes / GB).toFixed(2)) : "",
  );
  const [admin, setAdmin] = useState(account.role === "admin");
  const [enabled, setEnabled] = useState(!account.disabled);
  const limits = useQuery({
    queryKey: ["limits", "account", account.id],
    queryFn: () => api.get<AccountLimits>(`/accounts/${account.id}/limits`),
  });
  const domains = useQuery({
    queryKey: ["domains"],
    queryFn: () => api.get<Domain[]>("/domains"),
    enabled: full,
  });
  const [manages, setManages] = useState<string[]>(account.manages);
  const managesChanged =
    manages.length !== account.manages.length ||
    manages.some((d) => !account.manages.includes(d));
  const [hour, setHour] = useState<string | null>(null);
  const [day, setDay] = useState<string | null>(null);
  const own = limits.data?.limits;
  const hourValue =
    hour ?? (own?.send_per_hour == null ? "" : String(own.send_per_hour));
  const dayValue =
    day ?? (own?.send_per_day == null ? "" : String(own.send_per_day));
  const save = useMutation({
    mutationFn: async () => {
      await api.patch(`/accounts/${account.id}`, {
        display_name: name.trim(),
        role: full ? (admin ? "admin" : "user") : account.role,
        disabled: !enabled,
        quota_bytes: quota ? Math.round(Number(quota) * GB) : 0,
      });
      if (full && !admin && managesChanged) {
        await api.put(`/accounts/${account.id}/manages`, { domains: manages });
      }
      if (full && (hour !== null || day !== null)) {
        const parse = (v: string) =>
          v.trim() === "" ? null : Math.max(0, Math.round(Number(v)));
        await api.put(`/accounts/${account.id}/limits`, {
          send_per_hour: parse(hourValue),
          send_per_day: parse(dayValue),
        });
      }
    },
    onSuccess: () => {
      toast.success("Saved");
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
        <SheetTitle>{account.address}</SheetTitle>
        <SheetDescription>
          {self
            ? "Your own role and status can only be changed by another admin."
            : "Changes apply at once."}
        </SheetDescription>
      </SheetHeader>
      <div className="space-y-5 p-5">
        <div className="space-y-2">
          <Label htmlFor="edit-name">Name</Label>
          <Input
            id="edit-name"
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="edit-quota">Storage limit</Label>
          <div className="flex items-center gap-2">
            <Input
              id="edit-quota"
              type="number"
              min="0"
              step="0.5"
              className="w-28"
              value={quota}
              onChange={(e) => setQuota(e.target.value)}
              placeholder="None"
            />
            <span className="text-sm text-muted-foreground">
              GB · {bytes(account.used_bytes)} used
            </span>
          </div>
        </div>
        {full && (
          <fieldset className="space-y-2">
            <legend className="text-sm font-medium">
              Sending to other servers
            </legend>
            <div className="grid grid-cols-2 gap-3">
              {(
                [
                  [
                    "edit-hour",
                    "Per hour",
                    hourValue,
                    setHour,
                    limits.data?.usage.sent_hour,
                    "in the last hour",
                  ],
                  [
                    "edit-day",
                    "Per day",
                    dayValue,
                    setDay,
                    limits.data?.usage.sent_day,
                    "today",
                  ],
                ] as const
              ).map(([id, label, value, set, sent, when]) => (
                <div key={id} className="space-y-1.5">
                  <Label htmlFor={id} className="text-xs text-muted-foreground">
                    {label}
                  </Label>
                  <Input
                    id={id}
                    type="number"
                    min="0"
                    className="tabular-nums"
                    value={value}
                    onChange={(e) => set(e.target.value)}
                    placeholder="Server default"
                  />
                  {sent !== undefined && (
                    <p className="text-xs text-muted-foreground tabular-nums">
                      {sent} sent {when}
                    </p>
                  )}
                </div>
              ))}
            </div>
            <p className="text-xs text-muted-foreground">
              Recipients on other servers. Empty uses the server default; 0
              means no limit.
            </p>
          </fieldset>
        )}
        {full && (
          <label className="flex items-start justify-between gap-4 rounded-lg border p-3">
            <span className="space-y-0.5">
              <span className="block text-sm font-medium">Admin</span>
              <span className="block text-xs text-muted-foreground">
                Can manage domains, accounts and this server.
              </span>
            </span>
            <Switch
              checked={admin}
              onCheckedChange={setAdmin}
              disabled={self}
            />
          </label>
        )}
        {full &&
          !admin &&
          !account.resource &&
          (domains.data?.length ?? 0) > 0 && (
            <fieldset className="space-y-2">
              <legend className="text-sm font-medium">Domain admin for</legend>
              <div className="divide-y rounded-lg border">
                {domains.data?.map((d) => (
                  <label
                    key={d.name}
                    className="flex cursor-pointer items-center gap-3 px-3 py-2.5 text-sm"
                  >
                    <input
                      type="checkbox"
                      className="size-4 accent-primary"
                      checked={manages.includes(d.name)}
                      onChange={(e) =>
                        setManages((m) =>
                          e.target.checked
                            ? [...m, d.name]
                            : m.filter((x) => x !== d.name),
                        )
                      }
                    />
                    {d.name}
                  </label>
                ))}
              </div>
              <p className="text-xs text-muted-foreground">
                They can add and change accounts and aliases on these domains,
                but not admins, other domains or the server.
              </p>
            </fieldset>
          )}
        <label className="flex items-start justify-between gap-4 rounded-lg border p-3">
          <span className="space-y-0.5">
            <span className="block text-sm font-medium">Can sign in</span>
            <span className="block text-xs text-muted-foreground">
              Turned off, the account keeps its mail but can't sign in anywhere.
            </span>
          </span>
          <Switch
            checked={enabled}
            onCheckedChange={setEnabled}
            disabled={self}
          />
        </label>
        {full && (
          <div className="space-y-2">
            <p className="text-sm font-medium">TLS with other servers</p>
            <TlsChoices
              path={`/accounts/${account.id}/tls`}
              queryKey={["tls", "account", account.id]}
            />
            <p className="text-xs text-muted-foreground">
              These two switches save as you flip them.
            </p>
          </div>
        )}
      </div>
      <SheetFooter className="flex-row justify-end border-t">
        <Button type="button" variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={save.isPending}>
          Save changes
        </Button>
      </SheetFooter>
    </form>
  );
}
