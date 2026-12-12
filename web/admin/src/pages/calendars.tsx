import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BookUserIcon, CalendarDaysIcon, EllipsisIcon, PlusIcon, Share2Icon, Trash2Icon, UsersIcon } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Empty, Mono, PageHeader, Section } from "@/components/page";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Sheet, SheetContent, SheetDescription, SheetHeader, SheetTitle } from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { date } from "@/lib/format";

type Kind = "calendar" | "addressbook";

interface Share {
  account_id: number;
  address: string;
  writable: boolean;
  created_at: number;
}

interface Collection {
  id: number;
  kind: Kind;
  name: string;
  description: string;
  color: string;
  components: string[];
  items: number;
  path: string;
  shared_by: string | null;
  writable: boolean;
  shares: Share[];
}

interface Listing {
  collections: Collection[];
  server: string;
  principal: string;
}

const colors = ["#3b82f6", "#10b981", "#f59e0b", "#ef4444", "#8b5cf6", "#ec4899", "#14b8a6", "#64748b"];

const kindText: Record<Kind, { one: string; items: (n: number) => string; icon: typeof CalendarDaysIcon }> = {
  calendar: { one: "calendar", items: (n) => `${n} ${n === 1 ? "item" : "items"}`, icon: CalendarDaysIcon },
  addressbook: { one: "address book", items: (n) => `${n} ${n === 1 ? "contact" : "contacts"}`, icon: BookUserIcon },
};

type Dialog =
  | { kind: "new"; type: Kind }
  | { kind: "rename"; c: Collection }
  | { kind: "delete"; c: Collection }
  | { kind: "leave"; c: Collection }
  | null;

function useListing() {
  return useQuery({ queryKey: ["dav"], queryFn: () => api.get<Listing>("/dav/collections") });
}

export function CalendarsPage() {
  const client = useQueryClient();
  const { data, isLoading } = useListing();
  const [dialog, setDialog] = useState<Dialog>(null);
  const [sharing, setSharing] = useState<number | null>(null);
  const [name, setName] = useState("");
  const [color, setColor] = useState(colors[0]);

  const refresh = () => client.invalidateQueries({ queryKey: ["dav"] });
  const save = useMutation({
    mutationFn: async () => {
      if (dialog?.kind === "new") return api.post("/dav/collections", { kind: dialog.type, name: name.trim(), color: dialog.type === "calendar" ? color : "" });
      if (dialog?.kind === "rename")
        return api.patch(`/dav/collections/${dialog.c.id}`, { name: name.trim(), ...(dialog.c.kind === "calendar" ? { color } : {}) });
      if (dialog?.kind === "delete") return api.del(`/dav/collections/${dialog.c.id}`);
      if (dialog?.kind === "leave") return api.del(`/dav/shared/${dialog.c.id}`);
    },
    onSuccess: () => {
      if (dialog?.kind === "delete") toast(`Deleted ${dialog.c.name}`);
      if (dialog?.kind === "leave") toast(`Removed ${dialog.c.name} from your list`);
      setDialog(null);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const list = data?.collections ?? [];
  const open = (d: Dialog) => {
    if (d?.kind === "rename") {
      setName(d.c.name);
      setColor(d.c.color || colors[0]);
    } else {
      setName("");
      setColor(colors[0]);
    }
    setDialog(d);
  };
  const shared = list.find((c) => c.id === sharing && !c.shared_by) ?? null;

  const rows = (type: Kind) => {
    const items = list.filter((c) => c.kind === type);
    if (items.length === 0) {
      return <Empty title={`No ${kindText[type].one}s`}>Make one here or from your {type === "calendar" ? "calendar" : "contacts"} app.</Empty>;
    }
    return (
      <ul className="divide-y rounded-lg border bg-card">
        {items.map((c) => {
          const Icon = kindText[type].icon;
          return (
            <li key={c.id} className="flex items-center gap-3 px-4 py-3">
              {type === "calendar" ? (
                <span className="size-3 shrink-0 rounded-full border" style={{ backgroundColor: c.color || "transparent" }} aria-hidden />
              ) : (
                <Icon className="size-4 shrink-0 text-muted-foreground" />
              )}
              <div className="min-w-0 flex-1">
                <div className="flex flex-wrap items-center gap-2">
                  <p className="truncate text-sm font-medium">{c.name}</p>
                  {c.shared_by && <Badge variant="outline">From {c.shared_by}</Badge>}
                  {c.shared_by && !c.writable && <Badge variant="secondary">Read only</Badge>}
                  {c.shares.length > 0 && (
                    <Badge variant="secondary">
                      <UsersIcon />
                      Shared with {c.shares.length}
                    </Badge>
                  )}
                  {type === "calendar" && c.components.length === 1 && c.components[0] === "VTODO" && <Badge variant="outline">Tasks</Badge>}
                </div>
                <div className="mt-0.5 flex min-w-0 items-center gap-1 text-xs text-muted-foreground">
                  <span className="shrink-0">{kindText[type].items(c.items)} ·</span>
                  <Mono className="truncate text-xs">{c.path}</Mono>
                  <CopyButton value={`${location.origin}${c.path}`} label="Copy the address" />
                </div>
              </div>
              {!c.shared_by && (
                <Button variant="ghost" size="sm" onClick={() => setSharing(c.id)}>
                  <Share2Icon />
                  Share
                </Button>
              )}
              <DropdownMenu>
                <DropdownMenuTrigger asChild>
                  <Button variant="ghost" size="icon-sm" aria-label={`Options for ${c.name}`}>
                    <EllipsisIcon />
                  </Button>
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end">
                  {c.shared_by ? (
                    <DropdownMenuItem variant="destructive" onSelect={() => open({ kind: "leave", c })}>
                      Remove from my list
                    </DropdownMenuItem>
                  ) : (
                    <>
                      <DropdownMenuItem onSelect={() => open({ kind: "rename", c })}>Rename</DropdownMenuItem>
                      <DropdownMenuItem variant="destructive" onSelect={() => open({ kind: "delete", c })}>
                        Delete
                      </DropdownMenuItem>
                    </>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </li>
          );
        })}
      </ul>
    );
  };

  const editing = dialog?.kind === "new" || dialog?.kind === "rename";
  const editingType: Kind = dialog?.kind === "new" ? dialog.type : dialog?.kind === "rename" ? dialog.c.kind : "calendar";

  return (
    <>
      <PageHeader
        title="Calendars and contacts"
        description="Your calendars, task lists and address books, kept on this server and in sync with your phone and computer through CalDAV and CardDAV."
      />
      <div className="max-w-3xl">
        {isLoading ? (
          <Skeleton className="h-40 w-full" />
        ) : (
          <>
            <Section
              title="Calendars"
              className="border-t-0 pt-0"
              action={
                <Button size="sm" variant="outline" onClick={() => open({ kind: "new", type: "calendar" })}>
                  <PlusIcon />
                  New calendar
                </Button>
              }
            >
              {rows("calendar")}
            </Section>
            <Section
              title="Address books"
              action={
                <Button size="sm" variant="outline" onClick={() => open({ kind: "new", type: "addressbook" })}>
                  <PlusIcon />
                  New address book
                </Button>
              }
            >
              {rows("addressbook")}
            </Section>
            {data && <ConnectApps listing={data} />}
          </>
        )}
      </div>

      <AlertDialog open={editing} onOpenChange={(o) => !o && setDialog(null)}>
        <AlertDialogContent>
          <form
            className="grid gap-4"
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate();
            }}
          >
            <AlertDialogTitle>
              {dialog?.kind === "new" ? `New ${kindText[editingType].one}` : `Rename ${dialog?.kind === "rename" ? dialog.c.name : ""}`}
            </AlertDialogTitle>
            <div className="space-y-2">
              <Label htmlFor="dav-name">Name</Label>
              <Input id="dav-name" autoFocus required maxLength={200} value={name} onChange={(e) => setName(e.target.value)} />
            </div>
            {editingType === "calendar" && (
              <fieldset className="space-y-2">
                <legend className="text-sm font-medium">Color</legend>
                <div className="flex flex-wrap gap-2">
                  {colors.map((c) => (
                    <button
                      key={c}
                      type="button"
                      aria-label={c}
                      aria-pressed={color === c}
                      onClick={() => setColor(c)}
                      className="size-7 rounded-full border-2 border-transparent outline-offset-2 aria-pressed:border-foreground"
                      style={{ backgroundColor: c }}
                    />
                  ))}
                </div>
              </fieldset>
            )}
            <AlertDialogFooter>
              <AlertDialogCancel type="button">Cancel</AlertDialogCancel>
              <Button type="submit" disabled={save.isPending || !name.trim()}>
                {dialog?.kind === "new" ? "Make it" : "Save"}
              </Button>
            </AlertDialogFooter>
          </form>
        </AlertDialogContent>
      </AlertDialog>

      <AlertDialog open={dialog?.kind === "delete" || dialog?.kind === "leave"} onOpenChange={(o) => !o && setDialog(null)}>
        <AlertDialogContent>
          <AlertDialogTitle>
            {dialog?.kind === "leave" ? `Remove ${dialog.c.name} from your list?` : `Delete ${dialog?.kind === "delete" ? dialog.c.name : ""}?`}
          </AlertDialogTitle>
          <AlertDialogDescription>
            {dialog?.kind === "leave"
              ? `It stays with ${dialog.c.shared_by}; you just won't see it any more. They can share it with you again.`
              : dialog?.kind === "delete"
                ? `Everything in it goes too: ${kindText[dialog.c.kind].items(dialog.c.items)}. People you shared it with lose it as well. This can't be undone.`
                : ""}
          </AlertDialogDescription>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction destructive disabled={save.isPending} onClick={() => save.mutate()}>
              {dialog?.kind === "leave" ? "Remove" : "Delete"}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>

      <Sheet open={shared !== null} onOpenChange={(o) => !o && setSharing(null)}>
        <SheetContent className="sm:max-w-md">{shared && <SharePanel c={shared} onChange={refresh} />}</SheetContent>
      </Sheet>
    </>
  );
}

function SharePanel({ c, onChange }: { c: Collection; onChange: () => void }) {
  const [address, setAddress] = useState("");
  const [writable, setWritable] = useState(false);
  const add = useMutation({
    mutationFn: () => api.post(`/dav/collections/${c.id}/shares`, { address: address.trim(), writable }),
    onSuccess: () => {
      toast.success(`Shared with ${address.trim()}`);
      setAddress("");
      onChange();
    },
    onError: (e) => toast.error(e.message),
  });
  const change = useMutation({
    mutationFn: (s: Share) => api.post(`/dav/collections/${c.id}/shares`, { address: s.address, writable: !s.writable }),
    onSuccess: onChange,
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (s: Share) => api.del(`/dav/collections/${c.id}/shares/${s.account_id}`),
    onSuccess: onChange,
    onError: (e) => toast.error(e.message),
  });
  return (
    <>
      <SheetHeader>
        <SheetTitle>Share {c.name}</SheetTitle>
        <SheetDescription>
          People with an account on this server see it in their own {c.kind === "calendar" ? "calendar" : "contacts"} app, next to theirs.
        </SheetDescription>
      </SheetHeader>
      <div className="grid gap-6 px-4">
        <form
          className="grid gap-3"
          onSubmit={(e) => {
            e.preventDefault();
            add.mutate();
          }}
        >
          <div className="space-y-2">
            <Label htmlFor="share-with">Their address</Label>
            <Input id="share-with" type="email" required placeholder="someone@example.com" value={address} onChange={(e) => setAddress(e.target.value)} />
          </div>
          <label className="flex items-center justify-between gap-3 text-sm">
            <span>
              They may change things
              <span className="block text-xs text-muted-foreground">Otherwise they can only look.</span>
            </span>
            <Switch checked={writable} onCheckedChange={setWritable} />
          </label>
          <Button type="submit" disabled={add.isPending || !address.trim()}>
            Share
          </Button>
        </form>
        {c.shares.length > 0 && (
          <div className="space-y-2">
            <p className="text-sm font-medium">Shared with</p>
            <ul className="divide-y rounded-lg border">
              {c.shares.map((s) => (
                <li key={s.account_id} className="flex items-center gap-3 px-3 py-2.5">
                  <div className="min-w-0 flex-1">
                    <p className="truncate text-sm">{s.address}</p>
                    <p className="text-xs text-muted-foreground">Since {date(s.created_at)}</p>
                  </div>
                  <label className="flex items-center gap-2 text-xs text-muted-foreground">
                    Can change
                    <Switch checked={s.writable} disabled={change.isPending} onCheckedChange={() => change.mutate(s)} aria-label={`${s.address} may change things`} />
                  </label>
                  <Button variant="ghost" size="icon-sm" aria-label={`Stop sharing with ${s.address}`} title="Stop sharing" onClick={() => remove.mutate(s)}>
                    <Trash2Icon />
                  </Button>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </>
  );
}

function ConnectApps({ listing }: { listing: Listing }) {
  const host = new URL(listing.server).host;
  const rows: { label: string; value: string }[] = [
    { label: "Server", value: host },
    { label: "Address for Thunderbird and DAVx⁵", value: listing.server },
    { label: "Your principal", value: listing.principal },
  ];
  return (
    <Section
      title="Connect your apps"
      description={
        <>
          Sign in with your email address and an app password made for calendars and contacts on the{" "}
          <Link to="/security" className="underline underline-offset-2">
            sign-in and security
          </Link>{" "}
          page. Apps that ask only for the server find the rest themselves.
        </>
      }
    >
      <dl className="divide-y rounded-lg border bg-card text-sm">
        {rows.map((r) => (
          <div key={r.label} className="flex items-center gap-3 px-4 py-2.5">
            <dt className="w-56 shrink-0 text-muted-foreground">{r.label}</dt>
            <dd className="flex min-w-0 flex-1 items-center gap-1">
              <Mono className="truncate">{r.value}</Mono>
              <CopyButton value={r.value} />
            </dd>
          </div>
        ))}
      </dl>
      <ul className="mt-4 space-y-1.5 text-sm text-muted-foreground">
        <li>
          <span className="font-medium text-foreground">iPhone, iPad and Mac:</span> Settings → Calendar (or Contacts) → Accounts → Add Account → Other → CalDAV (or
          CardDAV) account, with the server above.
        </li>
        <li>
          <span className="font-medium text-foreground">Android:</span> DAVx⁵ → Login with URL and user name, with the address above.
        </li>
        <li>
          <span className="font-medium text-foreground">Thunderbird:</span> New Calendar → On the Network, or Address Book → Add CardDAV Address Book, with the address
          above.
        </li>
      </ul>
    </Section>
  );
}
