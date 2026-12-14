import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlarmClockIcon,
  BellIcon,
  CalendarDaysIcon,
  CalendarClockIcon,
  ClockFadingIcon,
  SignpostIcon,
  DatabaseBackupIcon,
  ForwardIcon,
  GaugeIcon,
  ImportIcon,
  LockIcon,
  ActivityIcon,
  BookTextIcon,
  SearchIcon,
  ServerIcon,
  DoorOpenIcon,
  ArchiveIcon,
  AtSignIcon,
  EllipsisIcon,
  FileTextIcon,
  FolderIcon,
  GlobeIcon,
  InboxIcon,
  LayoutDashboardIcon,
  LogOutIcon,
  MenuIcon,
  PencilLineIcon,
  PlusIcon,
  ScrollTextIcon,
  SendIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  MailCheckIcon,
  Trash2Icon,
  UsersIcon,
  WaypointsIcon,
  WebhookIcon,
  FileKeyIcon,
  MegaphoneIcon,
  KeyRoundIcon,
  ShieldBanIcon,
  ShieldXIcon,
  SparklesIcon,
} from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router";
import { toast } from "sonner";

import { Logo } from "@/components/logo";
import { Meter } from "@/components/meter";
import { ComposeProvider, useCompose } from "@/components/mail/compose";
import { SearchProvider, useSearch } from "@/components/search";
import { ShareFolderSheet } from "@/components/mail/share-folder";
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog";
import { Button } from "@/components/ui/button";
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import { api, type Me } from "@/lib/api";
import { bytes } from "@/lib/format";
import { type Folder, folderLabel, type Role, useFolders } from "@/lib/mail";
import { useNotificationClicks } from "@/lib/push";
import { useSignOut } from "@/lib/session";
import { useScheduled } from "@/pages/scheduled";
import { cn } from "@/lib/utils";

const adminLinks = [
  { to: "/", label: "Overview", icon: LayoutDashboardIcon, end: true },
  { to: "/domains", label: "Domains", icon: GlobeIcon },
  { to: "/dmarc", label: "DMARC reports", icon: MailCheckIcon },
  { to: "/accounts", label: "Accounts", icon: UsersIcon },
  { to: "/aliases", label: "Aliases", icon: AtSignIcon },
  { to: "/addresses", label: "Address rules", icon: SignpostIcon },
  { to: "/resources", label: "Rooms and equipment", icon: DoorOpenIcon },
  { to: "/relays", label: "Relay hosts", icon: WaypointsIcon },
  { to: "/forwarding", label: "Forwarding hosts", icon: ServerIcon },
  { to: "/limits", label: "Quotas and limits", icon: GaugeIcon },
  { to: "/tls", label: "TLS between servers", icon: LockIcon },
  { to: "/spam/server", label: "Spam and quarantine", icon: ShieldBanIcon },
  { to: "/backups", label: "Backups", icon: DatabaseBackupIcon },
  { to: "/logs", label: "Logs", icon: ScrollTextIcon },
  { to: "/audit", label: "Activity", icon: ActivityIcon },
];

/** What a domain admin gets: their domains, accounts and aliases. */
const domainAdminLinks = adminLinks.filter((l) =>
  [
    "/domains",
    "/dmarc",
    "/accounts",
    "/aliases",
    "/addresses",
    "/resources",
    "/limits",
  ].includes(l.to),
);

const roleIcons: Record<Role, typeof InboxIcon> = {
  inbox: InboxIcon,
  snoozed: AlarmClockIcon,
  drafts: FileTextIcon,
  sent: SendIcon,
  archive: ArchiveIcon,
  junk: ShieldAlertIcon,
  trash: Trash2Icon,
};

const linkClass = ({ isActive }: { isActive: boolean }) =>
  cn(
    "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground/85 transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
    isActive && "bg-sidebar-accent font-medium text-sidebar-foreground",
  );

const shortcut = /Mac|iPhone|iPad/.test(navigator.platform) ? "⌘K" : "Ctrl K";

type FolderDialog =
  | { kind: "new" }
  | { kind: "rename"; folder: Folder }
  | { kind: "delete"; folder: Folder }
  | null;

interface Usage {
  used_bytes: number;
  quota_bytes: number;
  domain_used_bytes: number;
  domain_quota_bytes: number;
}

/** How full the mailbox is, under the folders. */
function StorageUsage() {
  const usage = useQuery({
    queryKey: ["mail", "usage"],
    queryFn: () => api.get<Usage>("/me/usage"),
    refetchInterval: 60_000,
  });
  const u = usage.data;
  if (!u) return null;
  const [used, max] = u.quota_bytes
    ? [u.used_bytes, u.quota_bytes]
    : [u.domain_used_bytes, u.domain_quota_bytes];
  const full = max > 0 && used >= max;
  return (
    <div className="mx-2 mt-5 space-y-1.5 border-t border-sidebar-border pt-3">
      <p className="flex justify-between text-xs text-muted-foreground">
        <span>{u.quota_bytes || !max ? "Storage" : "Domain storage"}</span>
        <span className="tabular-nums">
          {bytes(used)}
          {max > 0 && ` of ${bytes(max)}`}
        </span>
      </p>
      {max > 0 && <Meter used={used} max={max} />}
      {full && (
        <p className="text-xs text-destructive">
          Full. New mail from other servers waits until you delete some.
        </p>
      )}
    </div>
  );
}

function MailNav({ onNavigate }: { onNavigate?: () => void }) {
  const folders = useFolders();
  const client = useQueryClient();
  const navigate = useNavigate();
  const [dialog, setDialog] = useState<FolderDialog>(null);
  const [sharing, setSharing] = useState<Folder | null>(null);
  const [name, setName] = useState("");

  const save = useMutation({
    mutationFn: async () => {
      if (dialog?.kind === "new")
        return api.post<Folder>("/mail/mailboxes", { name: name.trim() });
      if (dialog?.kind === "rename")
        return api.patch(`/mail/mailboxes/${dialog.folder.id}`, {
          name: name.trim(),
        });
      if (dialog?.kind === "delete")
        return api.del(`/mail/mailboxes/${dialog.folder.id}`);
    },
    onSuccess: () => {
      if (dialog?.kind === "delete") {
        toast(`Deleted ${dialog.folder.name}`);
        navigate("/mail");
      }
      setDialog(null);
      client.invalidateQueries({ queryKey: ["mail"] });
    },
    onError: (e) => toast.error(e.message),
  });

  const scheduled = useScheduled();
  const waiting = scheduled.data?.scheduled.length ?? 0;
  const list = folders.data ?? [];
  const special = list.filter((f) => f.role);
  const custom = list.filter((f) => !f.role && !f.owner);
  const shared = list.filter((f) => f.owner);
  const owners = [...new Set(shared.map((f) => f.owner!))];
  const row = (f: Folder) => {
    const Icon = f.role ? roleIcons[f.role] : FolderIcon;
    const count =
      f.role === "drafts" || f.role === "snoozed"
        ? f.total
        : f.role === "trash" || f.role === "sent"
          ? 0
          : f.unread;
    return (
      <div key={f.id} className="group relative">
        <NavLink
          to={`/mail/${f.id}`}
          onClick={onNavigate}
          className={linkClass}
        >
          <Icon className="size-4 opacity-70" />
          <span className="min-w-0 flex-1 truncate">{folderLabel(f)}</span>
          {count > 0 && (
            <span
              className={cn(
                "text-xs tabular-nums",
                f.role === "inbox"
                  ? "font-semibold text-primary"
                  : "text-muted-foreground",
                !f.role && "group-hover:invisible",
              )}
            >
              {count}
            </span>
          )}
        </NavLink>
        {!f.owner && (
          <DropdownMenu>
            <DropdownMenuTrigger asChild>
              <button
                type="button"
                aria-label={`Options for ${f.name}`}
                className="absolute top-1/2 right-1 -translate-y-1/2 rounded-sm p-1 text-muted-foreground opacity-0 group-hover:opacity-100 hover:text-foreground focus-visible:opacity-100 data-[state=open]:opacity-100"
              >
                <EllipsisIcon className="size-3.5" />
              </button>
            </DropdownMenuTrigger>
            <DropdownMenuContent align="start">
              <DropdownMenuItem onSelect={() => setSharing(f)}>
                Share
              </DropdownMenuItem>
              {!f.role && (
                <>
                  <DropdownMenuItem
                    onSelect={() => {
                      setName(f.name);
                      setDialog({ kind: "rename", folder: f });
                    }}
                  >
                    Rename
                  </DropdownMenuItem>
                  <DropdownMenuItem
                    variant="destructive"
                    onSelect={() => setDialog({ kind: "delete", folder: f })}
                  >
                    Delete
                  </DropdownMenuItem>
                </>
              )}
            </DropdownMenuContent>
          </DropdownMenu>
        )}
      </div>
    );
  };

  return (
    <>
      <p className="px-2 pt-2 pb-1.5 text-xs font-medium text-muted-foreground">
        Mail
      </p>
      {special.map(row)}
      {waiting > 0 && (
        <NavLink to="/scheduled" onClick={onNavigate} className={linkClass}>
          <CalendarClockIcon className="size-4 opacity-70" />
          <span className="min-w-0 flex-1 truncate">Scheduled</span>
          <span className="text-xs text-muted-foreground tabular-nums">
            {waiting}
          </span>
        </NavLink>
      )}
      <div className="flex items-center justify-between px-2 pt-4 pb-1">
        <p className="text-xs font-medium text-muted-foreground">Folders</p>
        <button
          type="button"
          aria-label="New folder"
          title="New folder"
          onClick={() => {
            setName("");
            setDialog({ kind: "new" });
          }}
          className="rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
        >
          <PlusIcon className="size-3.5" />
        </button>
      </div>
      {custom.map(row)}
      {custom.length === 0 && (
        <p className="px-2 py-1 text-xs text-muted-foreground">None yet</p>
      )}
      {owners.length > 0 && (
        <>
          <p className="px-2 pt-4 pb-1 text-xs font-medium text-muted-foreground">
            Shared with me
          </p>
          {owners.map((o) => (
            <div key={o}>
              <p
                className="truncate px-2 pt-1 pb-0.5 text-[11px] text-muted-foreground/80"
                title={o}
              >
                {o}
              </p>
              {shared.filter((f) => f.owner === o).map(row)}
            </div>
          ))}
        </>
      )}
      <StorageUsage />
      <ShareFolderSheet folder={sharing} onClose={() => setSharing(null)} />

      <AlertDialog
        open={dialog !== null}
        onOpenChange={(o) => !o && setDialog(null)}
      >
        <AlertDialogContent>
          <form
            className="contents"
            onSubmit={(e) => {
              e.preventDefault();
              save.mutate();
            }}
          >
            <AlertDialogTitle>
              {dialog?.kind === "new"
                ? "New folder"
                : dialog?.kind === "rename"
                  ? "Rename folder"
                  : `Delete ${dialog?.folder.name}?`}
            </AlertDialogTitle>
            {dialog?.kind === "delete" ? (
              <AlertDialogDescription>
                {dialog.folder.total > 0
                  ? `Its ${dialog.folder.total} ${dialog.folder.total === 1 ? "message goes" : "messages go"} with it, and this can't be undone.`
                  : "The folder is empty."}
              </AlertDialogDescription>
            ) : (
              <>
                <AlertDialogDescription className="sr-only">
                  Folder name
                </AlertDialogDescription>
                <Input
                  autoFocus
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Folder name"
                  aria-label="Folder name"
                  maxLength={200}
                />
              </>
            )}
            <AlertDialogFooter>
              <AlertDialogCancel type="button">Cancel</AlertDialogCancel>
              <AlertDialogAction
                type="submit"
                destructive={dialog?.kind === "delete"}
                disabled={
                  save.isPending || (dialog?.kind !== "delete" && !name.trim())
                }
                onClick={(e) => {
                  e.preventDefault();
                  save.mutate();
                }}
              >
                {dialog?.kind === "new"
                  ? "Create"
                  : dialog?.kind === "rename"
                    ? "Rename"
                    : "Delete"}
              </AlertDialogAction>
            </AlertDialogFooter>
          </form>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}

function Nav({ me, onNavigate }: { me: Me; onNavigate?: () => void }) {
  const signOut = useSignOut();
  const navigate = useNavigate();
  const compose = useCompose();
  const search = useSearch();
  const links =
    me.role === "admin"
      ? adminLinks
      : me.manages.length > 0
        ? domainAdminLinks
        : [];
  const initials = (me.display_name || me.address).slice(0, 1).toUpperCase();
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-14 items-center px-5">
        <Logo />
      </div>
      <div className="px-3 pb-2">
        <Button
          className="w-full justify-start"
          onClick={() => {
            onNavigate?.();
            compose.open();
          }}
        >
          <PencilLineIcon />
          Write
        </Button>
        <button
          type="button"
          onClick={() => {
            onNavigate?.();
            search();
          }}
          className="mt-2 flex h-9 w-full items-center gap-2 rounded-md border border-sidebar-border bg-background/60 px-3 text-sm text-muted-foreground transition-colors hover:text-foreground"
        >
          <SearchIcon className="size-4" />
          <span className="flex-1 text-left">Search</span>
          <kbd className="font-sans text-xs">{shortcut}</kbd>
        </button>
      </div>
      <nav
        className="min-h-0 flex-1 space-y-0.5 overflow-y-auto px-3 py-2"
        aria-label="Main"
      >
        <MailNav onNavigate={onNavigate} />
        {links.length > 0 && (
          <p className="px-2 pt-5 pb-1.5 text-xs font-medium text-muted-foreground">
            {me.role === "admin" ? "Server" : "Your domains"}
          </p>
        )}
        {links.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground/85 transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
                isActive &&
                  "bg-sidebar-accent font-medium text-sidebar-foreground",
              )
            }
          >
            <Icon className="size-4 opacity-70" />
            {label}
          </NavLink>
        ))}
        <p className="px-2 pt-5 pb-1.5 text-xs font-medium text-muted-foreground">
          You
        </p>
        <NavLink
          to="/security"
          onClick={onNavigate}
          className={({ isActive }) =>
            cn(
              "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground/85 transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
              isActive &&
                "bg-sidebar-accent font-medium text-sidebar-foreground",
            )
          }
        >
          <ShieldCheckIcon className="size-4 opacity-70" />
          Sign-in and security
        </NavLink>
        <NavLink
          to="/api-keys"
          onClick={onNavigate}
          className={({ isActive }) =>
            cn(
              "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground/85 transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
              isActive &&
                "bg-sidebar-accent font-medium text-sidebar-foreground",
            )
          }
        >
          <KeyRoundIcon className="size-4 opacity-70" />
          API keys
        </NavLink>
        <NavLink to="/api-docs" onClick={onNavigate} className={linkClass}>
          <BookTextIcon className="size-4 opacity-70" />
          API documentation
        </NavLink>
        <NavLink to="/calendars" onClick={onNavigate} className={linkClass}>
          <CalendarDaysIcon className="size-4 opacity-70" />
          Calendars and contacts
        </NavLink>
        <NavLink to="/import" onClick={onNavigate} className={linkClass}>
          <ImportIcon className="size-4 opacity-70" />
          Import mail
        </NavLink>
        <NavLink
          to="/temporary-addresses"
          onClick={onNavigate}
          className={linkClass}
        >
          <ClockFadingIcon className="size-4 opacity-70" />
          Temporary addresses
        </NavLink>
        <NavLink to="/filters" onClick={onNavigate} className={linkClass}>
          <ForwardIcon className="size-4 opacity-70" />
          Forwarding and filters
        </NavLink>
        <NavLink to="/ai" onClick={onNavigate} className={linkClass}>
          <SparklesIcon className="size-4 opacity-70" />
          AI help
        </NavLink>
        <NavLink to="/notifications" onClick={onNavigate} className={linkClass}>
          <BellIcon className="size-4 opacity-70" />
          Notifications
        </NavLink>
        <NavLink to="/webhooks" onClick={onNavigate} className={linkClass}>
          <WebhookIcon className="size-4 opacity-70" />
          Webhooks
        </NavLink>
        <NavLink to="/mailing-lists" onClick={onNavigate} className={linkClass}>
          <MegaphoneIcon className="size-4 opacity-70" />
          Mailing lists
        </NavLink>
        <NavLink to="/encryption-keys" onClick={onNavigate} className={linkClass}>
          <FileKeyIcon className="size-4 opacity-70" />
          Encryption keys
        </NavLink>
        <NavLink to="/spam" end onClick={onNavigate} className={linkClass}>
          <ShieldBanIcon className="size-4 opacity-70" />
          Spam filter
        </NavLink>
        <NavLink to="/quarantine" onClick={onNavigate} className={linkClass}>
          <ShieldXIcon className="size-4 opacity-70" />
          Quarantine
        </NavLink>
      </nav>
      <div className="flex items-center gap-3 border-t border-sidebar-border px-4 py-3">
        <span className="grid size-8 shrink-0 place-items-center rounded-full bg-primary/12 text-sm font-medium text-primary">
          {initials}
        </span>
        <div className="min-w-0 flex-1 leading-tight">
          <p className="truncate text-sm font-medium">
            {me.display_name || me.address.split("@")[0]}
          </p>
          <p className="truncate text-xs text-muted-foreground">{me.address}</p>
        </div>
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Sign out"
          title="Sign out"
          onClick={async () => {
            await signOut();
            navigate("/login");
          }}
        >
          <LogOutIcon />
        </Button>
      </div>
    </div>
  );
}

export function Layout({ me }: { me: Me }) {
  return (
    <ComposeProvider>
      <SearchProvider me={me}>
        <Shell me={me} />
      </SearchProvider>
    </ComposeProvider>
  );
}

function Shell({ me }: { me: Me }) {
  useNotificationClicks();
  const [open, setOpen] = useState(false);
  const search = useSearch();
  const mail = useLocation().pathname.startsWith("/mail");
  return (
    <div className="min-h-svh lg:grid lg:grid-cols-[15.5rem_1fr]">
      <aside className="sticky top-0 hidden h-svh border-r border-sidebar-border bg-sidebar lg:block">
        <Nav me={me} />
      </aside>
      <div className="flex h-14 items-center gap-2 border-b px-4 lg:hidden">
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Open menu"
          onClick={() => setOpen(true)}
        >
          <MenuIcon />
        </Button>
        <Logo />
        <Button
          variant="ghost"
          size="icon-sm"
          aria-label="Search"
          className="ml-auto"
          onClick={search}
        >
          <SearchIcon />
        </Button>
      </div>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="left" className="w-64 bg-sidebar p-0">
          <SheetTitle className="sr-only">Menu</SheetTitle>
          <Nav me={me} onNavigate={() => setOpen(false)} />
        </SheetContent>
      </Sheet>
      {mail ? (
        <main className="h-[calc(100svh-3.5rem)] min-w-0 overflow-hidden lg:h-svh">
          <Outlet />
        </main>
      ) : (
        <main className="min-w-0 px-5 py-8 sm:px-8 lg:px-12 lg:py-10">
          <div className="mx-auto max-w-5xl">
            <Outlet />
          </div>
        </main>
      )}
    </div>
  );
}
