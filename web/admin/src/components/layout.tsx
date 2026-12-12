import { ActivityIcon, AtSignIcon, GlobeIcon, LayoutDashboardIcon, LogOutIcon, MenuIcon, ShieldCheckIcon, UsersIcon } from "lucide-react";
import { useState } from "react";
import { NavLink, Outlet, useNavigate } from "react-router";

import { Logo } from "@/components/logo";
import { Button } from "@/components/ui/button";
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet";
import type { Me } from "@/lib/api";
import { useSignOut } from "@/lib/session";
import { cn } from "@/lib/utils";

const adminLinks = [
  { to: "/", label: "Overview", icon: LayoutDashboardIcon, end: true },
  { to: "/domains", label: "Domains", icon: GlobeIcon },
  { to: "/accounts", label: "Accounts", icon: UsersIcon },
  { to: "/aliases", label: "Aliases", icon: AtSignIcon },
  { to: "/audit", label: "Activity", icon: ActivityIcon },
];

function Nav({ me, onNavigate }: { me: Me; onNavigate?: () => void }) {
  const signOut = useSignOut();
  const navigate = useNavigate();
  const links = me.role === "admin" ? adminLinks : [];
  const initials = (me.display_name || me.address).slice(0, 1).toUpperCase();
  return (
    <div className="flex h-full flex-col">
      <div className="flex h-14 items-center px-5">
        <Logo />
      </div>
      <nav className="flex-1 space-y-0.5 px-3 py-2" aria-label="Main">
        {links.length > 0 && <p className="px-2 pt-2 pb-1.5 text-xs font-medium text-muted-foreground">Server</p>}
        {links.map(({ to, label, icon: Icon, end }) => (
          <NavLink
            key={to}
            to={to}
            end={end}
            onClick={onNavigate}
            className={({ isActive }) =>
              cn(
                "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground/85 transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
                isActive && "bg-sidebar-accent font-medium text-sidebar-foreground",
              )
            }
          >
            <Icon className="size-4 opacity-70" />
            {label}
          </NavLink>
        ))}
        <p className="px-2 pt-5 pb-1.5 text-xs font-medium text-muted-foreground">You</p>
        <NavLink
          to="/security"
          onClick={onNavigate}
          className={({ isActive }) =>
            cn(
              "flex items-center gap-2.5 rounded-md px-2 py-1.5 text-sm text-sidebar-foreground/85 transition-colors hover:bg-sidebar-accent hover:text-sidebar-foreground",
              isActive && "bg-sidebar-accent font-medium text-sidebar-foreground",
            )
          }
        >
          <ShieldCheckIcon className="size-4 opacity-70" />
          Sign-in and security
        </NavLink>
      </nav>
      <div className="flex items-center gap-3 border-t border-sidebar-border px-4 py-3">
        <span className="grid size-8 shrink-0 place-items-center rounded-full bg-primary/12 text-sm font-medium text-primary">
          {initials}
        </span>
        <div className="min-w-0 flex-1 leading-tight">
          <p className="truncate text-sm font-medium">{me.display_name || me.address.split("@")[0]}</p>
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
  const [open, setOpen] = useState(false);
  return (
    <div className="min-h-svh lg:grid lg:grid-cols-[15.5rem_1fr]">
      <aside className="sticky top-0 hidden h-svh border-r border-sidebar-border bg-sidebar lg:block">
        <Nav me={me} />
      </aside>
      <div className="flex h-14 items-center gap-2 border-b px-4 lg:hidden">
        <Button variant="ghost" size="icon-sm" aria-label="Open menu" onClick={() => setOpen(true)}>
          <MenuIcon />
        </Button>
        <Logo />
      </div>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent side="left" className="w-64 bg-sidebar p-0">
          <SheetTitle className="sr-only">Menu</SheetTitle>
          <Nav me={me} onNavigate={() => setOpen(false)} />
        </SheetContent>
      </Sheet>
      <main className="min-w-0 px-5 py-8 sm:px-8 lg:px-12 lg:py-10">
        <div className="mx-auto max-w-5xl">
          <Outlet />
        </div>
      </main>
    </div>
  );
}
