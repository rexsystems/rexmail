// Snoozing: a menu of handy times, worked out in the browser's own time
// zone, and a date and time picker for anything else. The server only
// ever gets a Unix time.

import { CalendarClockIcon } from "lucide-react";
import { useState } from "react";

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
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu";
import { Input } from "@/components/ui/input";

export interface SnoozeOption {
  label: string;
  at: Date;
}

function daysFrom(d: Date, days: number, hour: number): Date {
  const x = new Date(d);
  x.setDate(x.getDate() + days);
  x.setHours(hour, 0, 0, 0);
  return x;
}

/** Later today (in three hours), tomorrow morning, the weekend and next
 *  week, each at 08:00 local time. Times that come out the same are shown
 *  once. */
export function snoozeOptions(now = new Date()): SnoozeOption[] {
  const later = new Date(now.getTime() + 3 * 3600_000);
  later.setSeconds(0, 0);
  const day = now.getDay(); // 0 is Sunday
  let saturday = daysFrom(now, (6 - day + 7) % 7, 8);
  if (saturday <= now) saturday = daysFrom(saturday, 7, 8);
  const monday = daysFrom(now, (1 - day + 7) % 7 || 7, 8);
  const all: SnoozeOption[] = [
    { label: "Later today", at: later },
    { label: "Tomorrow", at: daysFrom(now, 1, 8) },
    {
      label: day === 0 || day === 6 ? "Next weekend" : "This weekend",
      at: saturday,
    },
    { label: "Next week", at: monday },
  ];
  const seen = new Set<number>();
  return all.filter((o) => {
    const t = o.at.getTime();
    if (seen.has(t)) return false;
    seen.add(t);
    return true;
  });
}

export function unix(d: Date): number {
  return Math.floor(d.getTime() / 1000);
}

/** Short and still clear: the time today, the weekday within a week,
 *  the date after that. */
export function snoozeTime(at: Date | number, now = new Date()): string {
  const d = typeof at === "number" ? new Date(at * 1000) : at;
  const time = d.toLocaleTimeString(undefined, {
    hour: "numeric",
    minute: "2-digit",
  });
  if (d.toDateString() === now.toDateString()) return time;
  if (d.getTime() - now.getTime() < 6 * 86400_000) {
    return `${d.toLocaleDateString(undefined, { weekday: "short" })} ${time}`;
  }
  return `${d.toLocaleDateString(undefined, {
    day: "numeric",
    month: "short",
    ...(d.getFullYear() === now.getFullYear() ? {} : { year: "numeric" }),
  })}, ${time}`;
}

/** A date as a datetime-local input wants it, in local time. */
function localInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}`;
}

export function SnoozeMenu({
  trigger,
  onSnooze,
  open,
  onOpenChange,
}: {
  trigger: React.ReactNode;
  onSnooze: (until: number) => void;
  open?: boolean;
  onOpenChange?: (open: boolean) => void;
}) {
  const [picking, setPicking] = useState(false);
  const [value, setValue] = useState("");
  const options = snoozeOptions();
  const picked = value ? new Date(value) : null;
  const valid = !!picked && !Number.isNaN(picked.getTime()) && picked > new Date();
  return (
    <>
      <DropdownMenu open={open} onOpenChange={onOpenChange}>
        <DropdownMenuTrigger asChild>{trigger}</DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="w-64">
          <DropdownMenuLabel className="text-xs font-normal text-muted-foreground">
            Snooze until
          </DropdownMenuLabel>
          {options.map((o) => (
            <DropdownMenuItem key={o.label} onSelect={() => onSnooze(unix(o.at))}>
              <span className="flex-1">{o.label}</span>
              <span className="text-xs text-muted-foreground tabular-nums">
                {snoozeTime(o.at)}
              </span>
            </DropdownMenuItem>
          ))}
          <DropdownMenuSeparator />
          <DropdownMenuItem
            onSelect={() => {
              setValue(localInput(options[1]?.at ?? new Date()));
              setPicking(true);
            }}
          >
            <CalendarClockIcon />
            Pick a date and time
          </DropdownMenuItem>
        </DropdownMenuContent>
      </DropdownMenu>
      <AlertDialog open={picking} onOpenChange={setPicking}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Snooze until</AlertDialogTitle>
            <AlertDialogDescription>
              The mail comes back unread, at the top, at this time.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <Input
            type="datetime-local"
            aria-label="Date and time"
            value={value}
            min={localInput(new Date())}
            onChange={(e) => setValue(e.target.value)}
          />
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction
              disabled={!valid}
              onClick={() => picked && onSnooze(unix(picked))}
            >
              Snooze
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
