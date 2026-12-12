import { cn } from "@/lib/utils";

/** A thin bar for how much of a limit is used: amber past 75%, red past 90%. */
export function Meter({
  used,
  max,
  className,
}: {
  used: number;
  max: number;
  className?: string;
}) {
  const pct = max > 0 ? Math.min(100, (used / max) * 100) : 0;
  return (
    <span
      role="meter"
      aria-valuemin={0}
      aria-valuemax={max}
      aria-valuenow={used}
      className={cn(
        "block h-1.5 overflow-hidden rounded-full bg-muted",
        className,
      )}
    >
      <span
        className={cn(
          "block h-full",
          pct > 90
            ? "bg-destructive"
            : pct > 75
              ? "bg-warning"
              : "bg-primary/70",
        )}
        style={{ width: `${pct}%` }}
      />
    </span>
  );
}
