import { CopyButton } from "@/components/copy-button";

/** A password the server made up, shown this one time. */
export function SecretOnce({ value, note }: { value: string; note: string }) {
  return (
    <div className="space-y-2 rounded-lg border border-warning/40 bg-warning/8 p-4">
      <p className="text-sm font-medium">{note}</p>
      <div className="flex items-center gap-2 rounded-md border bg-card py-1 pr-1 pl-3">
        <code className="flex-1 truncate font-mono text-sm select-all">{value}</code>
        <CopyButton value={value} label="Copy password" />
      </div>
    </div>
  );
}
