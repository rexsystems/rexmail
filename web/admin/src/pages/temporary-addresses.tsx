import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Empty, Mono, PageHeader } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api } from "@/lib/api";
import { dateTime } from "@/lib/format";

interface TemporaryAlias {
  address: string;
  note: string;
  expires_at: number;
}

interface List {
  aliases: TemporaryAlias[];
  max: number;
  max_days: number;
}

const lengths = [
  { days: 1, label: "1 day" },
  { days: 7, label: "1 week" },
  { days: 30, label: "1 month" },
  { days: 90, label: "3 months" },
  { days: 365, label: "1 year" },
];

const selectClass =
  "h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

function left(unix: number) {
  const s = unix - Date.now() / 1000;
  if (s < 3600) return "less than an hour";
  if (s < 86400) return `${Math.round(s / 3600)} hours`;
  return `${Math.round(s / 86400)} days`;
}

export function TemporaryAddressesPage() {
  const client = useQueryClient();
  const list = useQuery({
    queryKey: ["temporary-aliases"],
    queryFn: () => api.get<List>("/me/temporary-aliases"),
  });
  const refresh = () =>
    client.invalidateQueries({ queryKey: ["temporary-aliases"] });
  const [days, setDays] = useState(30);
  const [note, setNote] = useState("");
  const add = useMutation({
    mutationFn: () =>
      api.post<TemporaryAlias>("/me/temporary-aliases", {
        days,
        note: note.trim(),
      }),
    onSuccess: (a) => {
      navigator.clipboard?.writeText(a.address).catch(() => {});
      toast.success(`${a.address} is ready and copied`);
      setNote("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (a: TemporaryAlias) =>
      api.del(`/me/temporary-aliases/${encodeURIComponent(a.address)}`),
    onSuccess: (_, a) => {
      toast.success(`${a.address} stopped`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const full = !!list.data && list.data.aliases.length >= list.data.max;
  return (
    <>
      <PageHeader
        title="Temporary addresses"
        description="Addresses that reach your inbox for a while and then stop. Give one to a shop or a sign-up form, and stop it early if it starts getting spam."
      />
      <form
        className="mb-6 grid items-end gap-3 rounded-lg border bg-card p-4 sm:grid-cols-[10rem_minmax(0,1fr)_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="ta-days">Works for</Label>
          <select
            id="ta-days"
            className={selectClass}
            value={days}
            onChange={(e) => setDays(Number(e.target.value))}
          >
            {lengths.map((l) => (
              <option key={l.days} value={l.days}>
                {l.label}
              </option>
            ))}
          </select>
        </div>
        <div className="space-y-2">
          <Label htmlFor="ta-note">What it's for</Label>
          <Input
            id="ta-note"
            placeholder="Optional, like the shop's name"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
        <Button type="submit" disabled={add.isPending || full}>
          New address
        </Button>
        {full && (
          <p className="text-xs text-muted-foreground sm:col-span-3">
            You have the most you can keep at once ({list.data?.max}). Stop one
            to make another.
          </p>
        )}
      </form>
      {list.isLoading || !list.data ? (
        <Skeleton className="h-32 w-full" />
      ) : list.data.aliases.length === 0 ? (
        <Empty title="No temporary addresses">
          Each one gets a random name on your domain.
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Address</TableHead>
                <TableHead>For</TableHead>
                <TableHead>Stops</TableHead>
                <TableHead className="w-24" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.data.aliases.map((a) => (
                <TableRow key={a.address}>
                  <TableCell>
                    <Mono className="font-medium">{a.address}</Mono>
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {a.note}
                  </TableCell>
                  <TableCell className="text-sm">
                    {dateTime(a.expires_at)}
                    <span className="block text-xs text-muted-foreground">
                      in {left(a.expires_at)}
                    </span>
                  </TableCell>
                  <TableCell className="text-right">
                    <CopyButton value={a.address} label={`Copy ${a.address}`} />
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Stop ${a.address}`}
                      onClick={() => remove.mutate(a)}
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
