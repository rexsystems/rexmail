import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
import { api } from "@/lib/api";
import { date } from "@/lib/format";

interface ForwardingHost {
  id: number;
  host: string;
  kind: "address" | "name";
  filter_spam: boolean;
  note: string;
  created_at: number;
  /** For a hostname, the addresses it has now. */
  addresses: string[] | null;
}

export function ForwardingPage() {
  const client = useQueryClient();
  const list = useQuery({
    queryKey: ["forwarding-hosts"],
    queryFn: () => api.get<ForwardingHost[]>("/forwarding-hosts"),
  });
  const refresh = () =>
    client.invalidateQueries({ queryKey: ["forwarding-hosts"] });
  const [host, setHost] = useState("");
  const [note, setNote] = useState("");
  const [filterSpam, setFilterSpam] = useState(true);

  const add = useMutation({
    mutationFn: () =>
      api.post<ForwardingHost>("/forwarding-hosts", {
        host: host.trim(),
        note: note.trim(),
        filter_spam: filterSpam,
      }),
    onSuccess: (h) => {
      toast.success(`${h.host} added`);
      setHost("");
      setNote("");
      setFilterSpam(true);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const change = useMutation({
    mutationFn: (h: ForwardingHost) =>
      api.patch(`/forwarding-hosts/${h.id}`, {
        filter_spam: h.filter_spam,
        note: h.note,
      }),
    onSuccess: (_, h) => {
      toast.success(
        `Spam filter ${h.filter_spam ? "on" : "off"} for ${h.host}`,
      );
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (h: ForwardingHost) => api.del(`/forwarding-hosts/${h.id}`),
    onSuccess: (_, h) => {
      toast.success(`${h.host} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  return (
    <>
      <PageHeader
        title="Forwarding hosts"
        description="Servers that pass mail on to this one, like a backup MX or a list server you run. Forwarded mail fails SPF through no fault of its sender, so mail from these hosts skips the checks on the sending server."
      />

      <form
        className="mb-6 grid items-end gap-3 rounded-lg border bg-card p-4 sm:grid-cols-[minmax(0,1.6fr)_minmax(0,1.4fr)_auto_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="fh-host">Host</Label>
          <Input
            id="fh-host"
            required
            placeholder="mx2.example.net or 192.0.2.0/24"
            value={host}
            onChange={(e) => setHost(e.target.value)}
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="fh-note">Note</Label>
          <Input
            id="fh-note"
            placeholder="Optional"
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
        <label className="flex h-9 items-center gap-2 text-sm">
          <Switch checked={filterSpam} onCheckedChange={setFilterSpam} />
          Still filter spam
        </label>
        <Button type="submit" disabled={add.isPending || !host.trim()}>
          Add host
        </Button>
        <p className="text-xs text-muted-foreground sm:col-span-4">
          A hostname is looked up again every few minutes. Networks can be as
          wide as a /16 for IPv4 or a /32 for IPv6. Turn the spam filter off
          only for a host that filters mail itself.
        </p>
      </form>

      {list.isLoading || !list.data ? (
        <Skeleton className="h-40 w-full" />
      ) : list.data.length === 0 ? (
        <Empty title="No forwarding hosts">
          Every server is checked the same way until you add one.
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Host</TableHead>
                <TableHead>Addresses now</TableHead>
                <TableHead>Note</TableHead>
                <TableHead>Spam filter</TableHead>
                <TableHead>Added</TableHead>
                <TableHead className="w-12" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.data.map((h) => (
                <TableRow key={h.id}>
                  <TableCell>
                    <Mono className="font-medium">{h.host}</Mono>
                  </TableCell>
                  <TableCell className="text-sm">
                    {h.kind === "address" ? (
                      <span className="text-muted-foreground">
                        Exactly as written
                      </span>
                    ) : h.addresses?.length ? (
                      <Mono className="text-xs">{h.addresses.join(", ")}</Mono>
                    ) : (
                      <span className="text-destructive">
                        Doesn't resolve right now
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {h.note}
                  </TableCell>
                  <TableCell>
                    <label className="flex items-center gap-2 text-sm">
                      <Switch
                        aria-label={`Spam filter for ${h.host}`}
                        checked={h.filter_spam}
                        disabled={change.isPending}
                        onCheckedChange={(v) =>
                          change.mutate({ ...h, filter_spam: v })
                        }
                      />
                      {h.filter_spam ? "On" : "Off"}
                    </label>
                  </TableCell>
                  <TableCell className="text-sm text-muted-foreground">
                    {date(h.created_at)}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="icon"
                      aria-label={`Remove ${h.host}`}
                      onClick={() => remove.mutate(h)}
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
