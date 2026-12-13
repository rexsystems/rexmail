import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowRightIcon, Trash2Icon } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { toast } from "sonner";

import { Empty, PageHeader } from "@/components/page";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { api, type Alias } from "@/lib/api";

export function AliasesPage() {
  const client = useQueryClient();
  const { data, isLoading } = useQuery({ queryKey: ["aliases"], queryFn: () => api.get<Alias[]>("/aliases") });
  const [address, setAddress] = useState("");
  const [target, setTarget] = useState("");
  // The search window links to one alias with ?q=.
  const [params] = useSearchParams();
  const asked = params.get("q") ?? "";
  const [filter, setFilter] = useState(asked);
  useEffect(() => setFilter(asked), [asked]);
  const shown = (data ?? []).filter((a) => `${a.address} ${a.target}`.toLowerCase().includes(filter.trim().toLowerCase()));

  const refresh = () => {
    client.invalidateQueries({ queryKey: ["aliases"] });
    client.invalidateQueries({ queryKey: ["overview"] });
    client.invalidateQueries({ queryKey: ["accounts"] });
  };
  const add = useMutation({
    mutationFn: () => api.post("/aliases", { address: address.trim(), target: target.trim() }),
    onSuccess: () => {
      toast.success(`${address.trim()} now delivers to ${target.trim()}`);
      setAddress("");
      setTarget("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (a: string) => api.del(`/aliases/${encodeURIComponent(a)}`),
    onSuccess: (_, a) => {
      toast.success(`${a} removed`);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  return (
    <>
      <PageHeader title="Aliases" description="Extra addresses that deliver into an existing mailbox, such as hello@ or billing@." />

      <form
        className="mb-6 grid items-end gap-3 rounded-lg border bg-card p-4 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)_auto]"
        onSubmit={(e) => {
          e.preventDefault();
          add.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="alias-address">Alias</Label>
          <Input id="alias-address" type="email" required placeholder="hello@example.com" value={address} onChange={(e) => setAddress(e.target.value)} />
        </div>
        <ArrowRightIcon className="mb-2.5 hidden size-4 text-muted-foreground sm:block" />
        <div className="space-y-2">
          <Label htmlFor="alias-target">Delivers to</Label>
          <Input id="alias-target" type="email" required placeholder="ana@example.com" value={target} onChange={(e) => setTarget(e.target.value)} />
        </div>
        <Button type="submit" disabled={add.isPending}>
          Add alias
        </Button>
      </form>

      {isLoading ? (
        <Skeleton className="h-40 w-full" />
      ) : !data?.length ? (
        <Empty title="No aliases yet">Mail to an alias lands in the mailbox it points to.</Empty>
      ) : (
        <>
        {(data.length > 8 || filter || asked) && (
          <Input className="mb-3 max-w-xs" aria-label="Filter aliases" placeholder="Filter by address" value={filter} onChange={(e) => setFilter(e.target.value)} />
        )}
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>Alias</TableHead>
                <TableHead>Delivers to</TableHead>
                <TableHead className="w-12" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {shown.map((a) => (
                <TableRow key={a.address}>
                  <TableCell className="font-medium">{a.address}</TableCell>
                  <TableCell className="text-muted-foreground">{a.target}</TableCell>
                  <TableCell>
                    <Button variant="ghost" size="icon-sm" aria-label={`Remove ${a.address}`} title="Remove" onClick={() => remove.mutate(a.address)}>
                      <Trash2Icon />
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
        </>
      )}
    </>
  );
}
