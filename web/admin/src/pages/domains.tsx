import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { ChevronRightIcon, PlusIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { toast } from "sonner";

import { Empty, PageHeader } from "@/components/page";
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
import { useIsServerAdmin } from "@/lib/session";
import { api, type Domain } from "@/lib/api";
import { date } from "@/lib/format";

export function DomainsPage() {
  const client = useQueryClient();
  const full = useIsServerAdmin();
  const { data, isLoading } = useQuery({
    queryKey: ["domains"],
    queryFn: () => api.get<Domain[]>("/domains"),
  });
  const [adding, setAdding] = useState(false);
  const [name, setName] = useState("");
  const [removing, setRemoving] = useState<Domain | null>(null);

  const add = useMutation({
    mutationFn: (n: string) => api.post("/domains", { name: n }),
    onSuccess: (_, n) => {
      toast.success(`${n} added. Its DNS records are ready to copy.`);
      setName("");
      setAdding(false);
      client.invalidateQueries({ queryKey: ["domains"] });
      client.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => toast.error(e.message),
  });

  const remove = useMutation({
    mutationFn: (n: string) => api.del(`/domains/${encodeURIComponent(n)}`),
    onSuccess: (_, n) => {
      toast.success(`${n} removed`);
      client.invalidateQueries({ queryKey: ["domains"] });
      client.invalidateQueries({ queryKey: ["overview"] });
    },
    onError: (e) => toast.error(e.message),
  });

  return (
    <>
      <PageHeader
        title="Domains"
        description={
          full
            ? "The domains this server receives mail for. Each one needs a few DNS records."
            : "The domains you manage on this server. Each one needs a few DNS records."
        }
      >
        {full && !adding && (
          <Button onClick={() => setAdding(true)}>
            <PlusIcon />
            Add domain
          </Button>
        )}
      </PageHeader>

      {adding && (
        <form
          className="mb-6 flex flex-wrap items-end gap-3 rounded-lg border bg-card p-4"
          onSubmit={(e) => {
            e.preventDefault();
            add.mutate(name.trim());
          }}
        >
          <div className="min-w-64 flex-1 space-y-2">
            <Label htmlFor="domain">Domain name</Label>
            <Input
              id="domain"
              autoFocus
              placeholder="example.com"
              value={name}
              onChange={(e) => setName(e.target.value)}
              required
            />
          </div>
          <Button type="submit" disabled={add.isPending}>
            Add
          </Button>
          <Button
            type="button"
            variant="ghost"
            onClick={() => setAdding(false)}
          >
            Cancel
          </Button>
        </form>
      )}

      {isLoading ? (
        <Skeleton className="h-40 w-full" />
      ) : !data?.length ? (
        <Empty title="No domains yet">
          Add the domain your addresses end in, such as example.com.
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border bg-card">
          <Table>
            <TableHeader>
              <TableRow className="hover:bg-transparent">
                <TableHead>Domain</TableHead>
                <TableHead className="text-right">Accounts</TableHead>
                <TableHead className="text-right">Aliases</TableHead>
                <TableHead>Added</TableHead>
                <TableHead className="w-24" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {data.map((d) => (
                <TableRow key={d.name}>
                  <TableCell>
                    <Link
                      to={`/domains/${encodeURIComponent(d.name)}`}
                      className="font-medium hover:underline"
                    >
                      {d.name}
                    </Link>
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {d.accounts}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {d.aliases}
                  </TableCell>
                  <TableCell className="text-muted-foreground">
                    {date(d.created_at)}
                  </TableCell>
                  <TableCell>
                    <div className="flex justify-end gap-1">
                      {full && (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          aria-label={`Remove ${d.name}`}
                          title="Remove"
                          onClick={() => setRemoving(d)}
                        >
                          <Trash2Icon />
                        </Button>
                      )}
                      <Button variant="ghost" size="icon-sm" asChild>
                        <Link
                          to={`/domains/${encodeURIComponent(d.name)}`}
                          aria-label={`DNS for ${d.name}`}
                          title="DNS records"
                        >
                          <ChevronRightIcon />
                        </Link>
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}

      <AlertDialog
        open={removing !== null}
        onOpenChange={(o) => !o && setRemoving(null)}
      >
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>Remove {removing?.name}?</AlertDialogTitle>
            <AlertDialogDescription>
              The server stops taking mail for this domain. Domains that still
              have accounts or aliases can't be removed.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Keep it</AlertDialogCancel>
            <AlertDialogAction
              destructive
              onClick={() => removing && remove.mutate(removing.name)}
            >
              Remove domain
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </>
  );
}
