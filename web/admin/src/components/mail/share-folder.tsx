import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { UserPlusIcon, XIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import { api } from "@/lib/api";
import { type Folder, folderLabel } from "@/lib/mail";

interface Share {
  address: string;
  rights: string;
}

/** The three levels most people need, as IMAP ACL rights. */
const levels = [
  { rights: "lr", label: "Can read" },
  { rights: "lrsw", label: "Can read and mark" },
  { rights: "lrswipte", label: "Can read and organize" },
];

const hints: Record<string, string> = {
  lr: "Sees the mail but changes nothing.",
  lrsw: "Also marks mail read or flagged, for everyone who sees it.",
  lrswipte: "Also files mail into it, moves it out and deletes it.",
};

const selectClass =
  "h-9 rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

function Level({
  id,
  value,
  onChange,
}: {
  id?: string;
  value: string;
  onChange: (rights: string) => void;
}) {
  const known = levels.some((l) => l.rights === value);
  return (
    <select
      id={id}
      className={selectClass}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    >
      {!known && <option value={value}>Set in a mail app ({value})</option>}
      {levels.map((l) => (
        <option key={l.rights} value={l.rights}>
          {l.label}
        </option>
      ))}
    </select>
  );
}

export function ShareFolderSheet({
  folder,
  onClose,
}: {
  folder: Folder | null;
  onClose: () => void;
}) {
  const client = useQueryClient();
  const [address, setAddress] = useState("");
  const [rights, setRights] = useState("lr");
  const id = folder?.id;
  const shares = useQuery({
    queryKey: ["mail", "shares", id],
    queryFn: () =>
      api.get<{ shares: Share[]; max: number }>(`/mail/mailboxes/${id}/shares`),
    enabled: id !== undefined,
  });
  const refresh = () =>
    client.invalidateQueries({ queryKey: ["mail", "shares", id] });

  const put = useMutation({
    mutationFn: (s: Share) => api.put(`/mail/mailboxes/${id}/shares`, s),
    onSuccess: (_, s) => {
      refresh();
      if (s.address === address.trim()) {
        toast.success(`Shared with ${s.address}`);
        setAddress("");
      }
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (who: string) =>
      api.del(`/mail/mailboxes/${id}/shares/${encodeURIComponent(who)}`),
    onSuccess: (_, who) => {
      refresh();
      toast(`${who} no longer sees this folder`);
    },
    onError: (e) => toast.error(e.message),
  });

  const list = shares.data?.shares ?? [];

  return (
    <Sheet open={folder !== null} onOpenChange={(o) => !o && onClose()}>
      <SheetContent className="gap-0 sm:max-w-lg">
        <SheetHeader>
          <SheetTitle>Share {folder ? folderLabel(folder) : ""}</SheetTitle>
          <SheetDescription>
            People here see it in their webmail under Shared with me, and in
            mail apps under Shared. Only you can change who has it.
          </SheetDescription>
        </SheetHeader>
        <div className="flex-1 space-y-6 overflow-y-auto p-5">
          <form
            className="space-y-2"
            onSubmit={(e) => {
              e.preventDefault();
              put.mutate({ address: address.trim(), rights });
            }}
          >
            <Label htmlFor="share-address">
              Add someone with a mailbox here
            </Label>
            <div className="flex flex-wrap gap-2">
              <Input
                id="share-address"
                type="email"
                className="min-w-48 flex-1"
                placeholder="name@example.com"
                value={address}
                onChange={(e) => setAddress(e.target.value)}
              />
              <Level value={rights} onChange={setRights} />
              <Button type="submit" disabled={!address.trim() || put.isPending}>
                <UserPlusIcon />
                Share
              </Button>
            </div>
            <p className="text-xs text-muted-foreground">{hints[rights]}</p>
          </form>

          <div className="space-y-2">
            <p className="text-sm font-medium">Who has it</p>
            {shares.isPending ? (
              <Skeleton className="h-16 w-full" />
            ) : list.length === 0 ? (
              <p className="text-sm text-muted-foreground">
                Only you. Nothing is shared until you add someone.
              </p>
            ) : (
              <ul className="divide-y rounded-lg border">
                {list.map((s) => (
                  <li
                    key={s.address}
                    className="flex items-center gap-2 px-3 py-2"
                  >
                    <span className="min-w-0 flex-1 truncate text-sm">
                      {s.address}
                    </span>
                    <Level
                      value={s.rights}
                      onChange={(r) =>
                        put.mutate({ address: s.address, rights: r })
                      }
                    />
                    <Button
                      variant="ghost"
                      size="icon-sm"
                      aria-label={`Stop sharing with ${s.address}`}
                      title="Stop sharing"
                      onClick={() => remove.mutate(s.address)}
                    >
                      <XIcon />
                    </Button>
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      </SheetContent>
    </Sheet>
  );
}
