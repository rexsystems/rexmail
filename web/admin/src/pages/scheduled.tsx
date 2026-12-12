import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PencilLineIcon, SendIcon, XIcon } from "lucide-react";
import { useNavigate } from "react-router";
import { toast } from "sonner";

import { Empty, PageHeader } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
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
import { ago, bytes, dateTime } from "@/lib/format";
import { useFolders } from "@/lib/mail";

export interface Held {
  id: number;
  subject: string;
  to: string[];
  send_at: number;
  status: "pending" | "sending" | "failed";
  error: string | null;
  size: number;
  created_at: number;
}

export function useScheduled() {
  return useQuery({
    queryKey: ["mail", "scheduled"],
    queryFn: () => api.get<{ scheduled: Held[] }>("/mail/scheduled"),
    refetchInterval: 30_000,
  });
}

function recipients(to: string[]) {
  if (to.length <= 2) return to.join(", ");
  return `${to.slice(0, 2).join(", ")} and ${to.length - 2} more`;
}

export function ScheduledPage() {
  const client = useQueryClient();
  const navigate = useNavigate();
  const list = useScheduled();
  const folders = useFolders();
  const drafts = folders.data?.find((f) => f.role === "drafts");
  const refresh = () => client.invalidateQueries({ queryKey: ["mail"] });

  const now = useMutation({
    mutationFn: (id: number) =>
      api.patch<{ sent: boolean }>(`/mail/scheduled/${id}`, { send_at: null }),
    onSuccess: (r) => {
      toast.success(r.sent ? "Sent" : "Sending now");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const back = useMutation({
    mutationFn: (args: { id: number; edit: boolean }) =>
      api
        .del<{ draft_uid: number }>(`/mail/scheduled/${args.id}`)
        .then((r) => ({ ...r, edit: args.edit })),
    onSuccess: (r) => {
      refresh();
      if (r.edit && drafts) {
        navigate(`/mail/${drafts.id}/${r.draft_uid}`);
      } else {
        toast.success("It won't be sent. The message is back in Drafts.");
      }
    },
    onError: (e) => toast.error(e.message),
  });

  const rows = list.data?.scheduled ?? [];

  return (
    <>
      <PageHeader
        title="Scheduled"
        description="Mail you chose to send later. It goes out at the time shown. Cancel one to move it back to Drafts."
      />
      {list.isPending ? (
        <Skeleton className="h-40 w-full" />
      ) : rows.length === 0 ? (
        <Empty title="Nothing scheduled">
          To send a message later, open the menu next to Send while you write
          it.
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Message</TableHead>
                <TableHead className="w-48">Sends</TableHead>
                <TableHead className="w-0" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((m) => (
                <TableRow key={m.id}>
                  <TableCell className="max-w-0">
                    <div className="truncate font-medium">
                      {m.subject || "(no subject)"}
                    </div>
                    <div className="truncate text-xs text-muted-foreground">
                      To {recipients(m.to)} · {bytes(m.size)}
                    </div>
                    {m.status === "failed" && m.error && (
                      <div className="mt-1 text-xs text-destructive">
                        {m.error}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="align-top">
                    {m.status === "pending" && (
                      <>
                        <div className="tabular-nums">
                          {dateTime(m.send_at)}
                        </div>
                        <div className="text-xs text-muted-foreground">
                          {ago(m.send_at)}
                        </div>
                      </>
                    )}
                    {m.status === "sending" && (
                      <Badge variant="secondary">Sending</Badge>
                    )}
                    {m.status === "failed" && (
                      <Badge variant="destructive">Not sent</Badge>
                    )}
                  </TableCell>
                  <TableCell className="align-top">
                    {m.status !== "sending" && (
                      <div className="flex justify-end gap-1">
                        <Button
                          variant="outline"
                          size="sm"
                          disabled={now.isPending}
                          onClick={() => now.mutate(m.id)}
                        >
                          <SendIcon />
                          {m.status === "failed" ? "Try again" : "Send now"}
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label="Edit"
                          title="Edit (moves it back to Drafts)"
                          disabled={back.isPending}
                          onClick={() => back.mutate({ id: m.id, edit: true })}
                        >
                          <PencilLineIcon />
                        </Button>
                        <Button
                          variant="ghost"
                          size="icon"
                          aria-label="Cancel"
                          title="Don't send (moves it back to Drafts)"
                          disabled={back.isPending}
                          onClick={() => back.mutate({ id: m.id, edit: false })}
                        >
                          <XIcon />
                        </Button>
                      </div>
                    )}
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
