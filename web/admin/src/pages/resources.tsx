import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { PlusIcon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, Mono, PageHeader } from "@/components/page";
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
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import {
  Sheet,
  SheetContent,
  SheetDescription,
  SheetFooter,
  SheetHeader,
  SheetTitle,
} from "@/components/ui/sheet";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { api, type Booking, type Domain, type ResourceKind } from "@/lib/api";
import { dateTime } from "@/lib/format";

interface BookingRow {
  uid: string;
  starts: number;
  ends: number;
  organizer: string;
  summary: string;
}

interface ResourceRow {
  id: number;
  address: string;
  display_name: string;
  kind: ResourceKind;
  booking: Booking;
  capacity: number;
  upcoming: number;
  next: BookingRow | null;
}

const kinds: { value: ResourceKind; label: string }[] = [
  { value: "room", label: "Room" },
  { value: "equipment", label: "Equipment" },
  { value: "other", label: "Other" },
];

const bookings: { value: Booking; label: string; hint: string }[] = [
  {
    value: "accept_if_free",
    label: "Accept when free",
    hint: "Accepts an invitation unless the time overlaps another booking.",
  },
  {
    value: "accept",
    label: "Always accept",
    hint: "Accepts every invitation, even when bookings overlap.",
  },
  {
    value: "manual",
    label: "Someone answers",
    hint: "Invitations land in the mailbox for a person to answer.",
  },
];

const kindLabel = (k: ResourceKind) =>
  kinds.find((x) => x.value === k)?.label ?? k;
const bookingLabel = (b: Booking) =>
  bookings.find((x) => x.value === b)?.label ?? b;

const selectClass =
  "h-9 w-full rounded-md border border-input bg-transparent px-2.5 text-sm shadow-xs outline-none focus-visible:border-ring focus-visible:ring-[3px] focus-visible:ring-ring/50";

function timeRange(b: BookingRow) {
  const end = new Date(b.ends * 1000);
  const sameDay =
    new Date(b.starts * 1000).toDateString() === end.toDateString();
  return sameDay
    ? `${dateTime(b.starts)} to ${end.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" })}`
    : `${dateTime(b.starts)} to ${dateTime(b.ends)}`;
}

export function ResourcesPage() {
  const client = useQueryClient();
  const list = useQuery({
    queryKey: ["resources"],
    queryFn: () => api.get<ResourceRow[]>("/resources"),
  });
  const [adding, setAdding] = useState(false);
  const [editing, setEditing] = useState<ResourceRow | null>(null);
  const refresh = () => {
    client.invalidateQueries({ queryKey: ["resources"] });
    client.invalidateQueries({ queryKey: ["accounts"] });
  };

  return (
    <>
      <PageHeader
        title="Rooms and equipment"
        description="Each one has its own address. Invite it to a meeting from any calendar on this server and it answers by itself, so two meetings never get the same room."
      >
        <Button onClick={() => setAdding(true)}>
          <PlusIcon />
          New resource
        </Button>
      </PageHeader>
      {list.isLoading || !list.data ? (
        <Skeleton className="h-64 w-full" />
      ) : list.data.length === 0 ? (
        <Empty title="No rooms or equipment yet">
          Add a meeting room, a projector or a car, then invite its address to
          meetings.
        </Empty>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table>
            <TableHeader>
              <TableRow>
                <TableHead>Name</TableHead>
                <TableHead>Kind</TableHead>
                <TableHead>Answers</TableHead>
                <TableHead className="text-right">Seats</TableHead>
                <TableHead>Next booking</TableHead>
                <TableHead className="w-20" />
              </TableRow>
            </TableHeader>
            <TableBody>
              {list.data.map((r) => (
                <TableRow key={r.id}>
                  <TableCell>
                    <div className="font-medium">{r.display_name}</div>
                    <Mono className="text-xs text-muted-foreground">
                      {r.address}
                    </Mono>
                  </TableCell>
                  <TableCell>
                    <Badge variant="secondary">{kindLabel(r.kind)}</Badge>
                  </TableCell>
                  <TableCell className="text-sm">
                    {bookingLabel(r.booking)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">
                    {r.kind === "room" && r.capacity ? r.capacity : ""}
                  </TableCell>
                  <TableCell className="text-sm">
                    {r.next ? (
                      <>
                        <div>{r.next.summary || "Untitled meeting"}</div>
                        <div className="text-xs text-muted-foreground">
                          {timeRange(r.next)}
                          {r.upcoming > 1 && ` · ${r.upcoming - 1} more`}
                        </div>
                      </>
                    ) : (
                      <span className="text-muted-foreground">
                        Nothing booked
                      </span>
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    <Button
                      variant="ghost"
                      size="sm"
                      onClick={() => setEditing(r)}
                      aria-label={`Edit ${r.display_name}`}
                    >
                      Edit
                    </Button>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
      <Sheet open={adding} onOpenChange={setAdding}>
        <SheetContent className="sm:max-w-md">
          {adding && (
            <NewResource onClose={() => setAdding(false)} onSaved={refresh} />
          )}
        </SheetContent>
      </Sheet>
      <Sheet open={!!editing} onOpenChange={(o) => !o && setEditing(null)}>
        <SheetContent className="sm:max-w-md">
          {editing && (
            <EditResource
              resource={editing}
              onClose={() => setEditing(null)}
              onSaved={refresh}
            />
          )}
        </SheetContent>
      </Sheet>
    </>
  );
}

function SettingsFields({
  prefix,
  kind,
  setKind,
  booking,
  setBooking,
  capacity,
  setCapacity,
}: {
  prefix: string;
  kind: ResourceKind;
  setKind: (k: ResourceKind) => void;
  booking: Booking;
  setBooking: (b: Booking) => void;
  capacity: string;
  setCapacity: (c: string) => void;
}) {
  return (
    <>
      <div className="space-y-2">
        <Label htmlFor={`${prefix}-kind`}>Kind</Label>
        <select
          id={`${prefix}-kind`}
          className={selectClass}
          value={kind}
          onChange={(e) => setKind(e.target.value as ResourceKind)}
        >
          {kinds.map((k) => (
            <option key={k.value} value={k.value}>
              {k.label}
            </option>
          ))}
        </select>
      </div>
      {kind === "room" && (
        <div className="space-y-2">
          <Label htmlFor={`${prefix}-capacity`}>Seats</Label>
          <Input
            id={`${prefix}-capacity`}
            type="number"
            min="0"
            className="w-28 tabular-nums"
            value={capacity}
            onChange={(e) => setCapacity(e.target.value)}
            placeholder="Any"
          />
        </div>
      )}
      <fieldset className="space-y-2">
        <legend className="pb-1 text-sm font-medium">
          How it answers invitations
        </legend>
        {bookings.map((b) => (
          <label
            key={b.value}
            className="flex cursor-pointer gap-3 rounded-md border px-3 py-2.5 has-[:checked]:border-primary has-[:checked]:bg-accent/40"
          >
            <input
              type="radio"
              name={`${prefix}-booking`}
              className="mt-1 accent-primary"
              checked={booking === b.value}
              onChange={() => setBooking(b.value)}
            />
            <span>
              <span className="block text-sm font-medium">{b.label}</span>
              <span className="block text-xs text-muted-foreground">
                {b.hint}
              </span>
            </span>
          </label>
        ))}
        <p className="pt-1 text-xs text-muted-foreground">
          It only answers invitations sent from accounts on this server.
          Repeating meetings always wait for a person.
        </p>
      </fieldset>
    </>
  );
}

function NewResource({
  onClose,
  onSaved,
}: {
  onClose: () => void;
  onSaved: () => void;
}) {
  const domains = useQuery({
    queryKey: ["domains"],
    queryFn: () => api.get<Domain[]>("/domains"),
  });
  const [name, setName] = useState("");
  const [local, setLocal] = useState("");
  const [domain, setDomain] = useState("");
  const [kind, setKind] = useState<ResourceKind>("room");
  const [booking, setBooking] = useState<Booking>("accept_if_free");
  const [capacity, setCapacity] = useState("");
  const chosenDomain = domain || domains.data?.[0]?.name || "";
  const save = useMutation({
    mutationFn: () =>
      api.post("/resources", {
        address: `${local.trim()}@${chosenDomain}`,
        display_name: name.trim(),
        kind,
        booking,
        capacity: Math.max(0, Math.round(Number(capacity) || 0)),
      }),
    onSuccess: () => {
      toast.success(`${name.trim()} added`);
      onSaved();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <form
      className="flex h-full flex-col"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <SheetHeader>
        <SheetTitle>New resource</SheetTitle>
        <SheetDescription>
          Nobody signs in to it. It counts as an account on its domain.
        </SheetDescription>
      </SheetHeader>
      <div className="flex-1 space-y-5 overflow-y-auto p-5">
        <div className="space-y-2">
          <Label htmlFor="nr-name">Name</Label>
          <Input
            id="nr-name"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Room 4.12"
          />
        </div>
        <div className="space-y-2">
          <Label htmlFor="nr-local">Address</Label>
          <div className="flex items-center gap-1.5">
            <Input
              id="nr-local"
              required
              value={local}
              onChange={(e) => setLocal(e.target.value)}
              placeholder="room-412"
              className="min-w-0 flex-1"
            />
            <span className="text-muted-foreground">@</span>
            <select
              aria-label="Domain"
              className={`${selectClass} w-auto max-w-48`}
              value={chosenDomain}
              onChange={(e) => setDomain(e.target.value)}
            >
              {domains.data?.map((d) => (
                <option key={d.name} value={d.name}>
                  {d.name}
                </option>
              ))}
            </select>
          </div>
        </div>
        <SettingsFields
          prefix="nr"
          kind={kind}
          setKind={setKind}
          booking={booking}
          setBooking={setBooking}
          capacity={capacity}
          setCapacity={setCapacity}
        />
      </div>
      <SheetFooter className="flex-row justify-end gap-2 border-t">
        <Button type="button" variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={save.isPending || !chosenDomain}>
          Add resource
        </Button>
      </SheetFooter>
    </form>
  );
}

function EditResource({
  resource,
  onClose,
  onSaved,
}: {
  resource: ResourceRow;
  onClose: () => void;
  onSaved: () => void;
}) {
  const [kind, setKind] = useState<ResourceKind>(resource.kind);
  const [booking, setBooking] = useState<Booking>(resource.booking);
  const [capacity, setCapacity] = useState(
    resource.capacity ? String(resource.capacity) : "",
  );
  const [confirm, setConfirm] = useState(false);
  const upcoming = useQuery({
    queryKey: ["resources", resource.id, "bookings"],
    queryFn: () => api.get<BookingRow[]>(`/accounts/${resource.id}/bookings`),
  });
  const save = useMutation({
    mutationFn: () =>
      api.put(`/accounts/${resource.id}/resource`, {
        kind,
        booking,
        capacity: Math.max(0, Math.round(Number(capacity) || 0)),
      }),
    onSuccess: () => {
      toast.success(`${resource.display_name} saved`);
      onSaved();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  const clear = useMutation({
    mutationFn: () => api.del(`/accounts/${resource.id}/resource`),
    onSuccess: () => {
      toast.success(`${resource.address} is a regular account now`);
      onSaved();
      onClose();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <form
      className="flex h-full flex-col"
      onSubmit={(e) => {
        e.preventDefault();
        save.mutate();
      }}
    >
      <SheetHeader>
        <SheetTitle>{resource.display_name}</SheetTitle>
        <SheetDescription>
          <Mono>{resource.address}</Mono>
        </SheetDescription>
      </SheetHeader>
      <div className="flex-1 space-y-6 overflow-y-auto p-5">
        <div className="space-y-5">
          <SettingsFields
            prefix="er"
            kind={kind}
            setKind={setKind}
            booking={booking}
            setBooking={setBooking}
            capacity={capacity}
            setCapacity={setCapacity}
          />
        </div>
        <section className="space-y-2">
          <h3 className="text-sm font-medium">Coming up</h3>
          {upcoming.isLoading ? (
            <Skeleton className="h-16 w-full" />
          ) : !upcoming.data?.length ? (
            <p className="text-sm text-muted-foreground">Nothing booked.</p>
          ) : (
            <ul className="divide-y rounded-md border text-sm">
              {upcoming.data.map((b) => (
                <li key={b.uid} className="px-3 py-2">
                  <div className="font-medium">
                    {b.summary || "Untitled meeting"}
                  </div>
                  <div className="text-xs text-muted-foreground">
                    {timeRange(b)} · {b.organizer}
                  </div>
                </li>
              ))}
            </ul>
          )}
        </section>
        <section className="space-y-2 border-t pt-5">
          <h3 className="text-sm font-medium">Stop answering invitations</h3>
          <p className="text-sm text-muted-foreground">
            Turns it back into a regular account and forgets its bookings. The
            mailbox stays.
          </p>
          <Button
            type="button"
            variant="outline"
            onClick={() => setConfirm(true)}
          >
            Make regular account
          </Button>
        </section>
      </div>
      <SheetFooter className="flex-row justify-end gap-2 border-t">
        <Button type="button" variant="outline" onClick={onClose}>
          Cancel
        </Button>
        <Button type="submit" disabled={save.isPending}>
          Save
        </Button>
      </SheetFooter>
      <AlertDialog open={confirm} onOpenChange={setConfirm}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle>
              Make {resource.display_name} a regular account?
            </AlertDialogTitle>
            <AlertDialogDescription>
              Its {upcoming.data?.length ?? 0} upcoming bookings are forgotten
              and it stops answering invitations.
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>Cancel</AlertDialogCancel>
            <AlertDialogAction onClick={() => clear.mutate()}>
              Make regular account
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </form>
  );
}
