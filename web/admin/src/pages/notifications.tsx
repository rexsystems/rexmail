import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { BellIcon, BellOffIcon, SendIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { Empty, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import { ago } from "@/lib/format";
import {
  currentSubscription,
  needsHomeScreen,
  type PushState,
  pushSupported,
  turnOff,
  turnOn,
} from "@/lib/push";

export function NotificationsPage() {
  const client = useQueryClient();
  const state = useQuery({
    queryKey: ["push"],
    queryFn: () => api.get<PushState>("/me/push"),
  });
  // Which push address this browser has, if any.
  const mine = useQuery({
    queryKey: ["push", "this-browser"],
    queryFn: async () => (await currentSubscription())?.endpoint ?? null,
  });
  const refresh = () => client.invalidateQueries({ queryKey: ["push"] });
  const [permission, setPermission] = useState(() =>
    "Notification" in window ? Notification.permission : "default",
  );

  const on = useMutation({
    mutationFn: () => turnOn(state.data!.public_key),
    onSuccess: () => {
      toast.success("Notifications are on in this browser");
      refresh();
    },
    onError: (e) => toast.error(e.message),
    onSettled: () => setPermission(Notification.permission),
  });
  const off = useMutation({
    mutationFn: turnOff,
    onSuccess: () => {
      toast("Notifications are off in this browser");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const test = useMutation({
    mutationFn: () =>
      api.post<{
        results: { device: string; ok: boolean; status: string }[];
      }>("/me/push/test"),
    onSuccess: (r) => {
      const failed = r.results.filter((x) => !x.ok);
      if (failed.length === 0) toast.success("Sent. It should show up in a moment.");
      else
        toast.error(
          failed.map((f) => `${f.device}: ${f.status}`).join("; "),
        );
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const hide = useMutation({
    mutationFn: (hide_content: boolean) =>
      api.put("/me/push/settings", { hide_content }),
    onSuccess: refresh,
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/me/push/${id}`),
    onSuccess: () => {
      toast("Device removed");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const supported = pushSupported();
  const here = state.data?.devices.find((d) => d.endpoint === mine.data);
  const full =
    !!state.data && !here && state.data.devices.length >= state.data.max;

  let status: string;
  if (!supported) {
    status = needsHomeScreen()
      ? "On an iPhone or iPad, add this page to the Home Screen first (Share, then Add to Home Screen) and open it from there."
      : "This browser can't show notifications from websites.";
  } else if (permission === "denied") {
    status =
      "Notifications are blocked for this site. Allow them in the browser's site settings to turn them on.";
  } else if (here) {
    status = "This browser shows a notification when new mail arrives in your inbox.";
  } else {
    status = "Off in this browser.";
  }

  return (
    <>
      <PageHeader
        title="Notifications"
        description="Get a notification on this computer or phone when new mail lands in your inbox, even when the webmail isn't open. Junk never makes a sound."
      />
      <Section
        title="This browser"
        description={status}
        className="border-t-0 pt-0"
      >
        {state.isLoading || mine.isLoading ? (
          <Skeleton className="h-9 w-56" />
        ) : (
          <div className="flex flex-wrap items-center gap-2">
            {here ? (
              <Button
                variant="outline"
                disabled={off.isPending}
                onClick={() => off.mutate()}
              >
                <BellOffIcon />
                Turn off
              </Button>
            ) : (
              <Button
                disabled={
                  !supported ||
                  permission === "denied" ||
                  full ||
                  on.isPending ||
                  !state.data
                }
                onClick={() => on.mutate()}
              >
                <BellIcon />
                Turn on notifications
              </Button>
            )}
            <Button
              variant="outline"
              disabled={!state.data?.devices.length || test.isPending}
              onClick={() => test.mutate()}
            >
              <SendIcon />
              Send a test
            </Button>
            {full && (
              <p className="text-xs text-muted-foreground">
                You get notifications on {state.data?.max} devices already.
                Remove one below first.
              </p>
            )}
          </div>
        )}
      </Section>

      <Section title="Privacy">
        <div className="flex items-start gap-3">
          <Switch
            id="push-hide"
            checked={state.data?.hide_content ?? false}
            disabled={!state.data || hide.isPending}
            onCheckedChange={(v) => hide.mutate(v)}
            className="mt-0.5"
          />
          <div className="space-y-0.5">
            <Label htmlFor="push-hide">
              Hide sender and subject on the lock screen
            </Label>
            <p className="text-xs text-muted-foreground">
              Notifications only say “New mail”. Either way, they are
              encrypted for your devices, so the push service of your browser
              (Google, Mozilla, Apple or Microsoft) can't read them.
            </p>
          </div>
        </div>
      </Section>

      <Section
        title="Devices"
        description="Every browser and phone where notifications are on. Remove the ones you no longer use."
      >
        {state.isLoading || !state.data ? (
          <Skeleton className="h-24 w-full" />
        ) : state.data.devices.length === 0 ? (
          <Empty title="No devices yet">
            Turn notifications on above, in each browser you want them in.
          </Empty>
        ) : (
          <ul className="divide-y rounded-lg border">
            {state.data.devices.map((d) => (
              <li key={d.id} className="flex items-center gap-3 p-3">
                <div className="min-w-0 flex-1 space-y-0.5">
                  <p className="flex flex-wrap items-center gap-2 text-sm font-medium">
                    {d.device || "A browser"}
                    {d.endpoint === mine.data && (
                      <Badge variant="secondary">This browser</Badge>
                    )}
                    {d.last_ok === false && (
                      <Badge variant="destructive">Failing</Badge>
                    )}
                  </p>
                  <p className="text-xs text-muted-foreground">
                    Added {ago(d.created_at)}
                    {d.last_at !== null &&
                      ` · last sent ${ago(d.last_at)}${d.last_ok ? "" : ` (${d.last_status})`}`}
                  </p>
                </div>
                <Button
                  variant="ghost"
                  size="icon-sm"
                  aria-label={`Remove ${d.device}`}
                  onClick={() => remove.mutate(d.id)}
                >
                  <Trash2Icon />
                </Button>
              </li>
            ))}
          </ul>
        )}
      </Section>

      <Section title="Install the webmail">
        <p className="max-w-prose text-sm text-muted-foreground">
          It also works as an app with its own window and icon: in Chrome or
          Edge, use Install in the address bar or the menu; in Safari on a
          Mac, File and then Add to Dock; on a phone, Add to Home Screen.
        </p>
      </Section>
    </>
  );
}
