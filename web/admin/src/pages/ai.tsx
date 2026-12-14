import { useMutation, useQueryClient } from "@tanstack/react-query";
import { toast } from "sonner";

import { PageHeader, Section } from "@/components/page";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { useAi } from "@/lib/ai";
import { api } from "@/lib/api";

export function AiPage() {
  const client = useQueryClient();
  const ai = useAi();
  const set = useMutation({
    mutationFn: (enabled: boolean) => api.put("/me/ai", { enabled }),
    onSuccess: (_, enabled) => {
      toast(enabled ? "AI help is on" : "AI help is off");
      client.invalidateQueries({ queryKey: ["ai"] });
    },
    onError: (e) => toast.error(e.message),
  });
  const d = ai.data;
  return (
    <>
      <PageHeader
        title="AI help"
        description="Claude, Anthropic's AI, can summarize a message for you or draft a reply from a short instruction, which opens for you to edit and send. It never sends anything by itself."
      />
      <Section title="For you" className="border-t-0 pt-0">
        {ai.isLoading || !d ? (
          <Skeleton className="h-16 w-full" />
        ) : !d.available ? (
          <p className="max-w-prose text-sm text-muted-foreground">
            This server doesn't offer AI help. An admin can turn it on in the
            server's settings.
          </p>
        ) : (
          <div className="space-y-4">
            <div className="flex items-start gap-3">
              <Switch
                id="ai-on"
                checked={d.enabled}
                disabled={set.isPending}
                onCheckedChange={(v) => set.mutate(v)}
                className="mt-0.5"
              />
              <div className="space-y-0.5">
                <Label htmlFor="ai-on">
                  Show Summarize and Draft reply on messages
                </Label>
                <p className="max-w-prose text-xs text-muted-foreground">
                  When you click one of them, the text of that message (its
                  sender, recipients, subject and body, up to{" "}
                  {Math.round(d.max_input_bytes / 1024)} KB) and your
                  instruction are sent to Anthropic's API to get the answer.
                  Nothing is sent before you click, and never on its own.
                </p>
              </div>
            </div>
            <p className="text-xs text-muted-foreground">
              Model {d.model}. You can ask {d.daily_limit} times a day; used
              today: {d.used_today}.
            </p>
          </div>
        )}
      </Section>
    </>
  );
}
