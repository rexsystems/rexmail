// Claude's help on an open message: a summary, or a reply drafted from
// the person's instruction that opens in the compose window. Each one is
// sent only when clicked.

import { useMutation, useQueryClient } from "@tanstack/react-query";
import { PencilLineIcon, SparklesIcon, XIcon } from "lucide-react";
import { useState } from "react";

import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { api } from "@/lib/api";
import type { FullMessage } from "@/lib/mail";

const MAX_INSTRUCTION = 1000;

export function AiTools({
  m,
  onDraft,
}: {
  m: FullMessage;
  onDraft: (text: string) => void;
}) {
  const client = useQueryClient();
  const [instruction, setInstruction] = useState("");
  const [drafting, setDrafting] = useState(false);
  const target = { mailbox_id: m.mailbox_id, uid: m.uid };
  const used = () => client.invalidateQueries({ queryKey: ["ai"] });

  const summary = useMutation({
    mutationFn: () =>
      api.post<{ summary: string }>("/me/ai/summarize", target),
    onSettled: used,
  });
  const draft = useMutation({
    mutationFn: () =>
      api.post<{ text: string }>("/me/ai/draft", {
        ...target,
        instruction: instruction.trim(),
      }),
    onSuccess: (r) => {
      setDrafting(false);
      setInstruction("");
      onDraft(r.text);
    },
    onSettled: used,
  });

  return (
    <div className="mt-5 space-y-3">
      <div className="flex flex-wrap gap-2">
        <Button
          variant="outline"
          size="sm"
          disabled={summary.isPending}
          onClick={() => summary.mutate()}
        >
          <SparklesIcon />
          {summary.isPending ? "Summarizing" : "Summarize"}
        </Button>
        <Button
          variant="outline"
          size="sm"
          aria-expanded={drafting}
          onClick={() => setDrafting((d) => !d)}
        >
          <PencilLineIcon />
          Draft reply
        </Button>
      </div>
      {drafting && (
        <form
          className="flex flex-wrap gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            if (instruction.trim()) draft.mutate();
          }}
        >
          <Input
            autoFocus
            value={instruction}
            maxLength={MAX_INSTRUCTION}
            onChange={(e) => setInstruction(e.target.value)}
            placeholder="What should it say? For example: say yes, propose Tuesday"
            aria-label="What the reply should say"
            className="min-w-60 flex-1"
          />
          <Button
            type="submit"
            size="sm"
            className="self-center"
            disabled={!instruction.trim() || draft.isPending}
          >
            {draft.isPending ? "Writing" : "Write draft"}
          </Button>
        </form>
      )}
      {draft.isError && (
        <p className="text-sm text-destructive">{draft.error.message}</p>
      )}
      {summary.isError && (
        <p className="text-sm text-destructive">{summary.error.message}</p>
      )}
      {summary.data && (
        <div className="relative rounded-md border bg-muted/40 px-4 py-3 pr-9 text-sm">
          <p className="mb-1 flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
            <SparklesIcon className="size-3.5" />
            Summary by Claude, which can make mistakes
          </p>
          <p className="whitespace-pre-wrap">{summary.data.summary}</p>
          <button
            type="button"
            aria-label="Close the summary"
            onClick={() => summary.reset()}
            className="absolute top-2 right-2 rounded-sm p-0.5 text-muted-foreground hover:text-foreground"
          >
            <XIcon className="size-4" />
          </button>
        </div>
      )}
    </div>
  );
}
