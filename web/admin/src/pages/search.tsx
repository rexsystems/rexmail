import { PaperclipIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";

import { Empty, PageHeader } from "@/components/page";
import { SearchHints, useFound } from "@/components/search";
import { Input } from "@/components/ui/input";
import { Skeleton } from "@/components/ui/skeleton";
import { folderLabel, listDate, personLabel } from "@/lib/mail";
import { cn } from "@/lib/utils";

const MOST = 100;

/** Mail from every folder that matches, for when the search window is too
 * small. */
export function SearchPage() {
  const [params, setParams] = useSearchParams();
  const asked = params.get("q") ?? "";
  const [text, setText] = useState(asked);
  useEffect(() => setText(asked), [asked]);
  const found = useFound(text, MOST);
  const q = text.trim();
  const list = q.length > 1 ? (found.data?.messages ?? []) : [];
  const total = found.data?.messages_total ?? 0;
  const change = (t: string) => {
    setText(t);
    setParams(t.trim() ? { q: t } : {}, { replace: true });
  };

  return (
    <>
      <PageHeader title="Search mail" description="Looks in all your folders and the ones shared with you." />
      <div className="mb-5 overflow-hidden rounded-lg border bg-card">
        <div className="p-3">
          <Input autoFocus type="search" aria-label="Search mail" maxLength={100} placeholder="Words, people or an exact “phrase”" value={text} onChange={(e) => change(e.target.value)} />
        </div>
        <SearchHints onPick={(h) => change(`${text.trimEnd()}${q ? " " : ""}${h}`)} />
      </div>
      {found.isError && q.length > 1 ? (
        <Empty title="The search didn't work">{found.error.message}</Empty>
      ) : q.length < 2 ? (
        <Empty title="Write at least two characters" />
      ) : found.isLoading ? (
        <Skeleton className="h-64 w-full" />
      ) : list.length === 0 ? (
        <Empty title="Nothing matches" />
      ) : (
        <>
          <ul className={cn("divide-y overflow-hidden rounded-lg border bg-card transition-opacity", found.isPlaceholderData && "opacity-60")}>
            {list.map((m) => (
              <li key={`${m.mailbox_id}-${m.uid}`}>
                <Link to={`/mail/${m.mailbox_id}/${m.uid}`} className="block px-4 py-3 hover:bg-accent">
                  <span className="flex items-baseline gap-3">
                    <span className={cn("min-w-0 flex-1 truncate text-sm", !m.seen && "font-semibold")}>
                      {m.subject || "(no subject)"}
                      {m.attachments > 0 && <PaperclipIcon className="ml-1.5 inline size-3 text-muted-foreground" aria-label="Has attachments" />}
                    </span>
                    <span className="shrink-0 text-xs text-muted-foreground tabular-nums">{listDate(m.date)}</span>
                  </span>
                  <span className="mt-0.5 block truncate text-xs text-muted-foreground">
                    {personLabel(m.from)} · {folderLabel({ name: m.folder, role: m.role })}
                    {m.owner && ` of ${m.owner}`}
                    {m.preview && ` · ${m.preview}`}
                  </span>
                </Link>
              </li>
            ))}
          </ul>
          <p className="mt-3 text-xs text-muted-foreground">
            {total > list.length ? `The newest ${list.length} of ${total} messages. Add words to narrow it down.` : `${total} ${total === 1 ? "message" : "messages"}`}
          </p>
        </>
      )}
    </>
  );
}
