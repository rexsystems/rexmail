import { useEffect, useRef } from "react";

import { cn } from "@/lib/utils";

// Mail HTML, already cleaned by the server, goes into a shadow root so its
// styles can't reach the panel and the panel's can't reach it. Mail is
// written for a white page, so it keeps one, also in dark mode.
const BASE_STYLE = `
:host { all: initial; display: block; }
.rx { color: #241d18; background: #fffdfa; font: 14px/1.55 "IBM Plex Sans", system-ui, sans-serif;
  overflow-wrap: anywhere; padding: 20px; }
.rx img { max-width: 100%; height: auto; }
.rx img:not([src]) { display: none; }
.rx table { max-width: 100%; }
.rx a { color: #9b3f12; }
.rx blockquote { margin: 0 0 0 4px; padding-left: 12px; border-left: 3px solid #e3d9cf; color: #5b4f46; }
.rx pre { white-space: pre-wrap; }
`;

export function HtmlBody({ html, className }: { html: string; className?: string }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const host = ref.current;
    if (!host) return;
    const root = host.shadowRoot ?? host.attachShadow({ mode: "open" });
    root.innerHTML = `<style>${BASE_STYLE}</style><div class="rx">${html}</div>`;
  }, [html]);
  // A transform makes position:fixed inside the mail stay inside this box,
  // so a message can't cover the panel.
  return (
    <div
      ref={ref}
      className={cn("overflow-hidden rounded-lg border [contain:paint] [transform:translateZ(0)]", className)}
    />
  );
}

const URL_RE = /(https?:\/\/[^\s<>"')\]]+[^\s<>"')\].,;:!?])/g;

function Linked({ line }: { line: string }) {
  const parts = line.split(URL_RE);
  return (
    <>
      {parts.map((p, i) =>
        i % 2 === 1 ? (
          <a key={i} href={p} target="_blank" rel="noopener noreferrer nofollow" className="text-primary underline-offset-2 hover:underline">
            {p}
          </a>
        ) : (
          p
        ),
      )}
    </>
  );
}

/** Plain text mail, with links and quoted lines shown as such. */
export function TextBody({ text, className }: { text: string; className?: string }) {
  const blocks: { quoted: boolean; lines: string[] }[] = [];
  for (const line of text.replace(/\r\n/g, "\n").split("\n")) {
    const quoted = /^\s*>/.test(line);
    const last = blocks[blocks.length - 1];
    if (last && last.quoted === quoted) last.lines.push(line);
    else blocks.push({ quoted, lines: [line] });
  }
  return (
    <div className={cn("text-sm leading-relaxed break-words whitespace-pre-wrap", className)}>
      {blocks.map((b, i) =>
        b.quoted ? (
          <div key={i} className="my-1 border-l-2 pl-3 text-muted-foreground">
            {b.lines.map((l, j) => (
              <div key={j}>
                <Linked line={l.replace(/^\s*>\s?/, "")} />
              </div>
            ))}
          </div>
        ) : (
          <div key={i}>
            {b.lines.map((l, j) => (
              <div key={j}>{l ? <Linked line={l} /> : " "}</div>
            ))}
          </div>
        ),
      )}
    </div>
  );
}
