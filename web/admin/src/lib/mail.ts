// The webmail's side of the API: folders, lists, messages and sending.

import { useQuery } from "@tanstack/react-query";

import { api } from "@/lib/api";

export type Role =
  | "inbox"
  | "snoozed"
  | "drafts"
  | "sent"
  | "archive"
  | "junk"
  | "trash";

export interface Folder {
  id: number;
  name: string;
  role: Role | null;
  total: number;
  unread: number;
  /** Set on a folder someone else shares with this account. */
  owner?: string;
  /** What this account may do in a shared folder (IMAP ACL letters). */
  rights?: string;
}

/** Whether a folder allows something: always in one's own folders. */
export function may(
  f: Pick<Folder, "rights"> | undefined,
  right: string,
): boolean {
  return !f?.rights || f.rights.includes(right);
}

export interface Person {
  name: string;
  address: string;
}

export interface ListItem {
  uid: number;
  subject: string;
  from: Person;
  recipients: string;
  date: number;
  received: number;
  preview: string;
  size: number;
  attachments: number;
  seen: boolean;
  flagged: boolean;
  answered: boolean;
  draft: boolean;
  /** When a snoozed message comes back, as a Unix time. */
  snoozed_until?: number | null;
}

export interface Attachment {
  index: number;
  name: string;
  type: string;
  size: number;
}

export interface FullMessage {
  uid: number;
  mailbox_id: number;
  subject: string;
  from: Person[];
  to: Person[];
  cc: Person[];
  bcc: Person[];
  reply_to: Person[];
  date: number;
  message_id: string | null;
  html: string | null;
  text: string | null;
  blocked_images: number;
  attachments: Attachment[];
  unsubscribe: string | null;
  /** OpenPGP: the message is encrypted or signed; it's never decrypted here. */
  openpgp: "encrypted" | "signed" | null;
  seen: boolean;
  flagged: boolean;
  answered: boolean;
  draft: boolean;
  size: number;
}

export interface Identities {
  display_name: string;
  addresses: string[];
}

export interface Page {
  total: number;
  messages: ListItem[];
}

export const folderLabels: Record<Role, string> = {
  inbox: "Inbox",
  snoozed: "Snoozed",
  drafts: "Drafts",
  sent: "Sent",
  archive: "Archive",
  junk: "Junk",
  trash: "Trash",
};

export function folderLabel(f: Pick<Folder, "name" | "role">): string {
  if (f.role) return folderLabels[f.role];
  return f.name === "INBOX" ? "Inbox" : f.name;
}

export function useFolders() {
  return useQuery({
    queryKey: ["mail", "folders"],
    queryFn: () =>
      api
        .get<{ mailboxes: Folder[]; shared?: Folder[] }>("/mail/mailboxes")
        .then((r) => [...r.mailboxes, ...(r.shared ?? [])]),
    refetchInterval: 30_000,
  });
}

export function useIdentities() {
  return useQuery({
    queryKey: ["mail", "identities"],
    queryFn: () => api.get<Identities>("/mail/identities"),
    staleTime: 5 * 60_000,
  });
}

export function personLabel(p: Person | undefined): string {
  if (!p) return "";
  return p.name || p.address;
}

export function personFull(p: Person): string {
  return p.name ? `${p.name} <${p.address}>` : p.address;
}

/** Today: the time. This year: day and month. Older: the full date. */
export function listDate(unix: number): string {
  const d = new Date(unix * 1000);
  const now = new Date();
  if (d.toDateString() === now.toDateString()) {
    return d.toLocaleTimeString(undefined, {
      hour: "numeric",
      minute: "2-digit",
    });
  }
  if (d.getFullYear() === now.getFullYear()) {
    return d.toLocaleDateString(undefined, { day: "numeric", month: "short" });
  }
  return d.toLocaleDateString(undefined, { dateStyle: "medium" });
}

export function attachmentUrl(m: FullMessage, a: Attachment): string {
  return `/api/mail/mailboxes/${m.mailbox_id}/messages/${m.uid}/attachments/${a.index}`;
}

export function rawUrl(m: FullMessage): string {
  return `/api/mail/mailboxes/${m.mailbox_id}/messages/${m.uid}/raw`;
}

export async function fileToUpload(
  file: File,
): Promise<{ name: string; type: string; data: string }> {
  const buf = new Uint8Array(await file.arrayBuffer());
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < buf.length; i += chunk) {
    bin += String.fromCharCode(...buf.subarray(i, i + chunk));
  }
  return {
    name: file.name,
    type: file.type || "application/octet-stream",
    data: btoa(bin),
  };
}
