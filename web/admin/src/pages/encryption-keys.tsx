import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { FileKeyIcon, Trash2Icon, UploadIcon } from "lucide-react";
import { useRef, useState } from "react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { Empty, Mono, PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { Switch } from "@/components/ui/switch";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import { date } from "@/lib/format";

interface Wkd {
  address: string;
  direct: string;
  advanced: string;
  here: string;
}

interface Key {
  fingerprint: string;
  user_ids: string[];
  addresses: string[];
  algorithm: string;
  created_at: number;
  expires_at: number | null;
  uploaded_at: number;
  stripped: boolean;
  autocrypt: boolean;
  size: number;
  armored: string | null;
  wkd: Wkd[];
}

interface Mine {
  key: Key | null;
  max_size: number;
}

/** The fingerprint in groups of four, as OpenPGP apps show it. */
function grouped(fpr: string) {
  return fpr.match(/.{1,4}/g)?.join(" ") ?? fpr;
}

/** Turns a file into the upload body: armored text as it is, anything
 * else as base64. */
async function fileBody(file: File): Promise<{ armored: string } | { binary: string }> {
  const data = new Uint8Array(await file.arrayBuffer());
  const head = new TextDecoder().decode(data.slice(0, 64)).trimStart();
  if (head.startsWith("-----BEGIN PGP")) {
    return { armored: new TextDecoder().decode(data) };
  }
  let s = "";
  for (const b of data) s += String.fromCharCode(b);
  return { binary: btoa(s) };
}

function Upload({ max, replacing, onDone }: { max: number; replacing: boolean; onDone: () => void }) {
  const [text, setText] = useState("");
  const file = useRef<HTMLInputElement>(null);
  const upload = useMutation({
    mutationFn: (body: { armored: string } | { binary: string }) => api.put<{ key: Key }>("/me/openpgp", body),
    onSuccess: () => {
      toast.success(replacing ? "Key replaced" : "Key published");
      setText("");
      if (file.current) file.current.value = "";
      onDone();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <form
      className="space-y-3 rounded-lg border bg-card p-4"
      onSubmit={(e) => {
        e.preventDefault();
        upload.mutate({ armored: text });
      }}
    >
      <div className="space-y-2">
        <Label htmlFor="pgp-key">{replacing ? "Replace with another public key" : "Your public key"}</Label>
        <Textarea
          id="pgp-key"
          rows={6}
          className="font-mono text-xs"
          placeholder={"-----BEGIN PGP PUBLIC KEY BLOCK-----\n…"}
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" disabled={upload.isPending || !text.trim()}>
          <UploadIcon />
          Publish
        </Button>
        <input
          ref={file}
          type="file"
          accept=".asc,.gpg,.pgp,.key,application/pgp-keys"
          className="hidden"
          onChange={async (e) => {
            const f = e.target.files?.[0];
            if (!f) return;
            if (f.size > max) {
              toast.error(`The file is too big; keys are ${Math.round(max / 1024)} KB at most.`);
              return;
            }
            upload.mutate(await fileBody(f));
          }}
        />
        <Button type="button" variant="outline" disabled={upload.isPending} onClick={() => file.current?.click()}>
          <FileKeyIcon />
          Choose a file
        </Button>
        <p className="text-xs text-muted-foreground">
          Paste it or choose the file your OpenPGP app exported (.asc or binary). Never your private key.
        </p>
      </div>
    </form>
  );
}

export function EncryptionKeysPage() {
  const client = useQueryClient();
  const mine = useQuery({
    queryKey: ["openpgp"],
    queryFn: () => api.get<Mine>("/me/openpgp"),
  });
  const refresh = () => client.invalidateQueries({ queryKey: ["openpgp"] });
  const autocrypt = useMutation({
    mutationFn: (on: boolean) => api.patch("/me/openpgp", { autocrypt: on }),
    onSuccess: refresh,
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: () => api.del("/me/openpgp"),
    onSuccess: () => {
      toast.success("Key removed");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const key = mine.data?.key;
  return (
    <>
      <PageHeader
        title="Encryption keys"
        description="Publish your OpenPGP public key so other people's mail apps can find it and send you encrypted mail. Your private key stays in your own mail app; this server never sees it and can't read encrypted mail."
      />
      {mine.isLoading || !mine.data ? (
        <Skeleton className="h-40 w-full" />
      ) : (
        <>
          {key ? (
            <div className="mb-6 space-y-4 rounded-lg border p-4">
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Mono className="font-medium">{grouped(key.fingerprint)}</Mono>
                    <CopyButton value={key.fingerprint} label="Copy the fingerprint" />
                  </div>
                  <p className="text-sm text-muted-foreground">
                    {key.algorithm} · made {date(key.created_at)} ·{" "}
                    {key.expires_at ? `expires ${date(key.expires_at)}` : "doesn't expire"} · published{" "}
                    {date(key.uploaded_at)}
                  </p>
                </div>
                <Button variant="outline" size="sm" onClick={() => remove.mutate()} disabled={remove.isPending}>
                  <Trash2Icon />
                  Remove
                </Button>
              </div>
              <div className="space-y-1">
                <p className="text-sm font-medium">Published for</p>
                <ul className="space-y-1">
                  {key.user_ids.map((u) => (
                    <li key={u}>
                      <Badge variant="outline">{u}</Badge>
                    </li>
                  ))}
                </ul>
                {key.stripped && (
                  <p className="text-xs text-muted-foreground">
                    Other user IDs, photos and signatures by other people were left out: only your addresses here are
                    published.
                  </p>
                )}
              </div>
              <div className="flex items-start gap-3">
                <Switch
                  id="pgp-autocrypt"
                  checked={key.autocrypt}
                  onCheckedChange={(v) => autocrypt.mutate(v)}
                  disabled={autocrypt.isPending}
                  className="mt-0.5"
                />
                <div className="space-y-0.5">
                  <Label htmlFor="pgp-autocrypt">Add my key to mail I send</Label>
                  <p className="text-xs text-muted-foreground">
                    An Autocrypt header with your key goes on mail you send from {key.addresses.join(", ")}, here, from
                    mail apps and the API, so the people you write to can reply encrypted.
                  </p>
                </div>
              </div>
            </div>
          ) : (
            <div className="mb-6">
              <Empty title="No key published">
                People can still send you mail as usual; they just can't find a key to encrypt it with here.
              </Empty>
            </div>
          )}
          <Upload max={mine.data.max_size} replacing={!!key} onDone={refresh} />
          {key && key.wkd.length > 0 && (
            <Section
              className="mt-8"
              title="Web Key Directory"
              description={
                <>
                  Mail apps such as Thunderbird, GnuPG and Proton look up keys at these addresses. They need{" "}
                  <Mono>openpgpkey.&lt;domain&gt;</Mono> to point at this server, which an admin sets up in DNS.
                </>
              }
            >
              <ul className="space-y-3">
                {key.wkd.map((w) => (
                  <li key={w.address} className="space-y-1">
                    <p className="text-sm font-medium">{w.address}</p>
                    <div className="flex items-center gap-1">
                      <Mono className="truncate text-xs text-muted-foreground">{w.advanced}</Mono>
                      <CopyButton value={w.advanced} label="Copy the address" />
                    </div>
                  </li>
                ))}
              </ul>
            </Section>
          )}
          {key?.armored && (
            <Section
              title="The published key"
              description="What anyone who looks you up gets."
              action={<CopyButton value={key.armored} label="Copy the key" />}
            >
              <pre className="max-h-64 overflow-auto rounded-lg border bg-muted/40 p-4 font-mono text-xs leading-relaxed">
                {key.armored}
              </pre>
            </Section>
          )}
        </>
      )}
    </>
  );
}
