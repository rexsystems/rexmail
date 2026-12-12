import { useMutation, useQueryClient } from "@tanstack/react-query";
import { KeyRoundIcon, LoaderCircleIcon, Trash2Icon } from "lucide-react";
import { useState } from "react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { PageHeader, Section } from "@/components/page";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from "@/components/ui/input-otp";
import { Label } from "@/components/ui/label";
import { api, type Me } from "@/lib/api";
import { ago, date } from "@/lib/format";
import { useMe } from "@/lib/session";
import { createPasskey, passkeyError, passkeysSupported } from "@/lib/webauthn";

export function SecurityPage() {
  const { data: me } = useMe();
  if (!me) return null;
  return (
    <>
      <PageHeader title="Sign-in and security" description={`How you sign in as ${me.address}.`} />
      <div className="max-w-3xl">
        <NameSection me={me} />
        <PasswordSection />
        <TotpSection me={me} />
        <PasskeySection me={me} />
      </div>
    </>
  );
}

function useRefreshMe() {
  const client = useQueryClient();
  return () => client.invalidateQueries({ queryKey: ["me"] });
}

function NameSection({ me }: { me: Me }) {
  const refresh = useRefreshMe();
  const [name, setName] = useState(me.display_name);
  const save = useMutation({
    mutationFn: () => api.post("/me/name", { display_name: name.trim() }),
    onSuccess: () => {
      toast.success("Name saved");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  return (
    <Section title="Name" description="Shown to people you write to, next to your address.">
      <form
        className="flex max-w-md gap-2"
        onSubmit={(e) => {
          e.preventDefault();
          save.mutate();
        }}
      >
        <Input aria-label="Name" value={name} onChange={(e) => setName(e.target.value)} />
        <Button type="submit" variant="outline" disabled={save.isPending || name.trim() === me.display_name}>
          Save
        </Button>
      </form>
    </Section>
  );
}

function PasswordSection() {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [again, setAgain] = useState("");
  const change = useMutation({
    mutationFn: () => api.post("/me/password", { current, new: next }),
    onSuccess: () => {
      toast.success("Password changed. Other sessions were signed out.");
      setCurrent("");
      setNext("");
      setAgain("");
    },
    onError: (e) => toast.error(e.message),
  });
  const mismatch = again.length > 0 && next !== again;
  return (
    <Section title="Password" description="Used by mail apps and for this panel. At least 12 characters; changing it signs you out everywhere else.">
      <form
        className="grid max-w-md gap-4"
        onSubmit={(e) => {
          e.preventDefault();
          if (!mismatch) change.mutate();
        }}
      >
        <div className="space-y-2">
          <Label htmlFor="pw-current">Current password</Label>
          <Input id="pw-current" type="password" autoComplete="current-password" required value={current} onChange={(e) => setCurrent(e.target.value)} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="pw-new">New password</Label>
          <Input id="pw-new" type="password" autoComplete="new-password" minLength={12} required value={next} onChange={(e) => setNext(e.target.value)} />
        </div>
        <div className="space-y-2">
          <Label htmlFor="pw-again">New password again</Label>
          <Input
            id="pw-again"
            type="password"
            autoComplete="new-password"
            required
            aria-invalid={mismatch}
            value={again}
            onChange={(e) => setAgain(e.target.value)}
          />
          {mismatch && <p className="text-xs text-destructive">The two passwords differ.</p>}
        </div>
        <div>
          <Button type="submit" disabled={change.isPending || mismatch}>
            Change password
          </Button>
        </div>
      </form>
    </Section>
  );
}

interface TotpSetup {
  secret: string;
  uri: string;
  qr_svg: string;
}

function TotpSection({ me }: { me: Me }) {
  const refresh = useRefreshMe();
  const [setup, setSetup] = useState<TotpSetup | null>(null);
  const [code, setCode] = useState("");
  const [disabling, setDisabling] = useState(false);
  const [password, setPassword] = useState("");

  const start = useMutation({
    mutationFn: () => api.post<TotpSetup>("/me/totp/setup"),
    onSuccess: setSetup,
    onError: (e) => toast.error(e.message),
  });
  const enable = useMutation({
    mutationFn: (c: string) => api.post("/me/totp/enable", { code: c }),
    onSuccess: () => {
      toast.success("Authenticator app turned on");
      setSetup(null);
      setCode("");
      refresh();
    },
    onError: (e) => {
      setCode("");
      toast.error(e.message);
    },
  });
  const disable = useMutation({
    mutationFn: () => api.post("/me/totp/disable", { password }),
    onSuccess: () => {
      toast.success("Authenticator app turned off");
      setDisabling(false);
      setPassword("");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  return (
    <Section
      title="Authenticator app"
      description="After your password, the panel asks for a 6-digit code from an app such as 1Password, Aegis or Google Authenticator."
      action={me.totp ? <Badge variant="success">On</Badge> : <Badge variant="secondary">Off</Badge>}
    >
      {me.totp ? (
        disabling ? (
          <form
            className="flex max-w-md flex-wrap items-end gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              disable.mutate();
            }}
          >
            <div className="min-w-56 flex-1 space-y-2">
              <Label htmlFor="totp-off-password">Your password, to confirm</Label>
              <Input id="totp-off-password" type="password" autoComplete="current-password" autoFocus required value={password} onChange={(e) => setPassword(e.target.value)} />
            </div>
            <Button type="submit" variant="destructive" disabled={disable.isPending}>
              Turn off
            </Button>
            <Button type="button" variant="ghost" onClick={() => setDisabling(false)}>
              Cancel
            </Button>
          </form>
        ) : (
          <Button variant="outline" onClick={() => setDisabling(true)}>
            Turn off
          </Button>
        )
      ) : setup ? (
        <div className="grid gap-6 rounded-lg border bg-card p-5 sm:grid-cols-[auto_minmax(0,1fr)]">
          <img
            src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qr_svg)}`}
            alt="QR code for your authenticator app"
            className="size-44 rounded-md bg-white p-2"
          />
          <div className="min-w-0 space-y-4">
            <div>
              <p className="text-sm font-medium">1. Scan the code with your app</p>
              <p className="mt-1 text-sm text-muted-foreground">Or type this key in by hand:</p>
              <div className="mt-1.5 flex items-center gap-1">
                <code className="truncate font-mono text-sm">{setup.secret.match(/.{1,4}/g)?.join(" ")}</code>
                <CopyButton value={setup.secret} label="Copy key" />
              </div>
            </div>
            <div>
              <p className="mb-2 text-sm font-medium">2. Enter the code it shows</p>
              <InputOTP maxLength={6} value={code} onChange={setCode} onComplete={(v: string) => enable.mutate(v)} disabled={enable.isPending} inputMode="numeric" pattern="^[0-9]*$">
                <InputOTPGroup>
                  <InputOTPSlot index={0} />
                  <InputOTPSlot index={1} />
                  <InputOTPSlot index={2} />
                </InputOTPGroup>
                <InputOTPSeparator />
                <InputOTPGroup>
                  <InputOTPSlot index={3} />
                  <InputOTPSlot index={4} />
                  <InputOTPSlot index={5} />
                </InputOTPGroup>
              </InputOTP>
            </div>
            <Button variant="ghost" size="sm" onClick={() => setSetup(null)}>
              Cancel
            </Button>
          </div>
        </div>
      ) : (
        <Button onClick={() => start.mutate()} disabled={start.isPending}>
          {start.isPending && <LoaderCircleIcon className="animate-spin" />}
          Set up an authenticator app
        </Button>
      )}
    </Section>
  );
}

function PasskeySection({ me }: { me: Me }) {
  const refresh = useRefreshMe();
  const [name, setName] = useState("");
  const [adding, setAdding] = useState(false);

  const add = useMutation({
    mutationFn: async () => {
      const start = await api.post<{ options: Parameters<typeof createPasskey>[0] }>("/me/passkeys/start");
      let credential;
      try {
        credential = await createPasskey(start.options);
      } catch (e) {
        throw new Error(passkeyError(e));
      }
      return api.post("/me/passkeys/finish", { name: name.trim() || "Passkey", credential });
    },
    onSuccess: () => {
      toast.success("Passkey added");
      setName("");
      setAdding(false);
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });
  const remove = useMutation({
    mutationFn: (id: number) => api.del(`/me/passkeys/${id}`),
    onSuccess: () => {
      toast.success("Passkey removed");
      refresh();
    },
    onError: (e) => toast.error(e.message),
  });

  const unavailable = !me.passkeys_available
    ? "Passkeys need the panel to be opened at its public https address."
    : !passkeysSupported()
      ? "This browser doesn't support passkeys."
      : null;

  return (
    <Section
      title="Passkeys"
      description="Sign in with your fingerprint, face or device PIN instead of typing a code. A passkey also works on its own, without the password."
      action={
        !adding && !unavailable ? (
          <Button variant="outline" size="sm" onClick={() => setAdding(true)}>
            <KeyRoundIcon />
            Add a passkey
          </Button>
        ) : undefined
      }
    >
      {unavailable && <p className="mb-4 text-sm text-muted-foreground">{unavailable}</p>}
      {adding && (
        <form
          className="mb-4 flex max-w-md flex-wrap items-end gap-2"
          onSubmit={(e) => {
            e.preventDefault();
            add.mutate();
          }}
        >
          <div className="min-w-56 flex-1 space-y-2">
            <Label htmlFor="passkey-name">Name it so you'll recognise it</Label>
            <Input id="passkey-name" autoFocus placeholder="Work laptop" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          <Button type="submit" disabled={add.isPending}>
            Continue
          </Button>
          <Button type="button" variant="ghost" onClick={() => setAdding(false)}>
            Cancel
          </Button>
        </form>
      )}
      {me.passkeys.length === 0 ? (
        <p className="text-sm text-muted-foreground">No passkeys yet.</p>
      ) : (
        <ul className="divide-y rounded-lg border bg-card">
          {me.passkeys.map((p) => (
            <li key={p.id} className="flex items-center gap-4 px-4 py-3">
              <KeyRoundIcon className="size-4 text-muted-foreground" />
              <div className="min-w-0 flex-1">
                <p className="truncate text-sm font-medium">{p.name}</p>
                <p className="text-xs text-muted-foreground">
                  Added {date(p.created_at)}
                  {p.last_used ? ` · last used ${ago(p.last_used)}` : " · not used yet"}
                </p>
              </div>
              <Button variant="ghost" size="icon-sm" aria-label={`Remove ${p.name}`} title="Remove" onClick={() => remove.mutate(p.id)}>
                <Trash2Icon />
              </Button>
            </li>
          ))}
        </ul>
      )}
    </Section>
  );
}
