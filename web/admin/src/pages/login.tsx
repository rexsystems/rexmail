import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowLeftIcon, KeyRoundIcon, LoaderCircleIcon, LogInIcon } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router";

import { Logo } from "@/components/logo";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { InputOTP, InputOTPGroup, InputOTPSeparator, InputOTPSlot } from "@/components/ui/input-otp";
import { Label } from "@/components/ui/label";
import { Separator } from "@/components/ui/separator";
import { api, type LoginResult, type Me } from "@/lib/api";
import { passkeyError, passkeysSupported, signInWithPasskey } from "@/lib/webauthn";

type Step =
  | { kind: "password" }
  | { kind: "second"; ticket: string; totp: boolean; passkey: boolean; sso?: boolean };

/** What the server means by each single sign-on error code. */
const ssoErrors: Record<string, string> = {
  expired: "This sign-in took too long or was started in another window. Try again.",
  refused: "Your sign-in provider didn't sign you in.",
  token: "Your sign-in provider's answer couldn't be checked. Try again, or ask an admin.",
  "no-account": "There's no account here for the address your sign-in provider gave.",
  disabled: "This account is turned off; ask an admin.",
  unverified: "Your sign-in provider hasn't confirmed your mail address.",
  domain: "Your address's domain can't use single sign-on here.",
  "no-email": "Your sign-in provider didn't share your mail address.",
  "needs-2fa":
    "Single sign-on here also needs an authenticator app or passkey on your account. Sign in with your password and set one up first.",
  blocked: "Too many failed attempts from your address; try again in a few minutes.",
  provider: "Your sign-in provider can't be reached right now. Try again later.",
  busy: "Too many sign-ins at once; try again in a minute.",
  off: "Single sign-on isn't set up on this server.",
  failed: "Something went wrong; try again.",
};

/** Reads what the single sign-on callback left in the address: an error,
 * or a ticket for the account's own second step. */
function readSsoHash(): { error?: string; step?: Step } {
  const params = new URLSearchParams(window.location.hash.slice(1));
  const error = params.get("sso-error");
  if (error) return { error: ssoErrors[error] ?? ssoErrors.failed };
  const ticket = params.get("sso-ticket");
  if (ticket) {
    return {
      step: {
        kind: "second",
        ticket,
        totp: params.get("totp") === "1",
        passkey: params.get("passkey") === "1",
        sso: true,
      },
    };
  }
  return {};
}

export function LoginPage() {
  const client = useQueryClient();
  const navigate = useNavigate();
  const [step, setStep] = useState<Step>({ kind: "password" });
  const [address, setAddress] = useState("");
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const sso = useQuery({
    queryKey: ["sso"],
    queryFn: () => api.get<{ enabled: boolean; label?: string }>("/auth/sso"),
    staleTime: Infinity,
  });

  useEffect(() => {
    const { error, step } = readSsoHash();
    if (error) setError(error);
    if (step) setStep(step);
    if (error || step) {
      // The ticket shouldn't stay in the address or the history.
      window.history.replaceState(null, "", window.location.pathname);
    }
  }, []);

  function signedIn(me: Me) {
    client.setQueryData(["me"], me);
    navigate(me.role === "admin" ? "/" : "/security", { replace: true });
  }

  async function run(fn: () => Promise<void>) {
    setBusy(true);
    setError(null);
    try {
      await fn();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const submitPassword = (e: React.FormEvent) => {
    e.preventDefault();
    run(async () => {
      const res = await api.post<LoginResult>("/auth/login", { address, password });
      if (res.status === "ok") signedIn(res.me);
      else setStep({ kind: "second", ticket: res.ticket, totp: res.totp, passkey: res.passkey });
    });
  };

  const submitCode = (value: string, ticket: string) =>
    run(async () => {
      try {
        const res = await api.post<{ status: "ok"; me: Me }>("/auth/totp", { ticket, code: value });
        signedIn(res.me);
      } catch (e) {
        setCode("");
        throw e;
      }
    });

  const usePasskey = (ticket?: string) =>
    run(async () => {
      const start = await api.post<{ id: string; options: Parameters<typeof signInWithPasskey>[0] }>(
        "/auth/passkey/start",
        ticket ? { ticket } : {},
      );
      let credential;
      try {
        credential = await signInWithPasskey(start.options);
      } catch (e) {
        throw new Error(passkeyError(e));
      }
      const res = await api.post<{ status: "ok"; me: Me }>("/auth/passkey/finish", {
        id: start.id,
        ticket,
        credential,
      });
      signedIn(res.me);
    });

  return (
    <div className="grid min-h-svh lg:grid-cols-[minmax(0,1fr)_minmax(0,0.85fr)]">
      <div className="flex flex-col px-6 py-8 sm:px-12">
        <Logo />
        <div className="flex flex-1 items-center">
          <div className="w-full max-w-sm py-12">
            {step.kind === "password" ? (
              <>
                <h1 className="text-2xl font-semibold tracking-tight">Sign in</h1>
                <p className="mt-1.5 text-sm text-muted-foreground">Use your mail address and its password.</p>
                <form onSubmit={submitPassword} className="mt-8 space-y-4">
                  <div className="space-y-2">
                    <Label htmlFor="address">Mail address</Label>
                    <Input
                      id="address"
                      type="email"
                      autoComplete="username webauthn"
                      autoFocus
                      required
                      value={address}
                      onChange={(e) => setAddress(e.target.value)}
                      placeholder="you@example.com"
                    />
                  </div>
                  <div className="space-y-2">
                    <Label htmlFor="password">Password</Label>
                    <Input
                      id="password"
                      type="password"
                      autoComplete="current-password"
                      required
                      value={password}
                      onChange={(e) => setPassword(e.target.value)}
                    />
                  </div>
                  {error && (
                    <p role="alert" className="text-sm text-destructive">
                      {error}
                    </p>
                  )}
                  <Button type="submit" className="w-full" disabled={busy}>
                    {busy && <LoaderCircleIcon className="animate-spin" />}
                    Continue
                  </Button>
                </form>
                {(passkeysSupported() || sso.data?.enabled) && (
                  <div className="my-6 flex items-center gap-3 text-xs text-muted-foreground">
                    <Separator className="flex-1" />
                    or
                    <Separator className="flex-1" />
                  </div>
                )}
                <div className="space-y-3">
                  {sso.data?.enabled && (
                    <Button variant="outline" className="w-full" asChild>
                      {/* A plain link: the browser goes to the provider and back. */}
                      <a href="/api/auth/sso/start">
                        <LogInIcon />
                        Sign in with {sso.data.label}
                      </a>
                    </Button>
                  )}
                  {passkeysSupported() && (
                    <Button variant="outline" className="w-full" disabled={busy} onClick={() => usePasskey()}>
                      <KeyRoundIcon />
                      Sign in with a passkey
                    </Button>
                  )}
                </div>
              </>
            ) : (
              <>
                <button
                  type="button"
                  className="mb-6 inline-flex items-center gap-1.5 text-sm text-muted-foreground transition-colors hover:text-foreground"
                  onClick={() => {
                    setStep({ kind: "password" });
                    setError(null);
                    setCode("");
                  }}
                >
                  <ArrowLeftIcon className="size-4" />
                  {step.sso ? "Single sign-on" : address}
                </button>
                <h1 className="text-2xl font-semibold tracking-tight">Confirm it's you</h1>
                <p className="mt-1.5 text-sm text-muted-foreground">
                  {step.totp
                    ? "Enter the 6-digit code from your authenticator app."
                    : "Use one of the passkeys on this account."}
                </p>
                {step.totp && (
                  <div className="mt-8 space-y-3">
                    <InputOTP
                      maxLength={6}
                      autoFocus
                      value={code}
                      disabled={busy}
                      onChange={setCode}
                      onComplete={(v: string) => submitCode(v, step.ticket)}
                      inputMode="numeric"
                      pattern="^[0-9]*$"
                    >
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
                )}
                {error && (
                  <p role="alert" className="mt-4 text-sm text-destructive">
                    {error}
                  </p>
                )}
                {step.passkey && (
                  <Button
                    variant={step.totp ? "outline" : "default"}
                    className="mt-6 w-full"
                    disabled={busy}
                    onClick={() => usePasskey(step.ticket)}
                  >
                    <KeyRoundIcon />
                    {step.totp ? "Use a passkey instead" : "Use a passkey"}
                  </Button>
                )}
              </>
            )}
          </div>
        </div>
        <p className="text-xs text-muted-foreground">rexmail · {window.location.hostname}</p>
      </div>
      <aside className="relative hidden overflow-hidden border-l bg-sidebar lg:block">
        <div className="absolute inset-0 grid place-items-center p-16">
          <div className="max-w-sm space-y-6">
            <MailLines />
            <p className="text-lg leading-snug font-medium">
              Your own mail server. Domains, mailboxes and DNS in one place.
            </p>
            <p className="text-sm text-muted-foreground">
              Admins manage the server here. Everyone else can change their password, set up an authenticator app and
              add passkeys.
            </p>
          </div>
        </div>
      </aside>
    </div>
  );
}

/** A quiet drawing of a mailbox list, so the side panel isn't empty. */
function MailLines() {
  const rows = [
    { w: "w-28", unread: true },
    { w: "w-40", unread: true },
    { w: "w-32", unread: false },
    { w: "w-36", unread: false },
  ];
  return (
    <div className="space-y-px overflow-hidden rounded-lg border bg-card" aria-hidden="true">
      {rows.map((r, i) => (
        <div key={i} className="flex items-center gap-3 px-4 py-3">
          <span className={r.unread ? "size-1.5 rounded-full bg-primary" : "size-1.5"} />
          <div className="flex-1 space-y-1.5">
            <div className={`h-2 rounded-full ${r.unread ? "bg-foreground/55" : "bg-foreground/25"} ${r.w}`} />
            <div className="h-1.5 w-full max-w-56 rounded-full bg-foreground/10" />
          </div>
          <div className="h-1.5 w-8 rounded-full bg-foreground/15" />
        </div>
      ))}
    </div>
  );
}
