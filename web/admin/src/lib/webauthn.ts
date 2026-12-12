import {
  browserSupportsWebAuthn,
  startAuthentication,
  startRegistration,
  type PublicKeyCredentialCreationOptionsJSON,
  type PublicKeyCredentialRequestOptionsJSON,
} from "@simplewebauthn/browser";

export const passkeysSupported = () => browserSupportsWebAuthn();

/** The server sends webauthn-rs's challenge, which wraps the options. */
export async function signInWithPasskey(options: { publicKey: PublicKeyCredentialRequestOptionsJSON }) {
  return startAuthentication({ optionsJSON: options.publicKey });
}

export async function createPasskey(options: { publicKey: PublicKeyCredentialCreationOptionsJSON }) {
  return startRegistration({ optionsJSON: options.publicKey });
}

/** Turns the browser's refusal into words a person can act on. */
export function passkeyError(e: unknown): string {
  if (e instanceof Error) {
    if (e.name === "NotAllowedError") return "The passkey prompt was closed or timed out.";
    if (e.name === "InvalidStateError") return "This device already has a passkey for this account.";
    return e.message;
  }
  return "The passkey didn't work.";
}
