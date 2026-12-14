// Web Push in this browser: the service worker, the browser's
// subscription and telling the server about it.

import { useEffect } from "react";
import { useNavigate } from "react-router";

import { api } from "@/lib/api";

export interface PushDevice {
  id: number;
  device: string;
  created_at: number;
  last_at: number | null;
  last_ok: boolean | null;
  last_status: string;
  endpoint: string;
}

export interface PushState {
  public_key: string;
  devices: PushDevice[];
  hide_content: boolean;
  max: number;
}

/** Whether this browser can get notifications at all. */
export function pushSupported(): boolean {
  return (
    "serviceWorker" in navigator &&
    "PushManager" in window &&
    "Notification" in window
  );
}

/** iPhones and iPads only get notifications in the app on the Home Screen. */
export function needsHomeScreen(): boolean {
  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent);
  const standalone = window.matchMedia("(display-mode: standalone)").matches;
  return ios && !standalone;
}

/** Registers the service worker, which makes the webmail installable and
 *  shows notifications. Harmless where it isn't supported. */
export function registerWorker() {
  if (!("serviceWorker" in navigator)) return;
  navigator.serviceWorker.register("/sw.js", { scope: "/" }).catch(() => {});
}

function keyBytes(base64url: string): Uint8Array<ArrayBuffer> {
  const b64 = base64url.replace(/-/g, "+").replace(/_/g, "/");
  const raw = atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4));
  const out = new Uint8Array(new ArrayBuffer(raw.length));
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

export async function currentSubscription(): Promise<PushSubscription | null> {
  if (!pushSupported()) return null;
  const reg = await navigator.serviceWorker.getRegistration("/");
  return (await reg?.pushManager.getSubscription()) ?? null;
}

/** Asks for permission, subscribes this browser and tells the server. */
export async function turnOn(publicKey: string): Promise<void> {
  const permission = await Notification.requestPermission();
  if (permission !== "granted") {
    throw new Error(
      permission === "denied"
        ? "Notifications are blocked for this site. Allow them in the browser's site settings, then try again."
        : "Notifications weren't allowed.",
    );
  }
  await navigator.serviceWorker.register("/sw.js", { scope: "/" });
  const reg = await navigator.serviceWorker.ready;
  let sub = await reg.pushManager.getSubscription();
  // A subscription made with another server key can't be used.
  if (sub) {
    const old = sub.options.applicationServerKey;
    const want = keyBytes(publicKey);
    const same =
      old &&
      old.byteLength === want.byteLength &&
      new Uint8Array(old).every((b, i) => b === want[i]);
    if (!same) {
      await sub.unsubscribe();
      sub = null;
    }
  }
  sub ??= await reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: keyBytes(publicKey),
  });
  await api.post("/me/push", sub.toJSON());
}

/** Stops notifications in this browser, here and on the server. */
export async function turnOff(): Promise<void> {
  const sub = await currentSubscription();
  if (!sub) return;
  try {
    await api.del("/me/push", { endpoint: sub.endpoint });
  } finally {
    await sub.unsubscribe();
  }
}

/** Opens the message a notification was about when it is clicked while
 *  the webmail is already open. */
export function useNotificationClicks() {
  const navigate = useNavigate();
  useEffect(() => {
    if (!("serviceWorker" in navigator)) return;
    const onMessage = (e: MessageEvent) => {
      const url = e.data?.type === "open" ? e.data.url : null;
      if (typeof url === "string" && url.startsWith("/mail")) navigate(url);
    };
    navigator.serviceWorker.addEventListener("message", onMessage);
    return () =>
      navigator.serviceWorker.removeEventListener("message", onMessage);
  }, [navigate]);
}
