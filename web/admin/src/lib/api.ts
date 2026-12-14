// Talks to rexmail's own API on the same address. Every request carries
// the X-Rexmail header, which the server asks for on writes so that other
// sites can't post forms at it.

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

let onUnauthorized: (() => void) | null = null;

/** Called when a request comes back 401, so the app can show the login. */
export function setUnauthorizedHandler(fn: () => void) {
  onUnauthorized = fn;
}

async function request<T>(
  method: string,
  path: string,
  body?: unknown,
): Promise<T> {
  const res = await fetch(`/api${path}`, {
    method,
    credentials: "same-origin",
    headers: {
      "X-Rexmail": "1",
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  let data: unknown = null;
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = null;
    }
  }
  if (!res.ok) {
    if (res.status === 401 && !path.startsWith("/auth/")) {
      onUnauthorized?.();
    }
    const message =
      data && typeof data === "object" && "error" in data
        ? String((data as { error: unknown }).error)
        : res.statusText;
    throw new ApiError(res.status, message || `request failed (${res.status})`);
  }
  return data as T;
}

export const api = {
  get: <T>(path: string) => request<T>("GET", path),
  post: <T>(path: string, body: unknown = {}) => request<T>("POST", path, body),
  patch: <T>(path: string, body: unknown) => request<T>("PATCH", path, body),
  put: <T>(path: string, body: unknown) => request<T>("PUT", path, body),
  del: <T>(path: string, body?: unknown) => request<T>("DELETE", path, body),
};

export type Role = "admin" | "user";

export interface PasskeyInfo {
  id: number;
  name: string;
  created_at: number;
  last_used: number | null;
}

export interface Me {
  id: number;
  address: string;
  display_name: string;
  role: Role;
  /** Domains this account manages; empty unless it's a domain admin. */
  manages: string[];
  totp: boolean;
  passkeys: PasskeyInfo[];
  passkeys_available: boolean;
  hostname: string;
  session_expires?: number;
}

export type LoginResult =
  | { status: "ok"; me: Me }
  | {
      status: "second_factor";
      ticket: string;
      totp: boolean;
      passkey: boolean;
    };

export interface AuditEntry {
  at: number;
  actor: string;
  action: string;
  detail: string;
  ip?: string;
}

export interface Overview {
  hostname: string;
  version: string;
  uptime_seconds: number;
  domains: number;
  accounts: number;
  admins: number;
  without_2fa: number;
  disabled: number;
  aliases: number;
  queue: number;
  used_bytes: number;
  certificate: {
    issuer: string;
    self_signed: boolean;
    not_after: number;
    days_left: number;
  } | null;
  listeners: { name: string; addr: string }[];
  recent: AuditEntry[];
  ai: {
    configured: boolean;
    enabled: boolean;
    problem: string | null;
    model: string;
    daily_limit: number;
    people: number;
  };
}

export interface Domain {
  name: string;
  accounts: number;
  aliases: number;
  created_at: number;
}

export type RecordStatus = "ok" | "missing" | "different" | "unknown";

export interface DnsRecord {
  kind: string;
  name: string;
  content: string;
  priority: number | null;
  status: RecordStatus;
  /** Only helps mail apps find their settings; mail works without it. */
  optional: boolean;
  why: string;
  now: string[];
}

export interface DomainDns {
  domain: string;
  checked: boolean;
  records: DnsRecord[];
  /** What keeps a record from working, like a DMARC policy too weak for BIMI. */
  warnings: string[];
}

export interface Account {
  id: number;
  address: string;
  display_name: string;
  role: Role;
  disabled: boolean;
  quota_bytes: number;
  used_bytes: number;
  aliases: number;
  totp: boolean;
  passkeys: number;
  created_at: number;
  /** Domains this account manages as a domain admin. */
  manages: string[];
  resource: Resource | null;
}

export type ResourceKind = "room" | "equipment" | "other";
export type Booking = "accept" | "accept_if_free" | "manual";

export interface Resource {
  kind: ResourceKind;
  booking: Booking;
  capacity: number;
}

export interface Alias {
  address: string;
  target: string;
}
