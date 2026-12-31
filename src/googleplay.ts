// Google Play subscriptions for Deno: reads a purchase from the Google Play
// Developer API, maps it to the portfolio's status vocabulary, acknowledges and
// cancels it, and checks the notifications Google sends (Real-time Developer
// Notifications through a Pub/Sub push subscription). WebCrypto + jose only.
//
// A purchase token says nothing by itself. Always ask Google (`getSubscription`),
// also after a notification: the notification only says that something changed,
// so duplicate and out-of-order deliveries need no special care.
//
// Google refunds a purchase that is not acknowledged within three days. Unlock
// first, then acknowledge.
//
//   const play = createPlayClient({ packageName: "com.crawik.contria", serviceAccount: Deno.env.get("…")! });
//   const sub = await play.getSubscription(purchaseToken);
//   const { status, periodEnd, productId } = statusFromPlaySubscription(sub);

import { createRemoteJWKSet, type JWTVerifyGetKey, jwtVerify } from "npm:jose@5";
import { rsaPkcs8FromPem } from "./github.ts";

const API = "https://androidpublisher.googleapis.com/androidpublisher/v3/applications";
const SCOPE = "https://www.googleapis.com/auth/androidpublisher";
const TOKEN_URL = "https://oauth2.googleapis.com/token";
const REQUEST_TIMEOUT_MS = 10_000;
/** Fetch a new access token this long before the old one expires. */
const TOKEN_REFRESH_MARGIN_MS = 5 * 60 * 1000;

/** The fields of a `SubscriptionPurchaseV2` that backends read. */
export interface PlaySubscription {
  subscriptionState?: string;
  acknowledgementState?: string;
  /** The purchase this one replaces, after a change of plan or a new start. */
  linkedPurchaseToken?: string;
  lineItems?: PlayLineItem[];
  /** Present for purchases by the Play Console's license testers. */
  testPurchase?: Record<string, unknown>;
  externalAccountIdentifiers?: { obfuscatedExternalAccountId?: string };
  [key: string]: unknown;
}

export interface PlayLineItem {
  productId?: string;
  expiryTime?: string;
  offerDetails?: { basePlanId?: string; offerId?: string };
  [key: string]: unknown;
}

/** Google refused, or did not answer (`status` 0). */
export class PlayApiError extends Error {
  constructor(public status: number, public reason: string) {
    super(`google play ${status} ${reason}`);
    this.name = "PlayApiError";
  }

  /** The purchase token is wrong, of another app, or too old. Trying again does not help. */
  get isUnknownPurchase(): boolean {
    return this.status === 400 || this.status === 404 || this.status === 410;
  }
}

export interface PlayClientOptions {
  packageName: string;
  /** The service account's JSON key file, as text. */
  serviceAccount: string;
  /** Injectable for tests. */
  fetch?: typeof fetch;
  /** Injectable for tests. */
  now?: () => number;
}

export interface PlayClient {
  getSubscription(purchaseToken: string): Promise<PlaySubscription>;
  acknowledge(productId: string, purchaseToken: string): Promise<void>;
  /** Ends the payments. `developer` is for when the subscription can no longer be used. */
  cancel(purchaseToken: string, by: "developer" | "user"): Promise<void>;
}

/** Purchase tokens are long and opaque. Refuses what could change a request's path. */
export function isPurchaseToken(v: unknown): v is string {
  return typeof v === "string" && /^[A-Za-z0-9._-]{20,1000}$/.test(v);
}

const b64url = (bytes: Uint8Array) =>
  btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const b64urlJson = (v: unknown) => b64url(new TextEncoder().encode(JSON.stringify(v)));

export function createPlayClient(opts: PlayClientOptions): PlayClient {
  const now = opts.now ?? Date.now;
  const doFetch = opts.fetch ?? fetch;
  let cached: { token: string; expiresAt: number } | null = null;
  let inFlight: Promise<string> | null = null;

  async function request(url: string, init: RequestInit): Promise<Record<string, unknown>> {
    let res: Response;
    let text: string;
    try {
      res = await doFetch(url, { ...init, signal: AbortSignal.timeout(REQUEST_TIMEOUT_MS) });
      text = await res.text();
    } catch (err) {
      const timeout = err instanceof DOMException && err.name === "TimeoutError";
      throw new PlayApiError(0, timeout ? "timeout" : "unreachable");
    }
    let body: Record<string, unknown> = {};
    try {
      body = text ? JSON.parse(text) : {};
    } catch {
      if (res.ok) throw new PlayApiError(0, "bad_response");
    }
    if (!res.ok) throw new PlayApiError(res.status, reasonFrom(body));
    return body;
  }

  /** Service account: a signed JWT is exchanged for an access token good for an hour. */
  async function mint(): Promise<string> {
    let account: { client_email?: string; private_key?: string };
    let key: CryptoKey;
    try {
      account = JSON.parse(opts.serviceAccount);
      key = await crypto.subtle.importKey(
        "pkcs8",
        rsaPkcs8FromPem(account.private_key ?? ""),
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["sign"],
      );
    } catch {
      // Never repeat the parser's message: it can quote the key.
      throw new PlayApiError(0, "invalid_service_account");
    }
    const iat = Math.floor(now() / 1000);
    const unsigned = `${b64urlJson({ alg: "RS256", typ: "JWT" })}.${
      b64urlJson({ iss: account.client_email, scope: SCOPE, aud: TOKEN_URL, iat, exp: iat + 3600 })
    }`;
    const signature = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, new TextEncoder().encode(unsigned));
    let data: Record<string, unknown>;
    try {
      data = await request(TOKEN_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
          assertion: `${unsigned}.${b64url(new Uint8Array(signature))}`,
        }),
      });
    } catch (err) {
      // A refused login must not look like a refused purchase.
      throw err instanceof PlayApiError ? new PlayApiError(0, `login_${err.status}_${err.reason}`) : err;
    }
    if (typeof data.access_token !== "string") throw new PlayApiError(0, "login_bad_response");
    cached = { token: data.access_token, expiresAt: now() + Number(data.expires_in ?? 3600) * 1000 };
    return data.access_token;
  }

  async function accessToken(): Promise<string> {
    if (cached && cached.expiresAt - now() > TOKEN_REFRESH_MARGIN_MS) return cached.token;
    inFlight ??= mint().finally(() => {
      inFlight = null;
    });
    return await inFlight;
  }

  async function call(method: "GET" | "POST", path: string, body?: unknown): Promise<Record<string, unknown>> {
    const url = `${API}/${encodeURIComponent(opts.packageName)}/purchases/${path}`;
    const headers: Record<string, string> = { Authorization: `Bearer ${await accessToken()}` };
    if (method === "POST") headers["Content-Type"] = "application/json";
    return await request(url, { method, headers, body: method === "POST" ? JSON.stringify(body ?? {}) : undefined });
  }

  return {
    async getSubscription(token) {
      return await call("GET", `subscriptionsv2/tokens/${encodeURIComponent(token)}`) as PlaySubscription;
    },
    async acknowledge(productId, token) {
      const path = `subscriptions/${encodeURIComponent(productId)}/tokens/${encodeURIComponent(token)}:acknowledge`;
      await call("POST", path);
    },
    async cancel(token, by) {
      const cancellationType = by === "developer" ? "DEVELOPER_REQUESTED_STOP_PAYMENTS" : "USER_REQUESTED_STOP_RENEWALS";
      await call("POST", `subscriptionsv2/tokens/${encodeURIComponent(token)}:cancel`, {
        cancellationContext: { cancellationType },
      });
    },
  };
}

function reasonFrom(body: Record<string, unknown>): string {
  // The API answers { error: { status, errors: [{ reason }] } }, the login { error: "…" }.
  const error = body.error as string | { status?: string; errors?: { reason?: string }[] } | undefined;
  if (typeof error === "string") return error;
  return error?.errors?.[0]?.reason ?? error?.status ?? "unknown";
}

/** Entitlement status vocabulary shared with stripe.ts and appstore/. */
export type PlaySubscriptionStatus = "active" | "grace" | "expired" | "inactive";

export interface PlayStatus {
  status: PlaySubscriptionStatus;
  periodEnd: string | null;
  productId: string | null;
  basePlanId: string | null;
}

/**
 * Status from the purchase itself. Google moves `expiryTime` forward for a grace
 * period, so `periodEnd` is right for that too. A cancelled subscription lasts
 * until it runs out. An `active` one whose `periodEnd` has just passed is being
 * renewed: give it some leeway where access is decided.
 */
export function statusFromPlaySubscription(sub: PlaySubscription, now: number = Date.now()): PlayStatus {
  const item = (sub.lineItems ?? []).reduce<PlayLineItem | null>(
    (last, next) => !last || expiry(next) > expiry(last) ? next : last,
    null,
  );
  const ends = item ? expiry(item) : 0;
  const result = (status: PlaySubscriptionStatus): PlayStatus => ({
    status,
    periodEnd: ends ? new Date(ends).toISOString() : null,
    productId: item?.productId ?? null,
    basePlanId: item?.offerDetails?.basePlanId ?? null,
  });
  // Without an end date an entitlement would last for ever.
  if (!ends) return result("inactive");
  switch (sub.subscriptionState) {
    case "SUBSCRIPTION_STATE_ACTIVE":
      return result("active");
    case "SUBSCRIPTION_STATE_IN_GRACE_PERIOD":
      return result("grace");
    case "SUBSCRIPTION_STATE_CANCELED":
      return result(ends > now ? "active" : "expired");
    case "SUBSCRIPTION_STATE_PAUSED":
    case "SUBSCRIPTION_STATE_ON_HOLD":
    case "SUBSCRIPTION_STATE_EXPIRED":
      return result("expired");
    default:
      // Not paid yet, or a state Google added later.
      return result("inactive");
  }
}

function expiry(item: PlayLineItem): number {
  return Date.parse(item.expiryTime ?? "") || 0;
}

export function needsAcknowledgement(sub: PlaySubscription): boolean {
  return sub.acknowledgementState === "ACKNOWLEDGEMENT_STATE_PENDING";
}

/** True while Google would go on charging, also after a failed payment or a pause. */
export function willCharge(sub: PlaySubscription): boolean {
  return ["ACTIVE", "IN_GRACE_PERIOD", "ON_HOLD", "PAUSED"].some((s) => sub.subscriptionState === `SUBSCRIPTION_STATE_${s}`);
}

// ── notifications ───────────────────────────────────────────────────────────

const GOOGLE_KEYS = "https://www.googleapis.com/oauth2/v3/certs";
let googleKeys: JWTVerifyGetKey | undefined;

export interface PushTokenOptions {
  /** The audience set on the Pub/Sub push subscription. */
  audience: string;
  /** The service account set on the Pub/Sub push subscription. */
  email: string;
  /** Injectable for tests. */
  keys?: JWTVerifyGetKey;
}

/**
 * True when the `Authorization` header was signed by Google for our push
 * subscription. Without this check anyone could make the function call Google.
 */
export async function isGooglePush(authorization: string | null, opts: PushTokenOptions): Promise<boolean> {
  const token = authorization?.match(/^Bearer (.+)$/i)?.[1];
  if (!token || !opts.audience || !opts.email) return false;
  const keys = opts.keys ?? (googleKeys ??= createRemoteJWKSet(new URL(GOOGLE_KEYS)));
  try {
    const { payload } = await jwtVerify(token, keys, {
      issuer: ["https://accounts.google.com", "accounts.google.com"],
      audience: opts.audience,
      algorithms: ["RS256"],
      requiredClaims: ["exp"],
    });
    return payload.email === opts.email && payload.email_verified === true;
  } catch (err) {
    // Google's keys could not be fetched: not the sender's fault, so let it try again.
    const code = (err as { code?: string }).code ?? "";
    if (!code.startsWith("ERR_J") || code === "ERR_JWKS_TIMEOUT") throw err;
    return false;
  }
}

export interface PlayNotification {
  packageName: string;
  kind: "subscription" | "voided" | "test" | "other";
  /** Google's number for what happened, for the log. */
  type?: number;
  purchaseToken?: string;
}

/** The notification inside a Pub/Sub push, or null when it is not one. */
export function parsePlayNotification(body: Record<string, unknown>): PlayNotification | null {
  const data = (body.message as { data?: unknown } | undefined)?.data;
  if (typeof data !== "string") return null;
  let inner: Record<string, any>;
  try {
    inner = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(data), (c) => c.charCodeAt(0))));
  } catch {
    return null;
  }
  if (!inner || typeof inner.packageName !== "string") return null;
  const packageName = inner.packageName;
  const sub = inner.subscriptionNotification;
  if (sub) return { packageName, kind: "subscription", type: sub.notificationType, purchaseToken: sub.purchaseToken };
  const voided = inner.voidedPurchaseNotification;
  if (voided) return { packageName, kind: "voided", type: voided.refundType, purchaseToken: voided.purchaseToken };
  return { packageName, kind: inner.testNotification ? "test" : "other" };
}
