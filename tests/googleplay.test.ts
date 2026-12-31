import { assert, assertEquals, assertRejects } from "jsr:@std/assert@1";
import { createLocalJWKSet, exportJWK, generateKeyPair, jwtVerify, SignJWT } from "npm:jose@5";
import {
  createPlayClient,
  isGooglePush,
  isPurchaseToken,
  needsAcknowledgement,
  parsePlayNotification,
  PlayApiError,
  type PlaySubscription,
  statusFromPlaySubscription,
  willCharge,
} from "../src/googleplay.ts";

const NOW = Date.parse("2027-01-10T12:00:00Z");
const TOKEN = "abcdefghijklmnopqrstuvwx.AO-J1Oy_token";
const { publicKey, privateKey } = await crypto.subtle.generateKey(
  { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
  true,
  ["sign", "verify"],
);
const pem = btoa(String.fromCharCode(...new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey))));
const serviceAccount = JSON.stringify({
  client_email: "play@example.iam.gserviceaccount.com",
  private_key: `-----BEGIN PRIVATE KEY-----\n${pem}\n-----END PRIVATE KEY-----\n`,
});

function client(answers: Response[], account = serviceAccount) {
  const calls: { url: string; method: string; body: string; auth: string | null }[] = [];
  let now = NOW;
  let logins = 0;
  const play = createPlayClient({
    packageName: "com.example.app",
    serviceAccount: account,
    now: () => now,
    fetch: (async (url: string, init: RequestInit) => {
      if (url.startsWith("https://oauth2")) {
        const params = init.body as URLSearchParams;
        const { payload } = await jwtVerify(params.get("assertion")!, publicKey, { currentDate: new Date(now) });
        assertEquals(payload.iss, "play@example.iam.gserviceaccount.com");
        assertEquals(payload.aud, "https://oauth2.googleapis.com/token");
        logins++;
        return Response.json({ access_token: `access-${logins}`, expires_in: 3600 });
      }
      const auth = new Headers(init.headers).get("authorization");
      calls.push({ url, method: init.method!, body: String(init.body ?? ""), auth });
      return answers.shift()!;
    }) as typeof fetch,
  });
  return { play, calls, later: (ms: number) => now += ms, logins: () => logins };
}

const sub = (state: string, expiryTime?: string): PlaySubscription => ({
  subscriptionState: `SUBSCRIPTION_STATE_${state}`,
  lineItems: [{ productId: "plus", expiryTime, offerDetails: { basePlanId: "annual" } }],
});

Deno.test("reads a purchase and logs in once an hour", async () => {
  const c = client([Response.json(sub("ACTIVE")), Response.json(sub("ACTIVE")), Response.json(sub("ACTIVE"))]);
  await Promise.all([c.play.getSubscription(TOKEN), c.play.getSubscription(TOKEN)]);
  assertEquals(c.logins(), 1);
  const base = "https://androidpublisher.googleapis.com/androidpublisher/v3/applications/com.example.app/purchases";
  assertEquals(c.calls[0].url, `${base}/subscriptionsv2/tokens/${TOKEN}`);
  assertEquals(c.calls[0].auth, "Bearer access-1");
  c.later(56 * 60 * 1000);
  await c.play.getSubscription(TOKEN);
  assertEquals(c.calls[2].auth, "Bearer access-2");
});

Deno.test("acknowledges and cancels", async () => {
  const c = client([new Response(""), new Response("{}")]);
  await c.play.acknowledge("plus", TOKEN);
  await c.play.cancel(TOKEN, "developer");
  assert(c.calls[0].url.endsWith(`/purchases/subscriptions/plus/tokens/${TOKEN}:acknowledge`));
  assert(c.calls[1].url.endsWith(`/purchases/subscriptionsv2/tokens/${TOKEN}:cancel`));
  assertEquals(JSON.parse(c.calls[1].body), {
    cancellationContext: { cancellationType: "DEVELOPER_REQUESTED_STOP_PAYMENTS" },
  });
});

Deno.test("tells a bad purchase from a problem on our side", async () => {
  const refused = (status: number) => Response.json({ error: { errors: [{ reason: "nope" }] } }, { status });
  for (const [status, unknown] of [[400, true], [404, true], [410, true], [401, false], [403, false], [500, false]]) {
    const c = client([refused(status as number)]);
    const err = await assertRejects(() => c.play.getSubscription(TOKEN), PlayApiError);
    assertEquals([err.isUnknownPurchase, err.reason], [unknown, "nope"]);
  }
  // A wrong key must not look like a wrong purchase, nor show up in the log.
  for (const account of ["{ secret", JSON.stringify({ private_key: "secret" })]) {
    const err = await assertRejects(() => client([], account).play.getSubscription(TOKEN), PlayApiError);
    assertEquals([err.isUnknownPurchase, err.reason], [false, "invalid_service_account"]);
  }
  const login = createPlayClient({
    packageName: "x",
    serviceAccount,
    fetch: (async () => Response.json({ error: "invalid_grant" }, { status: 400 })) as typeof fetch,
  });
  const err = await assertRejects(() => login.getSubscription(TOKEN), PlayApiError);
  assertEquals([err.isUnknownPurchase, err.reason], [false, "login_400_invalid_grant"]);
});

Deno.test("maps every state", () => {
  const future = "2027-02-10T12:00:00Z";
  const past = "2027-01-10T11:59:00Z";
  const status = (state: string, end?: string) => statusFromPlaySubscription(sub(state, end), NOW).status;
  assertEquals(status("ACTIVE", future), "active");
  assertEquals(status("ACTIVE", past), "active");
  assertEquals(status("IN_GRACE_PERIOD", future), "grace");
  assertEquals(status("CANCELED", future), "active");
  assertEquals(status("CANCELED", past), "expired");
  assertEquals(status("ON_HOLD", past), "expired");
  assertEquals(status("PAUSED", future), "expired");
  assertEquals(status("EXPIRED", past), "expired");
  assertEquals(status("PENDING", future), "inactive");
  assertEquals(status("PENDING_PURCHASE_CANCELED", future), "inactive");
  assertEquals(status("SOMETHING_NEW", future), "inactive");
  assertEquals(status("ACTIVE"), "inactive");
  assertEquals(statusFromPlaySubscription({}, NOW).status, "inactive");
  assertEquals(statusFromPlaySubscription(sub("ACTIVE", future), NOW), {
    status: "active",
    periodEnd: "2027-02-10T12:00:00.000Z",
    productId: "plus",
    basePlanId: "annual",
  });
  assert(willCharge(sub("ON_HOLD")) && !willCharge(sub("CANCELED")) && !willCharge(sub("EXPIRED")));
  assert(needsAcknowledgement({ acknowledgementState: "ACKNOWLEDGEMENT_STATE_PENDING" }));
  assert(!needsAcknowledgement({ acknowledgementState: "ACKNOWLEDGEMENT_STATE_ACKNOWLEDGED" }));
});

Deno.test("refuses tokens that could change the path", () => {
  assert(isPurchaseToken(TOKEN));
  for (const bad of ["", "short", "../".repeat(10), `${TOKEN}/x`, `${TOKEN}:cancel`, "a".repeat(1001), 5, null]) {
    assert(!isPurchaseToken(bad));
  }
});

Deno.test("accepts only Google's own push for our subscription", async () => {
  const pair = await generateKeyPair("RS256");
  const other = await generateKeyPair("RS256");
  const keys = createLocalJWKSet({ keys: [{ ...(await exportJWK(pair.publicKey)), alg: "RS256" }] });
  const good = { iss: "https://accounts.google.com", aud: "https://a/fn", email: "push@x.com", email_verified: true };
  const check = async (claims: Record<string, unknown>, key = pair.privateKey, exp = "1h") => {
    const jwt = await new SignJWT({ ...good, ...claims }).setProtectedHeader({ alg: "RS256" }).setExpirationTime(exp).sign(key);
    return await isGooglePush(`Bearer ${jwt}`, { audience: "https://a/fn", email: "push@x.com", keys });
  };
  assert(await check({}));
  assert(await check({ iss: "accounts.google.com" }));
  assert(!await check({ iss: "https://evil.example" }));
  assert(!await check({ aud: "https://b/fn" }));
  assert(!await check({ email: "someone@x.com" }));
  assert(!await check({ email_verified: false }));
  assert(!await check({}, other.privateKey));
  assert(!await check({}, pair.privateKey, "-1h"));
  assert(!await isGooglePush(null, { audience: "a", email: "b", keys }));
  assert(!await isGooglePush("Bearer x.y.z", { audience: "a", email: "b", keys }));
  // An unset configuration must never let everyone in.
  assert(!await isGooglePush("Bearer x.y.z", { audience: "", email: "", keys }));
  // Google's keys out of reach: try again later, not "refused".
  await assertRejects(async () => {
    const jwt = await new SignJWT(good).setProtectedHeader({ alg: "RS256" }).setExpirationTime("1h").sign(pair.privateKey);
    const down = () => Promise.reject(new TypeError("fetch failed"));
    await isGooglePush(`Bearer ${jwt}`, { audience: "https://a/fn", email: "push@x.com", keys: down });
  }, TypeError);
});

Deno.test("reads notifications", () => {
  const push = (inner: unknown) => ({ message: { data: btoa(JSON.stringify(inner)), messageId: "1" } });
  const packageName = "com.example.app";
  assertEquals(
    parsePlayNotification(push({ packageName, subscriptionNotification: { notificationType: 4, purchaseToken: TOKEN } })),
    { packageName, kind: "subscription", type: 4, purchaseToken: TOKEN },
  );
  assertEquals(
    parsePlayNotification(push({ packageName, voidedPurchaseNotification: { refundType: 1, purchaseToken: TOKEN } })),
    { packageName, kind: "voided", type: 1, purchaseToken: TOKEN },
  );
  assertEquals(parsePlayNotification(push({ packageName, testNotification: {} }))?.kind, "test");
  assertEquals(parsePlayNotification(push({ packageName, oneTimeProductNotification: {} }))?.kind, "other");
  assertEquals(parsePlayNotification({ message: { data: "%%%" } }), null);
  assertEquals(parsePlayNotification(push(null)), null);
  assertEquals(parsePlayNotification({}), null);
});
