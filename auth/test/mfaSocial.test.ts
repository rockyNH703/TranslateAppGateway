import { createHmac } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { memoryAdapter } from "better-auth/adapters/memory";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAuthApp } from "../src/server.ts";
import { loadAuthConfig } from "../src/config.ts";
import { createCaptureMailer } from "../src/email.ts";
import { createMemorySecurityStore } from "../src/security.ts";

const PASSWORD = "correct horse battery";
const mailer = createCaptureMailer();
const security = createMemorySecurityStore();
let origin = "";
let port = 0;
let app: ReturnType<typeof createAuthApp>;
let ip = 0;
// What the fake Google returns for the next ID token (tests set it); a real deployment verifies Google's signature.
let googleUser = { id: "g-0", email: "nobody@example.test", name: "Nobody" };

function freePort(): Promise<number> {
  const probe = createServer();
  return new Promise((resolve) => probe.listen(0, "127.0.0.1", () => {
    const { port: p } = probe.address() as AddressInfo;
    probe.close(() => resolve(p));
  }));
}
type CallInit = RequestInit & { cookie?: string };
function call(path: string, init: CallInit = {}) {
  const headers = new Headers(init.headers);
  headers.set("Origin", origin);
  headers.set("X-Forwarded-For", `198.18.${Math.floor(++ip / 250)}.${ip % 250}`);
  if (init.cookie) headers.set("Cookie", init.cookie);
  if (init.body) headers.set("Content-Type", "application/json");
  return fetch(`${origin}${path}`, { ...init, headers, redirect: "manual" });
}
const post = (path: string, body: unknown, extra: CallInit = {}) => call(path, { ...extra, method: "POST", body: JSON.stringify(body) });
const settle = () => new Promise((r) => setTimeout(r, 30));
function nativeCall(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; json: any }> {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : JSON.stringify(body);
    const req = httpRequest({ host: "127.0.0.1", port, path, method, headers: { ...(data ? { "Content-Type": "application/json" } : {}), "X-Forwarded-For": `192.0.2.${(ip++ % 200) + 1}`, ...headers } }, (res) => {
      let text = "";
      res.on("data", (c) => (text += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, json: text ? JSON.parse(text) : null }));
    });
    req.on("error", reject);
    req.end(data);
  });
}
const cookiesOf = (res: Response) => res.headers.getSetCookie().filter((c) => !/Max-Age=0/i.test(c)).map((c) => c.split(";")[0]);
const cookieNamed = (res: Response, name: string) => cookiesOf(res).find((c) => c.startsWith(`__Secure-better-auth.${name}=`));
const lastMail = (to: string) => [...mailer.outbox].reverse().find((m) => m.to === to);

/** RFC 6238 TOTP (SHA-1, 6 digits, 30 s) from an otpauth:// URI, as an authenticator app computes it. */
function totp(uri: string, at = Date.now()): string {
  const secret = new URL(uri).searchParams.get("secret")!.replace(/=+$/, "");
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of secret.toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(at / 30_000)));
  const h = createHmac("sha1", key).update(counter).digest();
  const o = h[h.length - 1] & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}
/** An ID token as Google would issue it (the test provider skips the signature check; a real one verifies it). */
const b64 = (o: unknown) => Buffer.from(JSON.stringify(o)).toString("base64url");
const idt = () => `${b64({ alg: "RS256", kid: "k" })}.${b64({ iss: "https://accounts.google.com", aud: "1-test.apps.googleusercontent.com", sub: googleUser.id, email: googleUser.email, email_verified: true, name: googleUser.name, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 600 })}.c2ln`;
const notCode = (uri: string) => (totp(uri) === "123456" ? "654321" : "123456");

async function verifiedUser(email: string): Promise<string> {
  expect((await post("/v1/auth/sign-up/email", { name: "Test", email, password: PASSWORD, callbackURL: "/" })).status).toBe(200);
  await settle();
  const link = new URL(lastMail(email)!.text.match(/https?:\/\/\S+/)![0]);
  const res = await call(`${link.pathname}${link.search}`);
  return cookieNamed(res, "session_token")!;
}
/** Turns two-step verification on and returns the otpauth URI and backup codes. */
async function enableMfa(cookie: string): Promise<{ uri: string; codes: string[]; cookie: string }> {
  const enabled = await post("/v1/auth/two-factor/enable", { password: PASSWORD }, { cookie });
  expect(enabled.status).toBe(200);
  const { totpURI, backupCodes } = (await enabled.json()) as { totpURI: string; backupCodes: string[] };
  const renewed = cookieNamed(enabled, "session_token") ?? cookie; // Better Auth renews the session when enabling
  const verified = await post("/v1/auth/two-factor/verify-totp", { code: totp(totpURI) }, { cookie: renewed });
  expect(verified.status).toBe(200);
  return { uri: totpURI, codes: backupCodes, cookie: cookieNamed(verified, "session_token") ?? renewed };
}

beforeAll(async () => {
  port = await freePort();
  origin = `http://127.0.0.1:${port}`;
  const config = loadAuthConfig({ AUTH_ENVIRONMENT: "dev", PUBLIC_ORIGIN: origin, BETTER_AUTH_SECRET: "z".repeat(48), EMAIL_MODE: "capture" });
  app = createAuthApp(config, {
    database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [], twoFactor: [] }),
    mailer,
    log: () => {},
    security,
    providerOverrides: {
      google: {
        clientId: "1-test.apps.googleusercontent.com",
        clientSecret: "test",
        verifyIdToken: async () => true,
        getUserInfo: async () => ({ user: { ...googleUser, emailVerified: true, image: null }, data: { sub: googleUser.id, email: googleUser.email, email_verified: true, name: googleUser.name } }),
      },
    },
  });
  await new Promise<void>((resolve) => app.server.listen(port, "127.0.0.1", () => resolve()));
});
afterAll(async () => {
  await new Promise((r) => app.server.close(r));
});

describe("two-step verification (TOTP + backup codes)", () => {
  it("is off until the first code is verified, then asks for a code at every password sign-in", async () => {
    const email = "mfa@example.test";
    const cookie0 = await verifiedUser(email);
    const enabled = await post("/v1/auth/two-factor/enable", { password: PASSWORD }, { cookie: cookie0 });
    const cookie = cookieNamed(enabled, "session_token") ?? cookie0;
    const { totpURI, backupCodes } = (await enabled.json()) as { totpURI: string; backupCodes: string[] };
    expect(totpURI).toMatch(/^otpauth:\/\/totp\/Verba:/);
    expect(new URL(totpURI).searchParams.get("issuer")).toBe("Verba");
    expect(backupCodes).toHaveLength(10);
    // Not on yet: a sign-in still gives a session directly.
    expect(cookieNamed(await post("/v1/auth/sign-in/email", { email, password: PASSWORD }), "session_token")).toBeTruthy();
    expect((await post("/v1/auth/two-factor/verify-totp", { code: notCode(totpURI) }, { cookie })).status).toBeGreaterThanOrEqual(400);
    const done = await post("/v1/auth/two-factor/verify-totp", { code: totp(totpURI) }, { cookie });
    expect(done.status).toBe(200);
    const after = cookieNamed(done, "session_token") ?? cookie;
    await settle();
    expect(lastMail(email)?.subject).toBe("Two-step verification is on");
    expect(security.events.some((e) => e.type === "mfa_enabled")).toBe(true);
    const session = (await (await call("/v1/auth/get-session", { cookie: after })).json()) as { user: { twoFactorEnabled: boolean } };
    expect(session.user.twoFactorEnabled).toBe(true);

    const signIn = await post("/v1/auth/sign-in/email", { email, password: PASSWORD });
    expect(signIn.status).toBe(200);
    expect(await signIn.json()).toMatchObject({ twoFactorRedirect: true, twoFactorMethods: ["totp"] });
    expect(cookieNamed(signIn, "session_token")).toBeUndefined();
    const pending = cookieNamed(signIn, "two_factor")!;
    expect(pending).toBeTruthy();
    expect((await post("/v1/auth/two-factor/verify-totp", { code: notCode(totpURI) }, { cookie: pending })).status).toBe(401);
    const ok = await post("/v1/auth/two-factor/verify-totp", { code: totp(totpURI) }, { cookie: pending });
    expect(ok.status).toBe(200);
    const fresh = cookieNamed(ok, "session_token")!;
    expect((await call("/v1/auth/token", { cookie: fresh })).status).toBe(200);
    await settle();
    expect(security.events.some((e) => e.type === "mfa_challenge_passed")).toBe(true);
    expect(security.events.some((e) => e.type === "mfa_challenge_failed")).toBe(true);
  });

  it("accepts each backup code once", async () => {
    const email = "backup@example.test";
    const { codes } = await enableMfa(await verifiedUser(email));
    const pending1 = cookieNamed(await post("/v1/auth/sign-in/email", { email, password: PASSWORD }), "two_factor")!;
    const used = await post("/v1/auth/two-factor/verify-backup-code", { code: codes[0] }, { cookie: pending1 });
    expect(used.status).toBe(200);
    expect(cookieNamed(used, "session_token")).toBeTruthy();
    const pending2 = cookieNamed(await post("/v1/auth/sign-in/email", { email, password: PASSWORD }), "two_factor")!;
    expect((await post("/v1/auth/two-factor/verify-backup-code", { code: codes[0] }, { cookie: pending2 })).status).toBe(401);
    expect((await post("/v1/auth/two-factor/verify-backup-code", { code: codes[1] }, { cookie: pending2 })).status).toBe(200);
  });

  it("refuses a code without the pending password step", async () => {
    const email = "nopending@example.test";
    const { uri } = await enableMfa(await verifiedUser(email));
    expect((await post("/v1/auth/two-factor/verify-totp", { code: totp(uri) })).status).toBe(401);
  });

  it("trusts a device for 30 days only when asked", async () => {
    const email = "trust@example.test";
    const { uri } = await enableMfa(await verifiedUser(email));
    const pending = cookieNamed(await post("/v1/auth/sign-in/email", { email, password: PASSWORD }), "two_factor")!;
    const ok = await post("/v1/auth/two-factor/verify-totp", { code: totp(uri), trustDevice: true }, { cookie: pending });
    const trust = cookieNamed(ok, "trust_device")!;
    expect(trust).toBeTruthy();
    const again = await post("/v1/auth/sign-in/email", { email, password: PASSWORD }, { cookie: trust });
    expect(cookieNamed(again, "session_token")).toBeTruthy();
    const elsewhere = await post("/v1/auth/sign-in/email", { email, password: PASSWORD });
    expect(cookieNamed(elsewhere, "session_token")).toBeUndefined();
  });

  it("needs the password to turn off or renew codes, and emails a notice each time", async () => {
    const email = "manage@example.test";
    const { cookie } = await enableMfa(await verifiedUser(email));
    expect((await post("/v1/auth/two-factor/generate-backup-codes", { password: "wrong password!!" }, { cookie })).status).toBe(400);
    const renewed = await post("/v1/auth/two-factor/generate-backup-codes", { password: PASSWORD }, { cookie });
    expect(((await renewed.json()) as { backupCodes: string[] }).backupCodes).toHaveLength(10);
    await settle();
    expect(lastMail(email)?.subject).toBe("New Verba backup codes");
    expect((await post("/v1/auth/two-factor/disable", { password: "wrong password!!" }, { cookie })).status).toBe(400);
    expect((await post("/v1/auth/two-factor/disable", { password: PASSWORD }, { cookie })).status).toBe(200);
    await settle();
    expect(lastMail(email)?.subject).toBe("Two-step verification was turned off");
    expect(cookieNamed(await post("/v1/auth/sign-in/email", { email, password: PASSWORD }), "session_token")).toBeTruthy();
  });

  it("works for a native app: the pending state and the session travel as headers, never to browsers", async () => {
    const email = "native-mfa@example.test";
    const { uri } = await enableMfa(await verifiedUser(email));
    const browser = await post("/v1/auth/sign-in/email", { email, password: PASSWORD });
    expect(browser.headers.get("set-two-factor-token")).toBeNull();
    const step1 = await nativeCall("POST", "/v1/auth/sign-in/email", { email, password: PASSWORD });
    expect(step1.json).toMatchObject({ twoFactorRedirect: true });
    const pending = step1.headers["set-two-factor-token"] as string;
    expect(pending).toBeTruthy();
    expect(step1.headers["set-auth-token"]).toBeUndefined();
    const step2 = await nativeCall("POST", "/v1/auth/two-factor/verify-totp", { code: totp(uri) }, { "X-Two-Factor-Token": pending });
    expect(step2.status).toBe(200);
    const bearer = step2.headers["set-auth-token"] as string;
    expect(bearer).toMatch(/^[^.]+\..+$/);
    expect((await nativeCall("GET", "/v1/auth/token", undefined, { Authorization: `Bearer ${bearer}` })).status).toBe(200);
    expect((await nativeCall("POST", "/v1/auth/two-factor/verify-totp", { code: totp(uri) }, { "X-Two-Factor-Token": "forged.value" })).status).toBe(401);
  });
});

describe("Google (and Apple) sign-in", () => {
  it("lists the configured providers (none without the owner's credentials)", async () => {
    expect(await (await call("/v1/auth/providers")).json()).toEqual({ google: false, apple: false });
  });

  it("creates an account from a verified Google ID token (native flow) and links it to an existing verified account", async () => {
    googleUser = { id: "g-new", email: "google-new@example.test", name: "Google New" };
    const created = await nativeCall("POST", "/v1/auth/sign-in/social", { provider: "google", idToken: { token: idt() } });
    expect(created.status).toBe(200);
    expect(created.headers["set-auth-token"]).toBeTruthy();
    const email = "linked@example.test";
    const cookie = await verifiedUser(email);
    googleUser = { id: "g-linked", email, name: "Linked" };
    expect((await nativeCall("POST", "/v1/auth/sign-in/social", { provider: "google", idToken: { token: idt() } })).status).toBe(200);
    const accounts = (await (await call("/v1/auth/list-accounts", { cookie })).json()) as { providerId: string }[];
    expect(accounts.map((a) => a.providerId).sort()).toEqual(["credential", "google"]);
    expect(JSON.stringify(accounts)).not.toMatch(/accessToken|idToken|"password"/);
  });

  it("removes a squatter's password when the real owner proves the email with Google", async () => {
    const email = "squatted@example.test";
    expect((await post("/v1/auth/sign-up/email", { name: "Squatter", email, password: PASSWORD, callbackURL: "/" })).status).toBe(200); // never verified
    googleUser = { id: "g-owner", email, name: "Owner" };
    const owner = await nativeCall("POST", "/v1/auth/sign-in/social", { provider: "google", idToken: { token: idt() } });
    expect(owner.status).toBe(200);
    expect((await post("/v1/auth/sign-in/email", { email, password: PASSWORD })).status).toBe(401); // the squatter's password is gone
  });

  it("asks for the second step after Google when the account has two-step verification on", async () => {
    const email = "google-mfa@example.test";
    const { uri } = await enableMfa(await verifiedUser(email));
    googleUser = { id: "g-mfa", email, name: "Mfa" };
    const res = await nativeCall("POST", "/v1/auth/sign-in/social", { provider: "google", idToken: { token: idt() } });
    expect(res.json).toMatchObject({ twoFactorRedirect: true });
    expect(res.headers["set-auth-token"]).toBeUndefined();
    const pending = res.headers["set-two-factor-token"] as string;
    const done = await nativeCall("POST", "/v1/auth/two-factor/verify-totp", { code: totp(uri) }, { "X-Two-Factor-Token": pending });
    expect(done.status).toBe(200);
    expect(done.headers["set-auth-token"]).toBeTruthy();
  });

  it("deletes a Google-only account from a fresh session without a password, but asks a password account for it", async () => {
    googleUser = { id: "g-del", email: "google-delete@example.test", name: "Del" };
    const g = await nativeCall("POST", "/v1/auth/sign-in/social", { provider: "google", idToken: { token: idt() } });
    const bearer = g.headers["set-auth-token"] as string;
    expect((await nativeCall("POST", "/v1/auth/delete-user", {}, { Authorization: `Bearer ${bearer}` })).status).toBe(200);
    const cookie = await verifiedUser("password-delete@example.test");
    const noPw = await post("/v1/auth/delete-user", {}, { cookie });
    expect(noPw.status).toBe(400);
    expect(((await noPw.json()) as { code: string }).code).toBe("PASSWORD_REQUIRED");
  });
});
