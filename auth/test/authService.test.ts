import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { memoryAdapter } from "better-auth/adapters/memory";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAuthApp } from "../src/server.ts";
import { loadAuthConfig, TURNSTILE_TEST_SECRET } from "../src/config.ts";
import { issueToken } from "../src/opsToken.ts";
import { createCaptureMailer } from "../src/email.ts";
import { createJwtVerifier } from "../../src/jwt.ts";

// A fake Cloudflare siteverify: the widget token "pass" succeeds, anything else fails.
function fakeSiteVerify(): Promise<{ server: Server; url: string }> {
  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const ok = new URLSearchParams(body).get("response") === "pass" || body.includes('"response":"pass"');
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify(ok ? { success: true, hostname: "127.0.0.1", "error-codes": [] } : { success: false, "error-codes": ["invalid-input-response"] }));
    });
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve({ server, url: `http://127.0.0.1:${(server.address() as AddressInfo).port}/siteverify` })));
}

function freePort(): Promise<number> {
  const probe = createServer();
  return new Promise((resolve) => probe.listen(0, "127.0.0.1", () => {
    const { port } = probe.address() as AddressInfo;
    probe.close(() => resolve(port));
  }));
}

type SessionBody = { user: { id: string; email: string; emailVerified: boolean }; session: { id: string } };

const PASSWORD = "correct horse battery";
const logs: string[] = [];
const mailer = createCaptureMailer();
let origin = "";
let app: ReturnType<typeof createAuthApp>;
let verify: { server: Server; url: string };
let ip = 0;

type CallInit = RequestInit & { cookie?: string; captcha?: string; from?: string; origin?: string };

/** Each test call comes from its own address unless one is given, so rate limits only bite where a test wants them. */
function call(path: string, init: CallInit = {}) {
  const headers = new Headers(init.headers);
  headers.set("Origin", init.origin ?? origin);
  headers.set("X-Forwarded-For", init.from ?? `203.0.113.${(ip = (ip % 250) + 1)}`);
  if (init.cookie) headers.set("Cookie", init.cookie);
  if (init.captcha) headers.set("x-captcha-response", init.captcha);
  if (init.body) headers.set("Content-Type", "application/json");
  return fetch(`${origin}${path}`, { ...init, headers, redirect: "manual" });
}

const post = (path: string, body: unknown, extra: CallInit = {}) => call(path, { ...extra, method: "POST", body: JSON.stringify(body) });
const settle = () => new Promise((r) => setTimeout(r, 20)); // emails are sent after the response

function sessionCookie(response: Response): string {
  const session = response.headers.getSetCookie().find((c) => c.startsWith("__Secure-better-auth.session_token=") && !/Max-Age=0/i.test(c));
  if (!session) throw new Error(`no session cookie in ${response.status}`);
  return session.split(";")[0];
}

function lastLink(to: string): URL {
  const mail = [...mailer.outbox].reverse().find((m) => m.to === to);
  const link = mail?.text.match(/https?:\/\/\S+/)?.[0];
  if (!link) throw new Error("no link mailed");
  return new URL(link);
}

/** Signs up, follows the mailed verification link and returns the session cookie it sets. */
async function verifiedUser(email: string): Promise<string> {
  expect((await post("/v1/auth/sign-up/email", { name: "Test", email, password: PASSWORD, callbackURL: "/" }, { captcha: "pass" })).status).toBe(200);
  await settle();
  const link = lastLink(email);
  return sessionCookie(await call(`${link.pathname}${link.search}`));
}

beforeAll(async () => {
  verify = await fakeSiteVerify();
  const port = await freePort();
  origin = `http://127.0.0.1:${port}`;
  const config = loadAuthConfig({
    AUTH_ENVIRONMENT: "dev",
    PUBLIC_ORIGIN: origin,
    BETTER_AUTH_SECRET: "x".repeat(48),
    TURNSTILE_SITE_KEY: "site-key-for-tests",
    TURNSTILE_SECRET_KEY: "secret-for-tests",
    EMAIL_MODE: "capture",
  });
  app = createAuthApp(config, {
    database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [] }),
    mailer,
    log: (level, message, fields) => logs.push(JSON.stringify({ level, message, ...fields })),
    siteVerifyURL: verify.url,
  });
  await new Promise<void>((resolve) => app.server.listen(port, "127.0.0.1", () => resolve()));
});

afterAll(async () => {
  await new Promise((r) => app.server.close(r));
  await new Promise((r) => verify.server.close(r));
});

describe("auth service", () => {
  it("serves health and the public client config with the Turnstile site key", async () => {
    expect((await call("/healthz")).status).toBe(200);
    expect(await (await call("/v1/auth/client-config")).json()).toEqual({ turnstileSiteKey: "site-key-for-tests" });
  });

  it("answers 404 outside /v1/auth", async () => {
    expect((await call("/v1/translate")).status).toBe(404);
  });

  it("refuses sign-up without a passing Turnstile token", async () => {
    const body = { name: "A", email: "nocaptcha@example.test", password: PASSWORD };
    expect((await post("/v1/auth/sign-up/email", body)).status).toBe(400);
    expect((await post("/v1/auth/sign-up/email", body, { captcha: "fail" })).status).toBe(403);
    // Resending the verification email is captcha-gated too (mail bombing, sender reputation).
    expect((await post("/v1/auth/send-verification-email", { email: "nocaptcha@example.test", callbackURL: "/" })).status).toBe(400);
  });

  it("refuses passwords shorter than 10 characters", async () => {
    const response = await post("/v1/auth/sign-up/email", { name: "A", email: "short@example.test", password: "123456789" }, { captcha: "pass" });
    expect(response.status).toBe(400);
  });

  it("gives no session before the email is verified, then signs in through the mailed link", async () => {
    const email = "verify@example.test";
    const signUp = await post("/v1/auth/sign-up/email", { name: "V", email, password: PASSWORD, callbackURL: "/" }, { captcha: "pass" });
    expect(signUp.status).toBe(200);
    expect(() => sessionCookie(signUp)).toThrow();
    const early = await post("/v1/auth/sign-in/email", { email, password: PASSWORD }, { captcha: "pass" });
    expect(early.status).toBe(403);
    expect(((await early.json()) as { code: string }).code).toBe("EMAIL_NOT_VERIFIED");
    await settle();
    const link = lastLink(email);
    expect(link.origin + link.pathname).toBe(`${origin}/v1/auth/verify-email`);
    const cookie = sessionCookie(await call(`${link.pathname}${link.search}`));
    const session = (await (await call("/v1/auth/get-session", { cookie })).json()) as SessionBody;
    expect(session.user.email).toBe(email);
    expect(session.user.emailVerified).toBe(true);
  });

  it("sets the session cookie HttpOnly, Secure, SameSite=Lax with the __Secure- prefix", async () => {
    const email = "cookie@example.test";
    await verifiedUser(email);
    const signIn = await post("/v1/auth/sign-in/email", { email, password: PASSWORD }, { captcha: "pass" });
    expect(signIn.status).toBe(200);
    const raw = signIn.headers.getSetCookie().find((c) => c.startsWith("__Secure-better-auth.session_token="))!;
    expect(raw).toMatch(/HttpOnly/i);
    expect(raw).toMatch(/;\s*Secure/i);
    expect(raw).toMatch(/SameSite=Lax/i);
  });

  it("issues a 5-minute token that the gateway verifier accepts, carrying only sub and sid", async () => {
    const cookie = await verifiedUser("token@example.test");
    const response = await call("/v1/auth/token", { cookie });
    expect(response.status).toBe(200);
    const { token } = (await response.json()) as { token: string };
    const payload = JSON.parse(Buffer.from(token.split(".")[1], "base64url").toString());
    expect(Object.keys(payload).sort()).toEqual(["aud", "exp", "iat", "iss", "sid", "sub"]);
    expect(payload.exp - payload.iat).toBe(300);
    const verifier = createJwtVerifier({ jwksUrl: `${origin}/v1/auth/jwks`, issuer: origin, audience: "verba-gateway" }, fetch, () => {});
    try {
      const claims = await verifier.verify(token);
      const session = (await (await call("/v1/auth/get-session", { cookie })).json()) as SessionBody;
      expect(claims.sub).toBe(session.user.id);
      expect(claims.sid).toBe(session.session.id);
    } finally {
      verifier.close();
    }
  });

  it("gives no token without a session and none after sign-out", async () => {
    expect((await call("/v1/auth/token")).status).toBe(401);
    const cookie = await verifiedUser("signout@example.test");
    expect((await post("/v1/auth/sign-out", {}, { cookie })).status).toBe(200);
    expect((await call("/v1/auth/token", { cookie })).status).toBe(401);
  });

  it("rejects a cross-origin POST that carries the session cookie (CSRF)", async () => {
    const cookie = await verifiedUser("csrf@example.test");
    const response = await post("/v1/auth/sign-out", {}, { cookie, origin: "https://evil.example" });
    expect(response.status).toBe(403);
    expect((await call("/v1/auth/token", { cookie })).status).toBe(200);
  });

  it("resets a password through the mailed link and ends every existing session", async () => {
    const email = "reset@example.test";
    const cookie = await verifiedUser(email);
    expect((await post("/v1/auth/request-password-reset", { email, redirectTo: "/reset-password" }, { captcha: "pass" })).status).toBe(200);
    await settle();
    const link = lastLink(email);
    const redirect = await call(`${link.pathname}${link.search}`);
    expect(redirect.status).toBe(302);
    const token = new URL(redirect.headers.get("location")!, origin).searchParams.get("token");
    expect(token).toBeTruthy();
    expect((await post("/v1/auth/reset-password", { newPassword: "a brand new passphrase", token })).status).toBe(200);
    expect((await call("/v1/auth/token", { cookie })).status).toBe(401);
    expect((await post("/v1/auth/sign-in/email", { email, password: PASSWORD }, { captcha: "pass" })).status).toBe(401);
    expect((await post("/v1/auth/sign-in/email", { email, password: "a brand new passphrase" }, { captcha: "pass" })).status).toBe(200);
  });

  it("answers a reset request for an unknown address exactly like a known one", async () => {
    const response = await post("/v1/auth/request-password-reset", { email: "nobody@example.test", redirectTo: "/reset-password" }, { captcha: "pass" });
    expect(response.status).toBe(200);
  });

  it("deletes the account only with the right password and ends its session", async () => {
    const email = "delete@example.test";
    const cookie = await verifiedUser(email);
    expect((await post("/v1/auth/delete-user", { password: "wrong password!!" }, { cookie })).status).toBe(400);
    expect((await post("/v1/auth/delete-user", { password: PASSWORD }, { cookie })).status).toBe(200);
    expect((await call("/v1/auth/token", { cookie })).status).toBe(401);
    expect((await post("/v1/auth/sign-in/email", { email, password: PASSWORD }, { captcha: "pass" })).status).toBe(401);
  });

  it("rate-limits sign-in attempts from one address", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) {
      statuses.push((await post("/v1/auth/sign-in/email", { email: "limit@example.test", password: "wrong password!!" }, { captcha: "pass", from: "198.51.100.7" })).status);
    }
    expect(statuses).toContain(429);
  });

  it("lets an operator mint a gateway token only with a verified account's real password", async () => {
    const email = "ops@example.test";
    await verifiedUser(email);
    const token = await issueToken(app.auth, email, PASSWORD);
    expect(token.split(".")).toHaveLength(3);
    await expect(issueToken(app.auth, email, "wrong password!!")).rejects.toThrow();
  });

  it("refuses unsafe production configuration", () => {
    const base = { AUTH_ENVIRONMENT: "prod", PUBLIC_ORIGIN: "https://verba.example", BETTER_AUTH_SECRET: "x".repeat(48), TURNSTILE_SITE_KEY: "k", TURNSTILE_SECRET_KEY: "real", RESEND_API_KEY: "re_x", EMAIL_FROM: "Verba <a@b.c>", AUTH_DATABASE_URL: "postgres://x" };
    expect(() => loadAuthConfig(base)).not.toThrow();
    expect(() => loadAuthConfig({ ...base, PUBLIC_ORIGIN: "http://verba.example" })).toThrow(/https/);
    expect(() => loadAuthConfig({ ...base, TURNSTILE_SECRET_KEY: TURNSTILE_TEST_SECRET })).toThrow(/test key/);
    expect(() => loadAuthConfig({ ...base, EMAIL_MODE: "capture" })).toThrow(/capture/);
    expect(() => loadAuthConfig({ ...base, BETTER_AUTH_SECRET: "short" })).toThrow(/32/);
    expect(() => loadAuthConfig({ ...base, AUTH_DATABASE_URL: "" })).toThrow(/AUTH_DATABASE_URL/);
  });

  it("never logs an email address, a password or a token", () => {
    const all = logs.join("\n");
    expect(all).not.toMatch(/@example\.test/);
    expect(all).not.toContain(PASSWORD);
    expect(all).not.toMatch(/eyJ[A-Za-z0-9_-]{10,}/);
    expect(all).not.toMatch(/token=/);
  });
});
