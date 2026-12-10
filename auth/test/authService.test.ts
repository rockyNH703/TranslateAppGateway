import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { memoryAdapter } from "better-auth/adapters/memory";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAuthApp } from "../src/server.ts";
import { loadAuthConfig } from "../src/config.ts";
import { issueToken } from "../src/opsToken.ts";
import { createCaptureMailer, createOllaStackMailer, withHourlyCap, type Email } from "../src/email.ts";
import { createJwtVerifier } from "../../src/jwt.ts";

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
let ip = 0;

type CallInit = RequestInit & { cookie?: string; from?: string; origin?: string };

/** Each test call comes from its own address unless one is given, so rate limits only bite where a test wants them. */
function call(path: string, init: CallInit = {}) {
  const headers = new Headers(init.headers);
  headers.set("Origin", init.origin ?? origin);
  headers.set("X-Forwarded-For", init.from ?? `203.0.113.${(ip = (ip % 250) + 1)}`);
  if (init.cookie) headers.set("Cookie", init.cookie);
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
  expect((await post("/v1/auth/sign-up/email", { name: "Test", email, password: PASSWORD, callbackURL: "/" })).status).toBe(200);
  await settle();
  const link = lastLink(email);
  return sessionCookie(await call(`${link.pathname}${link.search}`));
}

beforeAll(async () => {
  const port = await freePort();
  origin = `http://127.0.0.1:${port}`;
  const config = loadAuthConfig({
    AUTH_ENVIRONMENT: "dev",
    PUBLIC_ORIGIN: origin,
    BETTER_AUTH_SECRET: "x".repeat(48),
    EMAIL_MODE: "capture",
  });
  app = createAuthApp(config, {
    database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [] }),
    mailer,
    log: (level, message, fields) => logs.push(JSON.stringify({ level, message, ...fields })),
  });
  await new Promise<void>((resolve) => app.server.listen(port, "127.0.0.1", () => resolve()));
});

afterAll(async () => {
  await new Promise((r) => app.server.close(r));
});

describe("auth service", () => {
  it("serves health and no captcha client config (Turnstile removed, owner decision 2026-12-10)", async () => {
    expect((await call("/healthz")).status).toBe(200);
    expect((await call("/v1/auth/client-config")).status).toBe(404);
  });

  it("answers 404 outside /v1/auth", async () => {
    expect((await call("/v1/translate")).status).toBe(404);
  });

  it("signs up without any captcha; sign-up and verification resends are rate-limited per address", async () => {
    expect((await post("/v1/auth/sign-up/email", { name: "A", email: "nocaptcha@example.test", password: PASSWORD, callbackURL: "/" })).status).toBe(200);
    const signUps: number[] = [];
    for (let i = 0; i < 7; i++) signUps.push((await post("/v1/auth/sign-up/email", { name: "B", email: `burst${i}@example.test`, password: PASSWORD }, { from: "198.51.100.9" })).status);
    expect(signUps).toContain(429);
    const resends: number[] = [];
    for (let i = 0; i < 5; i++) resends.push((await post("/v1/auth/send-verification-email", { email: "nocaptcha@example.test", callbackURL: "/" }, { from: "198.51.100.10" })).status);
    expect(resends).toContain(429);
  });

  it("refuses passwords shorter than 10 characters", async () => {
    const response = await post("/v1/auth/sign-up/email", { name: "A", email: "short@example.test", password: "123456789" });
    expect(response.status).toBe(400);
  });

  it("gives no session before the email is verified, then signs in through the mailed link", async () => {
    const email = "verify@example.test";
    const signUp = await post("/v1/auth/sign-up/email", { name: "V", email, password: PASSWORD, callbackURL: "/" });
    expect(signUp.status).toBe(200);
    expect(() => sessionCookie(signUp)).toThrow();
    const early = await post("/v1/auth/sign-in/email", { email, password: PASSWORD });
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
    const signIn = await post("/v1/auth/sign-in/email", { email, password: PASSWORD });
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
    expect((await post("/v1/auth/request-password-reset", { email, redirectTo: "/reset-password" })).status).toBe(200);
    await settle();
    const link = lastLink(email);
    const redirect = await call(`${link.pathname}${link.search}`);
    expect(redirect.status).toBe(302);
    const token = new URL(redirect.headers.get("location")!, origin).searchParams.get("token");
    expect(token).toBeTruthy();
    expect((await post("/v1/auth/reset-password", { newPassword: "a brand new passphrase", token })).status).toBe(200);
    expect((await call("/v1/auth/token", { cookie })).status).toBe(401);
    expect((await post("/v1/auth/sign-in/email", { email, password: PASSWORD })).status).toBe(401);
    expect((await post("/v1/auth/sign-in/email", { email, password: "a brand new passphrase" })).status).toBe(200);
  });

  it("answers a reset request for an unknown address exactly like a known one", async () => {
    const response = await post("/v1/auth/request-password-reset", { email: "nobody@example.test", redirectTo: "/reset-password" });
    expect(response.status).toBe(200);
  });

  it("deletes the account only with the right password and ends its session", async () => {
    const email = "delete@example.test";
    const cookie = await verifiedUser(email);
    expect((await post("/v1/auth/delete-user", { password: "wrong password!!" }, { cookie })).status).toBe(400);
    expect((await post("/v1/auth/delete-user", { password: PASSWORD }, { cookie })).status).toBe(200);
    expect((await call("/v1/auth/token", { cookie })).status).toBe(401);
    expect((await post("/v1/auth/sign-in/email", { email, password: PASSWORD })).status).toBe(401);
  });

  it("rate-limits sign-in attempts from one address", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 12; i++) {
      statuses.push((await post("/v1/auth/sign-in/email", { email: "limit@example.test", password: "wrong password!!" }, { from: "198.51.100.7" })).status);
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
    const base = { AUTH_ENVIRONMENT: "prod", PUBLIC_ORIGIN: "https://verba.example", BETTER_AUTH_SECRET: "x".repeat(48), OLLASTACK_MAIL_TOKEN: "fmd_test", OLLASTACK_MAILBOX_ID: "mbx_1", AUTH_DATABASE_URL: "postgres://x" };
    expect(() => loadAuthConfig(base)).not.toThrow();
    expect(() => loadAuthConfig({ ...base, PUBLIC_ORIGIN: "http://verba.example" })).toThrow(/https/);
    expect(() => loadAuthConfig({ ...base, OLLASTACK_MAIL_TOKEN: "" })).toThrow(/OLLASTACK_MAIL_TOKEN/);
    expect(() => loadAuthConfig({ ...base, OLLASTACK_MAILBOX_ID: "" })).toThrow(/OLLASTACK_MAILBOX_ID/);
    expect(() => loadAuthConfig({ ...base, OLLASTACK_MAILBOX_ID: "../x" })).toThrow(/OLLASTACK_MAILBOX_ID/);
    expect(() => loadAuthConfig({ ...base, EMAIL_MODE: "resend" })).toThrow(/EMAIL_MODE/);
    expect(loadAuthConfig(base).email.hourlyCap).toBe(200);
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

describe("OllaStack mailer", () => {
  const email: Email = { to: "someone@example.test", subject: "Confirm your Verba account", text: "Confirm: https://x.example/v1/auth/verify-email?token=t" };
  function fakeFetch(status: number, body: unknown) {
    const calls: { url: string; init: RequestInit }[] = [];
    const impl = (async (url: string, init: RequestInit) => {
      calls.push({ url, init });
      return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    }) as unknown as typeof fetch;
    return { calls, impl };
  }

  it("sends from the configured mailbox with the bearer token and only to, subject and text", async () => {
    const f = fakeFetch(200, { success: true, data: { id: "m1" } });
    await createOllaStackMailer("fmd_secret", "mbx_1", f.impl).send(email);
    expect(f.calls).toHaveLength(1);
    expect(f.calls[0].url).toBe("https://login.ollastack.com/api/mailboxes/mbx_1/send");
    expect(f.calls[0].init.method).toBe("POST");
    expect(new Headers(f.calls[0].init.headers).get("authorization")).toBe("Bearer fmd_secret");
    expect(f.calls[0].init.redirect).toBe("error");
    expect(JSON.parse(String(f.calls[0].init.body))).toEqual({ to: email.to, subject: email.subject, text: email.text });
  });

  it("fails on a provider error without the address, link or token in the message", async () => {
    for (const f of [fakeFetch(401, { error: { code: "UNAUTHORIZED" } }), fakeFetch(200, { success: false })]) {
      const error = await createOllaStackMailer("fmd_secret", "mbx_1", f.impl).send(email).then(() => null, (e: Error) => e);
      expect(error).toBeInstanceOf(Error);
      expect(error!.message).not.toMatch(/someone|token=|fmd_secret/);
    }
  });

  it("sends the branded HTML part with the plain-text fallback when there is one", async () => {
    const f = fakeFetch(200, { success: true });
    await createOllaStackMailer("fmd_secret", "mbx_1", f.impl).send({ ...email, html: "<p>Verba</p>" });
    expect(JSON.parse(String(f.calls[0].init.body))).toEqual({ to: email.to, subject: email.subject, text: email.text, html: "<p>Verba</p>" });
  });

  it("mails verification and reset links as branded HTML plus plain text (same link in both)", async () => {
    const address = "branded@example.test";
    await verifiedUser(address);
    const mail = [...mailer.outbox].reverse().find((m) => m.to === address)!;
    expect(mail.subject).toBe("Confirm your Verba account");
    const link = mail.text.match(/https?:\/\/\S+/)![0];
    expect(mail.html).toContain(`href="${link.replaceAll("&", "&amp;")}"`);
    expect(mail.html).toContain("Confirm email");
  });

  it("caps outgoing account email per hour (abuse and sender-reputation guard)", async () => {
    let now = 0;
    const sent: Email[] = [];
    const capped = withHourlyCap({ send: async (e) => void sent.push(e) }, 3, () => now);
    for (let i = 0; i < 3; i++) await capped.send(email);
    await expect(capped.send(email)).rejects.toThrow(/cap/);
    now += 3_600_000;
    await capped.send(email);
    expect(sent).toHaveLength(4);
  });
});
