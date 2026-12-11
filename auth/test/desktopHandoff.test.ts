import { createHash, createHmac, randomBytes } from "node:crypto";
import { createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { memoryAdapter } from "better-auth/adapters/memory";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { createAuthApp } from "../src/server.ts";
import { loadAuthConfig } from "../src/config.ts";
import { createCaptureMailer } from "../src/email.ts";
import { createMemorySecurityStore } from "../src/security.ts";

// The Windows app: its webview origin, no cookie jar, bearer session (docs/AUTH.md §6).
const DESKTOP = "http://tauri.localhost";
const PASSWORD = "correct horse battery";
const mailer = createCaptureMailer();
const security = createMemorySecurityStore();
let origin = "";
let port = 0;
let app: ReturnType<typeof createAuthApp>;
let ip = 0;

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
  headers.set("X-Forwarded-For", `198.19.${Math.floor(++ip / 250)}.${ip % 250}`);
  if (init.cookie) headers.set("Cookie", init.cookie);
  if (init.body) headers.set("Content-Type", "application/json");
  return fetch(`${origin}${path}`, { ...init, headers, redirect: "manual" });
}
const post = (path: string, body: unknown, extra: CallInit = {}) => call(path, { ...extra, method: "POST", body: JSON.stringify(body) });
type NativeResponse = { status: number; headers: Record<string, string | string[] | undefined>; json: any };
/** A request as the desktop webview sends it (Node's fetch would hide the CORS headers under test). */
function desktop(method: string, path: string, body?: unknown, headers: Record<string, string> = {}): Promise<NativeResponse> {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : JSON.stringify(body);
    const req = httpRequest({ host: "127.0.0.1", port, path, method, headers: { Origin: DESKTOP, ...(data ? { "Content-Type": "application/json" } : {}), "X-Forwarded-For": `192.0.2.${(ip++ % 200) + 1}`, ...headers } }, (res) => {
      let text = "";
      res.on("data", (c) => (text += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, json: text ? JSON.parse(text) : null }));
    });
    req.on("error", reject);
    req.end(data);
  });
}
const exposed = (r: NativeResponse) => String(r.headers["access-control-expose-headers"] ?? "").split(",").map((h) => h.trim().toLowerCase());
const settle = () => new Promise((r) => setTimeout(r, 30));
const cookieNamed = (res: Response, name: string) =>
  res.headers.getSetCookie().filter((c) => !/Max-Age=0/i.test(c)).map((c) => c.split(";")[0]).find((c) => c.startsWith(`__Secure-better-auth.${name}=`));
const lastMail = (to: string) => [...mailer.outbox].reverse().find((m) => m.to === to);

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
/** RFC 7636 S256, as the desktop app makes it. */
function pkce() {
  const verifier = randomBytes(48).toString("base64url");
  return { verifier, challenge: createHash("sha256").update(verifier).digest("base64url"), state: randomBytes(16).toString("base64url") };
}

async function verifiedUser(email: string): Promise<string> {
  expect((await post("/v1/auth/sign-up/email", { name: "Test", email, password: PASSWORD, callbackURL: "/" })).status).toBe(200);
  await settle();
  const link = new URL(lastMail(email)!.text.match(/https?:\/\/\S+/)![0]);
  return cookieNamed(await call(`${link.pathname}${link.search}`), "session_token")!;
}
/** The browser half: a signed-in web page asks for a one-time code for the app's loopback port. */
async function handoff(cookie: string, p = pkce(), appPort = 49152) {
  const res = await post("/v1/auth/desktop/handoff", { challenge: p.challenge, state: p.state, port: appPort }, { cookie });
  expect(res.status).toBe(200);
  const redirect = new URL(((await res.json()) as { redirect: string }).redirect);
  return { ...p, redirect, code: redirect.searchParams.get("code")! };
}

beforeAll(async () => {
  port = await freePort();
  origin = `http://127.0.0.1:${port}`;
  const config = loadAuthConfig({ AUTH_ENVIRONMENT: "dev", PUBLIC_ORIGIN: origin, BETTER_AUTH_SECRET: "d".repeat(48), EMAIL_MODE: "capture" });
  app = createAuthApp(config, {
    database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [], twoFactor: [] }),
    mailer,
    log: () => {},
    security,
  });
  await new Promise<void>((resolve) => app.server.listen(port, "127.0.0.1", () => resolve()));
});
afterAll(async () => {
  await new Promise((r) => app.server.close(r));
});
afterEach(() => {
  vi.useRealTimers();
});

describe("desktop app response headers", () => {
  it("can read the trust-device token next to the session token", async () => {
    const email = "desk-trust@example.test";
    const cookie0 = await verifiedUser(email);
    const enabled = await post("/v1/auth/two-factor/enable", { password: PASSWORD }, { cookie: cookie0 });
    const { totpURI } = (await enabled.json()) as { totpURI: string };
    const cookie = cookieNamed(enabled, "session_token") ?? cookie0;
    expect((await post("/v1/auth/two-factor/verify-totp", { code: totp(totpURI) }, { cookie })).status).toBe(200);

    const step1 = await desktop("POST", "/v1/auth/sign-in/email", { email, password: PASSWORD });
    const pending = step1.headers["set-two-factor-token"] as string;
    expect(pending).toBeTruthy();
    expect(exposed(step1)).toContain("set-two-factor-token");
    const step2 = await desktop("POST", "/v1/auth/two-factor/verify-totp", { code: totp(totpURI), trustDevice: true }, { "X-Two-Factor-Token": pending });
    expect(step2.status).toBe(200);
    expect(step2.headers["set-trust-device-token"]).toBeTruthy();
    expect(step2.headers["set-auth-token"]).toBeTruthy();
    expect(exposed(step2)).toEqual(expect.arrayContaining(["set-auth-token", "set-trust-device-token"]));
  });

  it("can read Retry-After on a refused sign-in", async () => {
    const email = "desk-throttle@example.test";
    await verifiedUser(email);
    let last: NativeResponse | undefined;
    for (let i = 0; i < 6; i++) last = await desktop("POST", "/v1/auth/sign-in/email", { email, password: "wrong password!!" });
    expect(last!.status).toBe(429);
    expect(Number(last!.headers["retry-after"])).toBeGreaterThan(0);
    expect(exposed(last!)).toContain("retry-after");
  });
});

describe("desktop sign-in through the browser (one-time code + PKCE)", () => {
  it("gives the app its own session once, for the account signed in on the web page", async () => {
    const email = "desk-handoff@example.test";
    const cookie = await verifiedUser(email);
    const h = await handoff(cookie);
    expect(h.redirect.origin).toBe("http://127.0.0.1:49152");
    expect(h.redirect.pathname).toBe("/callback");
    expect(h.redirect.searchParams.get("state")).toBe(h.state);
    expect(h.code).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const ex = await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: h.verifier });
    expect(ex.status).toBe(200);
    expect(ex.json.user).toMatchObject({ email });
    expect(JSON.stringify(ex.json)).not.toMatch(/token/i);
    const bearer = ex.headers["set-auth-token"] as string;
    expect(bearer).toMatch(/^[^.]+\..+$/);
    expect(exposed(ex)).toContain("set-auth-token");
    expect((await desktop("GET", "/v1/auth/token", undefined, { Authorization: `Bearer ${bearer}` })).status).toBe(200);
    const devices = (await (await call("/v1/auth/devices", { cookie })).json()) as { devices: unknown[] };
    expect(devices.devices).toHaveLength(2);
    await settle();
    expect(security.events.some((e) => e.type === "desktop_handoff" && e.userId === ex.json.user.id)).toBe(true);

    const replay = await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: h.verifier });
    expect(replay.status).toBe(400);
    expect(replay.json.code).toBe("INVALID_CODE");
  });

  it("refuses a code without its verifier, and the code is then spent", async () => {
    const h = await handoff(await verifiedUser("desk-verifier@example.test"));
    const wrong = await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: pkce().verifier });
    expect(wrong.status).toBe(400);
    expect(wrong.json.code).toBe("INVALID_CODE");
    expect(wrong.headers["set-auth-token"]).toBeUndefined();
    expect((await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: h.verifier })).status).toBe(400);
  });

  it("expires the code after 60 seconds", async () => {
    const h = await handoff(await verifiedUser("desk-expiry@example.test"));
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(Date.now() + 61_000);
    const late = await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: h.verifier });
    expect(late.status).toBe(400);
    expect(late.json.code).toBe("INVALID_CODE");
  });

  it("needs a signed-in web session and a well-formed request", async () => {
    const p = pkce();
    expect((await post("/v1/auth/desktop/handoff", { challenge: p.challenge, state: p.state, port: 49152 })).status).toBe(401);
    const cookie = await verifiedUser("desk-input@example.test");
    for (const body of [
      { challenge: p.challenge, state: p.state, port: 80 },
      { challenge: p.challenge, state: p.state, port: "49152" },
      { challenge: p.challenge.slice(1), state: p.state, port: 49152 },
      { challenge: p.challenge, state: "short", port: 49152 },
      { challenge: p.challenge, state: `${p.state}&x=1`, port: 49152 },
    ]) {
      const res = await post("/v1/auth/desktop/handoff", body, { cookie });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { code: string }).code).toBe("INVALID_REQUEST");
    }
    for (const body of [{ code: "x".repeat(43) }, { verifier: p.verifier }, { code: "bad code", verifier: p.verifier }]) {
      const res = await desktop("POST", "/v1/auth/desktop/exchange", body);
      expect(res.status).toBe(400);
      expect(res.json.code).toBe("INVALID_CODE");
    }
  });

  it("refuses an exchange driven by another site's page (login CSRF)", async () => {
    const h = await handoff(await verifiedUser("desk-csrf@example.test"));
    const form = await fetch(`${origin}/v1/auth/desktop/exchange`, {
      method: "POST",
      headers: { Origin: "https://evil.example", "Sec-Fetch-Site": "cross-site", "Content-Type": "application/x-www-form-urlencoded", "X-Forwarded-For": "203.0.113.9" },
      body: new URLSearchParams({ code: h.code, verifier: h.verifier }).toString(),
      redirect: "manual",
    });
    expect([403, 415]).toContain(form.status); // Better Auth accepts JSON bodies only; the origin gate is the second wall
    expect(form.headers.getSetCookie()).toEqual([]);
    const json = await fetch(`${origin}/v1/auth/desktop/exchange`, {
      method: "POST",
      headers: { Origin: "https://evil.example", "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.11" },
      body: JSON.stringify({ code: h.code, verifier: h.verifier }),
    });
    expect(json.status).toBe(403);
    expect(json.headers.getSetCookie()).toEqual([]);
    const noOrigin = await fetch(`${origin}/v1/auth/desktop/exchange`, {
      method: "POST",
      headers: { "Sec-Fetch-Site": "cross-site", "Content-Type": "application/json", "X-Forwarded-For": "203.0.113.10" },
      body: JSON.stringify({ code: h.code, verifier: h.verifier }),
    });
    expect(noOrigin.status).toBe(403);
    // The code was not spent by the refused attempts: the app still gets its session.
    expect((await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: h.verifier })).status).toBe(200);
  });

  it("refuses a code whose web session ended before the exchange", async () => {
    const cookie = await verifiedUser("desk-ended@example.test");
    const h = await handoff(cookie);
    expect((await post("/v1/auth/sign-out", {}, { cookie })).status).toBe(200);
    const late = await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: h.verifier });
    expect(late.status).toBe(400);
    expect(late.json.code).toBe("INVALID_CODE");
  });

  it("returns an Android app's code through its App Link on this host, never a port", async () => {
    const email = "android-handoff@example.test";
    const cookie = await verifiedUser(email);
    const p = pkce();
    const res = await post("/v1/auth/desktop/handoff", { challenge: p.challenge, state: p.state, target: "android" }, { cookie });
    expect(res.status).toBe(200);
    const redirect = new URL(((await res.json()) as { redirect: string }).redirect);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(`${origin}/app/android-callback`);
    expect([...redirect.searchParams.keys()]).toEqual(["code", "state"]);
    expect(redirect.searchParams.get("state")).toBe(p.state);

    // The Android shell's page is the hosted app itself: same origin, so the session arrives as the HttpOnly cookie.
    const ex = await post("/v1/auth/desktop/exchange", { code: redirect.searchParams.get("code"), verifier: p.verifier });
    expect(ex.status).toBe(200);
    expect(((await ex.json()) as { user: { email: string } }).user.email).toBe(email);
    expect(cookieNamed(ex, "session_token")).toBeTruthy();
  });

  it("returns an iOS app's code to /app/ios-callback on this host, never the Android path or a port", async () => {
    const email = "ios-handoff@example.test";
    const cookie = await verifiedUser(email);
    const p = pkce();
    const res = await post("/v1/auth/desktop/handoff", { challenge: p.challenge, state: p.state, target: "ios" }, { cookie });
    expect(res.status).toBe(200);
    const redirect = new URL(((await res.json()) as { redirect: string }).redirect);
    expect(`${redirect.origin}${redirect.pathname}`).toBe(`${origin}/app/ios-callback`);
    expect([...redirect.searchParams.keys()]).toEqual(["code", "state"]);
    expect(redirect.searchParams.get("state")).toBe(p.state);

    // The iOS shell's page is the hosted app itself too: the exchange is same-origin and sets the HttpOnly cookie.
    const ex = await post("/v1/auth/desktop/exchange", { code: redirect.searchParams.get("code"), verifier: p.verifier });
    expect(ex.status).toBe(200);
    expect(((await ex.json()) as { user: { email: string } }).user.email).toBe(email);
    expect(cookieNamed(ex, "session_token")).toBeTruthy();
  });

  it("refuses a mobile hand-off with a port, another target, or no target", async () => {
    const cookie = await verifiedUser("android-input@example.test");
    const p = pkce();
    for (const body of [
      { challenge: p.challenge, state: p.state, target: "android", port: 49152 },
      { challenge: p.challenge, state: p.state, target: "ios", port: 49152 },
      { challenge: p.challenge, state: p.state, target: "iOS" },
      { challenge: p.challenge, state: p.state, target: "macos" },
      { challenge: p.challenge, state: p.state, target: "constructor" },
      { challenge: p.challenge, state: p.state, target: "__proto__" },
      { challenge: p.challenge, state: p.state, target: "Android" },
      { challenge: p.challenge, state: p.state },
    ]) {
      const res = await post("/v1/auth/desktop/handoff", body, { cookie });
      expect(res.status).toBe(400);
      expect(((await res.json()) as { code: string }).code).toBe("INVALID_REQUEST");
    }
  });

  it("ends the app's session when the user signs out everywhere on the web", async () => {
    const cookie = await verifiedUser("desk-revoke@example.test");
    const h = await handoff(cookie);
    const bearer = (await desktop("POST", "/v1/auth/desktop/exchange", { code: h.code, verifier: h.verifier })).headers["set-auth-token"] as string;
    expect((await post("/v1/auth/revoke-sessions", {}, { cookie })).status).toBe(200);
    expect((await desktop("GET", "/v1/auth/token", undefined, { Authorization: `Bearer ${bearer}` })).status).toBe(401);
  });
});
