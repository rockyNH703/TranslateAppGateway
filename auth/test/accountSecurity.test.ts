import { createServer, request as httpRequest } from "node:http";
import type { AddressInfo } from "node:net";
import { memoryAdapter } from "better-auth/adapters/memory";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createAuthApp } from "../src/server.ts";
import { loadAuthConfig } from "../src/config.ts";
import { createCaptureMailer } from "../src/email.ts";
import { createMemorySecurityStore, passwordProblem } from "../src/security.ts";

const PASSWORD = "correct horse battery";
const NEW_PASSWORD = "a brand new passphrase";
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

type CallInit = RequestInit & { cookie?: string; from?: string; origin?: string | null; ua?: string };
function call(path: string, init: CallInit = {}) {
  const headers = new Headers(init.headers);
  if (init.origin !== null) headers.set("Origin", init.origin ?? origin);
  headers.set("X-Forwarded-For", init.from ?? `198.51.100.${(ip = (ip % 250) + 1)}`);
  if (init.ua) headers.set("User-Agent", init.ua);
  if (init.cookie) headers.set("Cookie", init.cookie);
  if (init.body) headers.set("Content-Type", "application/json");
  return fetch(`${origin}${path}`, { ...init, headers, redirect: "manual" });
}
const post = (path: string, body: unknown, extra: CallInit = {}) => call(path, { ...extra, method: "POST", body: JSON.stringify(body) });
const settle = () => new Promise((r) => setTimeout(r, 30));

/** A native-app style request (node:http: no Origin, no Sec-Fetch-* headers, like a mobile app's HTTP client). */
function nativeCall(method: string, path: string, body?: unknown, auth?: string): Promise<{ status: number; headers: Record<string, string | string[] | undefined>; text: string }> {
  return new Promise((resolve, reject) => {
    const data = body === undefined ? undefined : JSON.stringify(body);
    const req = httpRequest({ host: "127.0.0.1", port, path, method, headers: { ...(data ? { "Content-Type": "application/json" } : {}), ...(auth ? { Authorization: `Bearer ${auth}` } : {}), "X-Forwarded-For": "192.0.2.10" } }, (res) => {
      let text = "";
      res.on("data", (c) => (text += c));
      res.on("end", () => resolve({ status: res.statusCode ?? 0, headers: res.headers, text }));
    });
    req.on("error", reject);
    req.end(data);
  });
}

function sessionCookie(response: Response): string {
  const session = response.headers.getSetCookie().find((c) => c.startsWith("__Secure-better-auth.session_token=") && !/Max-Age=0/i.test(c));
  if (!session) throw new Error(`no session cookie in ${response.status}`);
  return session.split(";")[0];
}
function lastMail(to: string) {
  return [...mailer.outbox].reverse().find((m) => m.to === to);
}
async function verifiedUser(email: string, name = "Test"): Promise<string> {
  expect((await post("/v1/auth/sign-up/email", { name, email, password: PASSWORD, callbackURL: "/" })).status).toBe(200);
  await settle();
  const link = new URL(lastMail(email)!.text.match(/https?:\/\/\S+/)![0]);
  return sessionCookie(await call(`${link.pathname}${link.search}`));
}
const signIn = async (email: string, password = PASSWORD, extra: CallInit = {}) => post("/v1/auth/sign-in/email", { email, password }, extra);

beforeAll(async () => {
  port = await freePort();
  origin = `http://127.0.0.1:${port}`;
  const config = loadAuthConfig({ AUTH_ENVIRONMENT: "dev", PUBLIC_ORIGIN: origin, BETTER_AUTH_SECRET: "y".repeat(48), EMAIL_MODE: "capture" });
  app = createAuthApp(config, {
    database: memoryAdapter({ user: [], session: [], account: [], verification: [], jwks: [] }),
    mailer,
    log: () => {},
    security,
  });
  await new Promise<void>((resolve) => app.server.listen(port, "127.0.0.1", () => resolve()));
});
afterAll(async () => {
  await new Promise((r) => app.server.close(r));
});

describe("password policy", () => {
  it("refuses common passwords and passwords built from the email or name", () => {
    expect(passwordProblem("password123")).toBe("PASSWORD_TOO_COMMON");
    expect(passwordProblem("Qwerty UIOP")).toBe("PASSWORD_TOO_COMMON");
    expect(passwordProblem("zzzzzzzzzzzz")).toBe("PASSWORD_TOO_COMMON");
    expect(passwordProblem("maria.lopez-2026!", "maria.lopez@example.test")).toBe("PASSWORD_CONTAINS_EMAIL");
    expect(passwordProblem("Gonzalez rocks 99", "x@example.test", "Ana Gonzalez")).toBe("PASSWORD_CONTAINS_EMAIL");
    expect(passwordProblem(PASSWORD, "someone@example.test", "Some One")).toBeNull();
  });

  it("applies on sign-up with the policy's own error code", async () => {
    const weak = await post("/v1/auth/sign-up/email", { name: "N", email: "weak@example.test", password: "password123" });
    expect(weak.status).toBe(400);
    expect(((await weak.json()) as { code: string }).code).toBe("PASSWORD_TOO_COMMON");
    const mine = await post("/v1/auth/sign-up/email", { name: "N", email: "rosalind@example.test", password: "rosalind-is-great" });
    expect(((await mine.json()) as { code: string }).code).toBe("PASSWORD_CONTAINS_EMAIL");
  });

  it("applies on password reset", async () => {
    const email = "policy-reset@example.test";
    await verifiedUser(email);
    expect((await post("/v1/auth/request-password-reset", { email, redirectTo: "/reset-password" })).status).toBe(200);
    await settle();
    const link = new URL(lastMail(email)!.text.match(/https?:\/\/\S+/)![0]);
    const token = new URL((await call(`${link.pathname}${link.search}`)).headers.get("location")!, origin).searchParams.get("token");
    const weak = await post("/v1/auth/reset-password", { newPassword: "qwertyuiop", token });
    expect(((await weak.json()) as { code: string }).code).toBe("PASSWORD_TOO_COMMON");
  });
});

describe("per-address sign-in throttle", () => {
  it("answers 429 for an email after 5 failures from many addresses, even with the right password", async () => {
    const email = "throttle@example.test";
    await verifiedUser(email);
    for (let i = 0; i < 5; i++) expect((await signIn(email, "wrong password!!", { from: `203.0.113.${100 + i}` })).status).toBe(401);
    const locked = await signIn(email, PASSWORD, { from: "203.0.113.200" });
    expect(locked.status).toBe(429);
    expect(((await locked.json()) as { code: string }).code).toBe("TOO_MANY_ATTEMPTS");
    expect(Number(locked.headers.get("retry-after"))).toBeGreaterThan(0);
  });

  it("throttles an address with no account exactly the same way (no enumeration)", async () => {
    for (let i = 0; i < 5; i++) expect((await signIn("nobody-here@example.test", "wrong password!!")).status).toBe(401);
    expect((await signIn("nobody-here@example.test", "wrong password!!")).status).toBe(429);
  });

  it("counts a parallel burst atomically: from one network at most 5 guesses get checked", async () => {
    const email = "burst-one@example.test";
    await verifiedUser(email);
    const statuses = await Promise.all(Array.from({ length: 20 }, (_, i) => signIn(email, "wrong password!!", { from: `192.0.2.${i + 1}` }).then((r) => r.status)));
    expect(statuses.filter((s) => s === 401).length).toBeLessThanOrEqual(5);
    expect(statuses.filter((s) => s === 429).length).toBeGreaterThanOrEqual(15);
  });

  it("caps a distributed burst on one email at 30 checked guesses", async () => {
    const email = "burst-many@example.test";
    await verifiedUser(email);
    const statuses = await Promise.all(Array.from({ length: 45 }, (_, i) => signIn(email, "wrong password!!", { from: `10.${i}.0.1` }).then((r) => r.status)));
    expect(statuses.filter((s) => s === 401).length).toBeLessThanOrEqual(30);
    expect(statuses).toContain(429);
  });

  it("does not let one network lock the owner out", async () => {
    const email = "owner@example.test";
    await verifiedUser(email);
    for (let i = 0; i < 6; i++) await signIn(email, "wrong password!!", { from: "203.0.114.9" });
    expect((await signIn(email, PASSWORD, { from: "203.0.114.10" })).status).toBe(429); // the attacker's network
    expect((await signIn(email, PASSWORD, { from: "192.0.2.200" })).status).toBe(200); // the owner elsewhere
  });

  it("clears the count after a successful sign-in", async () => {
    const email = "clears@example.test";
    await verifiedUser(email);
    for (let i = 0; i < 4; i++) await signIn(email, "wrong password!!");
    expect((await signIn(email)).status).toBe(200);
    for (let i = 0; i < 4; i++) expect((await signIn(email, "wrong password!!")).status).toBe(401);
    expect((await signIn(email)).status).toBe(200);
  });
});

describe("password change", () => {
  it("needs the current password, always signs out other devices, keeps this one, and emails a notice", async () => {
    const email = "change@example.test";
    const first = await verifiedUser(email);
    const second = sessionCookie(await signIn(email));
    expect((await post("/v1/auth/change-password", { currentPassword: "wrong password!!", newPassword: NEW_PASSWORD }, { cookie: first })).status).toBe(400);
    const changed = await post("/v1/auth/change-password", { currentPassword: PASSWORD, newPassword: NEW_PASSWORD, revokeOtherSessions: false }, { cookie: first });
    expect(changed.status).toBe(200);
    const current = changed.headers.getSetCookie().some((c) => c.startsWith("__Secure-better-auth.session_token=") && !/Max-Age=0/i.test(c)) ? sessionCookie(changed) : first;
    expect((await call("/v1/auth/token", { cookie: second })).status).toBe(401); // signed out despite revokeOtherSessions:false
    expect((await call("/v1/auth/token", { cookie: current })).status).toBe(200);
    expect((await signIn(email)).status).toBe(401);
    expect((await signIn(email, NEW_PASSWORD)).status).toBe(200);
    await settle();
    expect(lastMail(email)?.subject).toBe("Your Verba password was changed");
    expect(security.events.some((e) => e.type === "password_changed")).toBe(true);
  });

  it("throttles password re-checks per account (change-password, delete-user)", async () => {
    const cookie = await verifiedUser("reauth@example.test");
    const statuses: number[] = [];
    for (let i = 0; i < 6; i++) statuses.push((await post("/v1/auth/change-password", { currentPassword: `wrong password ${i}!!`, newPassword: NEW_PASSWORD }, { cookie, from: `10.200.${i}.1` })).status);
    expect(statuses.slice(0, 5)).toEqual([400, 400, 400, 400, 400]);
    expect(statuses[5]).toBe(429);
    expect((await post("/v1/auth/delete-user", { password: PASSWORD }, { cookie })).status).toBe(429);
  });

  it("works the same for a native (bearer) client: forced sign-out of others, notice email, audit event, policy", async () => {
    const email = "bearer-change@example.test";
    const web = await verifiedUser(email, "Bearer Person");
    const bearer = (await nativeCall("POST", "/v1/auth/sign-in/email", { email, password: PASSWORD })).headers["set-auth-token"] as string;
    const weak = await nativeCall("POST", "/v1/auth/change-password", { currentPassword: PASSWORD, newPassword: "bearer-person-99" }, bearer);
    expect(JSON.parse(weak.text).code).toBe("PASSWORD_CONTAINS_EMAIL");
    const before = security.events.length;
    const changed = await nativeCall("POST", "/v1/auth/change-password", { currentPassword: PASSWORD, newPassword: NEW_PASSWORD, revokeOtherSessions: false }, bearer);
    expect(changed.status).toBe(200);
    await settle();
    expect((await call("/v1/auth/token", { cookie: web })).status).toBe(401);
    expect(lastMail(email)?.subject).toBe("Your Verba password was changed");
    expect(security.events.slice(before).some((e) => e.type === "password_changed")).toBe(true);
    const fresh = (changed.headers["set-auth-token"] as string) ?? bearer;
    const out = await nativeCall("POST", "/v1/auth/sign-out", {}, fresh);
    expect(out.status).toBe(200);
    await settle();
    expect(security.events.slice(before).some((e) => e.type === "sign_out")).toBe(true);
  });

  it("refuses a common new password", async () => {
    const cookie = await verifiedUser("change-weak@example.test");
    const weak = await post("/v1/auth/change-password", { currentPassword: PASSWORD, newPassword: "password1234" }, { cookie });
    expect(((await weak.json()) as { code: string }).code).toBe("PASSWORD_TOO_COMMON");
  });
});

describe("devices", () => {
  it("lists this account's devices without any session token, and revokes one by id", async () => {
    const email = "devices@example.test";
    const web = await verifiedUser(email);
    const phone = sessionCookie(await signIn(email, PASSWORD, { ua: "Verba/1.0 (iPhone; iOS 18.1)" }));
    const listed = await call("/v1/auth/devices", { cookie: web });
    expect(listed.status).toBe(200);
    const text = await listed.text();
    const { devices } = JSON.parse(text) as { devices: { id: string; current: boolean; userAgent: string | null }[] };
    expect(devices).toHaveLength(2);
    expect(devices.filter((d) => d.current)).toHaveLength(1);
    expect(text).not.toContain(decodeURIComponent(web.split("=")[1]).split(".")[0]);
    expect(text).not.toContain(decodeURIComponent(phone.split("=")[1]).split(".")[0]);
    expect(text).not.toMatch(/"token"/);
    const other = devices.find((d) => !d.current)!;
    expect(other.userAgent).toContain("iPhone");
    expect((await post("/v1/auth/devices/revoke", { id: other.id }, { cookie: web })).status).toBe(200);
    expect((await call("/v1/auth/token", { cookie: phone })).status).toBe(401);
    expect((await call("/v1/auth/token", { cookie: web })).status).toBe(200);
  });

  it("cannot revoke another account's device, an unknown id, cross-origin, or without a session", async () => {
    const mine = await verifiedUser("devices-a@example.test");
    const theirs = await verifiedUser("devices-b@example.test");
    const theirId = ((await (await call("/v1/auth/devices", { cookie: theirs })).json()) as { devices: { id: string }[] }).devices[0].id;
    expect((await post("/v1/auth/devices/revoke", { id: theirId }, { cookie: mine })).status).toBe(404);
    expect((await post("/v1/auth/devices/revoke", { id: "no-such-session" }, { cookie: mine })).status).toBe(404);
    expect((await post("/v1/auth/devices/revoke", { id: theirId })).status).toBe(401);
    expect((await post("/v1/auth/devices/revoke", { id: theirId }, { cookie: theirs, origin: "https://evil.example" })).status).toBe(403);
    expect((await call("/v1/auth/token", { cookie: theirs })).status).toBe(200);
  });

  it("signs out other devices, or every device", async () => {
    const email = "everywhere@example.test";
    const a = await verifiedUser(email);
    const b = sessionCookie(await signIn(email));
    const c = sessionCookie(await signIn(email));
    expect((await post("/v1/auth/revoke-other-sessions", {}, { cookie: a })).status).toBe(200);
    expect((await call("/v1/auth/token", { cookie: b })).status).toBe(401);
    expect((await call("/v1/auth/token", { cookie: c })).status).toBe(401);
    expect((await call("/v1/auth/token", { cookie: a })).status).toBe(200);
    const d = sessionCookie(await signIn(email));
    expect((await post("/v1/auth/revoke-sessions", {}, { cookie: d })).status).toBe(200);
    for (const cookie of [a, d]) expect((await call("/v1/auth/token", { cookie })).status).toBe(401);
  });

  it("keeps the token-revealing Better Auth routes closed and get-session without the token", async () => {
    const cookie = await verifiedUser("closed@example.test");
    expect((await call("/v1/auth/list-sessions", { cookie })).status).toBe(404);
    expect((await post("/v1/auth/revoke-session", { token: "x" }, { cookie })).status).toBe(404);
    const body = (await (await call("/v1/auth/get-session", { cookie })).json()) as { session: Record<string, unknown>; user: { email: string } };
    expect(body.user.email).toBe("closed@example.test");
    expect(body.session.id).toBeTruthy();
    expect(body.session).not.toHaveProperty("token");
    expect(body.session).not.toHaveProperty("ipAddress");
  });
});

describe("native apps (bearer)", () => {
  it("gives a native client a signed bearer token for every account route; browser pages never see it", async () => {
    const email = "native@example.test";
    await verifiedUser(email);
    const browser = await signIn(email);
    expect(browser.status).toBe(200);
    expect(browser.headers.get("set-auth-token")).toBeNull(); // web page: HttpOnly cookie only
    const mobile = await nativeCall("POST", "/v1/auth/sign-in/email", { email, password: PASSWORD });
    expect(mobile.status).toBe(200);
    const bearer = mobile.headers["set-auth-token"] as string;
    expect(bearer).toMatch(/^[^.]+\..+$/); // token.signature
    const minted = await nativeCall("GET", "/v1/auth/token", undefined, bearer);
    expect(minted.status).toBe(200);
    expect(JSON.parse(minted.text).token.split(".")).toHaveLength(3);
    expect((await nativeCall("GET", "/v1/auth/devices", undefined, bearer)).status).toBe(200);
    expect((await nativeCall("GET", "/v1/auth/token", undefined, bearer.split(".")[0])).status).toBe(401); // unsigned refused
    expect((await nativeCall("GET", "/v1/auth/token", undefined, `${bearer}x`)).status).toBe(401);
    expect((await nativeCall("POST", "/v1/auth/sign-out", {}, bearer)).status).toBe(200);
    expect((await nativeCall("GET", "/v1/auth/token", undefined, bearer)).status).toBe(401);
  });

  it("answers CORS preflights for Verba's desktop app origin only", async () => {
    const ok = await call("/v1/auth/sign-in/email", { method: "OPTIONS", origin: "tauri://localhost", headers: { "Access-Control-Request-Method": "POST" } });
    expect(ok.status).toBe(204);
    expect(ok.headers.get("access-control-allow-origin")).toBe("tauri://localhost");
    expect(ok.headers.get("access-control-allow-credentials")).toBeNull();
    const evil = await call("/v1/auth/sign-in/email", { method: "OPTIONS", origin: "https://evil.example", headers: { "Access-Control-Request-Method": "POST" } });
    expect(evil.headers.get("access-control-allow-origin")).toBeNull();
  });

  it("lets the desktop app sign in with its origin and read the bearer token", async () => {
    const email = "desktop@example.test";
    await verifiedUser(email);
    const res = await signIn(email, PASSWORD, { origin: "tauri://localhost" });
    expect(res.status).toBe(200);
    expect(res.headers.get("set-auth-token")).toBeTruthy();
    expect(res.headers.get("access-control-allow-origin")).toBe("tauri://localhost");
  });
});

describe("email links", () => {
  it("only lead back to Verba's web app (relative or same origin), never to another site or an app origin", async () => {
    const email = "links@example.test";
    for (const target of ["https://evil.example/x", "//evil.example/x", "http://tauri.localhost/x", "tauri://localhost/x"]) {
      expect((await post("/v1/auth/request-password-reset", { email, redirectTo: target })).status).toBe(403);
      expect((await post("/v1/auth/send-verification-email", { email, callbackURL: target })).status).toBe(403);
    }
    expect((await post("/v1/auth/request-password-reset", { email, redirectTo: "/reset-password" })).status).toBe(200);
    expect((await post("/v1/auth/request-password-reset", { email, redirectTo: `${origin}/reset-password` })).status).toBe(200);
  });
});

describe("audit trail", () => {
  it("records sign-ins, failures and deletion with a truncated address, and forgets a deleted account", async () => {
    const email = "audit@example.test";
    const cookie = await verifiedUser(email);
    await signIn(email, "wrong password!!", { from: "203.0.113.77" });
    const ok = await signIn(email, PASSWORD, { from: "2001:db8:1:2::5" });
    const session = (await (await call("/v1/auth/get-session", { cookie })).json()) as { user: { id: string } };
    await settle();
    const types = security.events.map((e) => e.type);
    expect(types).toEqual(expect.arrayContaining(["sign_up", "email_verified", "sign_in_failed", "sign_in"]));
    expect(security.events.some((e) => e.ipPrefix === "203.0.113.0/24")).toBe(true);
    expect(security.events.some((e) => e.ipPrefix === "2001:db8:1::/48")).toBe(true);
    expect(JSON.stringify(security.events)).not.toMatch(/203\.0\.113\.77|audit@example/);
    expect(security.events.some((e) => e.userId === session.user.id)).toBe(true);
    expect((await post("/v1/auth/delete-user", { password: PASSWORD }, { cookie: sessionCookie(ok) })).status).toBe(200);
    await settle();
    expect(security.events.some((e) => e.userId === session.user.id)).toBe(false);
    expect(security.events.at(-1)?.type).toBe("account_deleted");
  });
});
