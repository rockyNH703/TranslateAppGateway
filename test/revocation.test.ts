// P2 (mandatory accounts): every account token's login session (claim sid) is checked against gw.active_sessions after
// the verified-token cache, with a 30 s answer cache and a 5 minute grace for confirmed sessions while the database is
// down; open speech sessions are re-checked and closed with 4401 once their session ends. Every /v1 route needs a token.
import type { AddressInfo } from "node:net";
import { type CryptoKey, exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";
import { afterAll, afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { WebSocketServer } from "ws";
import { createApp } from "../src/app.ts";
import { signToken } from "../src/auth.ts";
import { loadConfig } from "../src/config.ts";
import type { Store } from "../src/store.ts";

const SECRET = "r".repeat(40);
const ISSUER = "https://auth.verba.test";
const AUDIENCE = "verba-gateway";
let signing: { privateKey: CryptoKey; jwk: JWK };

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const fakeFetch: typeof fetch = async (input) => {
  const url = String(input);
  if (url === "http://auth.test/jwks") return json({ keys: [signing.jwk] });
  if (url.endsWith("/v1/languages") && url.includes("ai.test")) return json({ data: [{ code: "en", name: "English" }, { code: "es", name: "Spanish" }] });
  if (url.endsWith("/v1/languages") && url.includes("asr.test")) return json({ data: [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] });
  if (url.endsWith("/v1/languages")) return json({ data: [{ code: "es", name: "Spanish", default_voice: "noa", voices: ["noa"] }] });
  if (url.endsWith("/voices")) return json({ voices: [] });
  if (url.endsWith("/v1/translate")) return json({ translation: "hola", target: "es", numbers_verified: true });
  return json({ error: { code: "not_found" } }, 404);
};

// Speech provider stand-in; counts closed provider sockets so a test can see the upstream being stopped.
let providerClosed = 0;
const provider = new WebSocketServer({ port: 0, host: "127.0.0.1" });
provider.on("connection", (socket) => {
  socket.send(JSON.stringify({ type: "session.created", session: {} }));
  socket.on("message", (data) => {
    const m = JSON.parse(String(data)) as { type: string; session?: unknown };
    if (m.type === "session.update") socket.send(JSON.stringify({ type: "session.updated", session: m.session }));
  });
  socket.on("close", () => void (providerClosed += 1));
});

/** The gateway's view of gw.active_sessions: a set of live session ids, a query counter and an outage switch. */
function sessionStore() {
  const active = new Set<string>();
  let queries = 0;
  let down = false;
  const store: Store = {
    loadBudgets: async () => [],
    addBudgets: async () => [],
    addEvents: async () => undefined,
    purge: async () => undefined,
    ping: async () => undefined,
    close: async () => undefined,
    sessionActive: async (sid) => {
      queries += 1;
      if (down) throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
      return active.has(sid);
    },
  };
  return { store, active, queries: () => queries, setDown: (value: boolean) => (down = value) };
}

const baseEnv = {
  OLLALINK_API_KEY: "k",
  GATEWAY_TOKEN_SECRET: SECRET,
  OLLALINK_AI_URL: "http://ai.test",
  OLLALINK_TTS_URL: "http://tts.test",
  OLLALINK_ASR_HTTP_URL: "http://asr.test",
  ALLOW_INSECURE_UPSTREAM: "true",
  ASR_WARM_POOL: "0",
  AUTH_JWKS_URL: "http://auth.test/jwks",
  AUTH_ISSUER: ISSUER,
  AUTH_AUDIENCE: AUDIENCE,
};

const running: Array<{ close: () => Promise<void> }> = [];
async function start(env: Record<string, string> = {}, store: Store | null = null) {
  const app = createApp(loadConfig({ ...baseEnv, OLLALINK_ASR_WS_URL: `ws://127.0.0.1:${(provider.address() as AddressInfo).port}`, ...env }), {
    fetchImpl: fakeFetch,
    store,
    log: () => {},
  });
  await app.init();
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  running.push(app);
  return `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
}

async function jwt(sid: string, claims: { iat?: number; exp?: number } = {}) {
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ sid })
    .setProtectedHeader({ alg: "EdDSA", kid: signing.jwk.kid })
    .setSubject("user-1")
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt(claims.iat ?? now)
    .setExpirationTime(claims.exp ?? now + 300)
    .sign(signing.privateKey);
}

const languages = (base: string, token: string) => fetch(`${base}/v1/languages`, { headers: { Authorization: `Bearer ${token}` } });
const errorOf = async (res: Response) => ((await res.json()) as { error: { code: string; message: string } }).error;

beforeAll(async () => {
  await new Promise<void>((resolve) => (provider.address() ? resolve() : provider.once("listening", () => resolve())));
  const { privateKey, publicKey } = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
  signing = { privateKey, jwk: { ...(await exportJWK(publicKey)), kid: "kid-r", alg: "EdDSA", use: "sig" } };
});
afterEach(() => vi.useRealTimers());
afterAll(async () => {
  await Promise.all(running.map((app) => app.close()));
  provider.close();
});

describe("session revocation (gw.active_sessions)", () => {
  it("refuses a token whose login session was revoked, expired or never existed", async () => {
    const db = sessionStore();
    const base = await start({}, db.store);
    db.active.add("live");
    expect((await languages(base, await jwt("live"))).status).toBe(200);
    const res = await languages(base, await jwt("revoked"));
    expect(res.status).toBe(401);
    expect(await errorOf(res)).toEqual({ code: "unauthorized", message: "Session ended. Sign in again." });
  });

  it("notices a revocation within 30 s even when the token itself is served from the verified-token cache", async () => {
    const db = sessionStore();
    const base = await start({}, db.store);
    db.active.add("s-cache");
    const t0 = Date.now();
    vi.useFakeTimers({ toFake: ["Date"], now: t0 });
    const token = await jwt("s-cache");
    expect((await languages(base, token)).status).toBe(200);
    const after = db.queries();
    vi.setSystemTime(t0 + 10_000);
    expect((await languages(base, token)).status).toBe(200);
    expect(db.queries()).toBe(after); // the answer is cached for 30 s: no query per request
    db.active.delete("s-cache"); // signed out at t0 + 10 s
    vi.setSystemTime(t0 + 29_000);
    expect((await languages(base, token)).status).toBe(200); // still inside the cached answer
    vi.setSystemTime(t0 + 30_500);
    const res = await languages(base, token);
    expect(res.status).toBe(401);
    expect((await errorOf(res)).code).toBe("unauthorized");
  });

  it("caches a negative answer too, then re-checks it after 30 s", async () => {
    const db = sessionStore();
    const base = await start({}, db.store);
    const t0 = Date.now();
    vi.useFakeTimers({ toFake: ["Date"], now: t0 });
    const token = await jwt("s-late");
    expect((await languages(base, token)).status).toBe(401);
    const after = db.queries();
    expect((await languages(base, token)).status).toBe(401);
    expect(db.queries()).toBe(after);
    db.active.add("s-late");
    vi.setSystemTime(t0 + 31_000);
    expect((await languages(base, token)).status).toBe(200);
  });

  it("keeps recently confirmed sessions working while the database is down, and answers 503 for unknown ones", async () => {
    const db = sessionStore();
    const base = await start({}, db.store);
    db.active.add("s-known");
    db.active.add("s-unknown");
    const t0 = Date.now();
    vi.useFakeTimers({ toFake: ["Date"], now: t0 });
    const known = await jwt("s-known", { exp: Math.floor(t0 / 1000) + 3600 }); // outlives the 5 minutes below
    expect((await languages(base, known)).status).toBe(200);
    db.setDown(true);
    vi.setSystemTime(t0 + 60_000); // cache expired; database down; confirmed a minute ago
    expect((await languages(base, known)).status).toBe(200);
    const unknown = await languages(base, await jwt("s-unknown"));
    expect(unknown.status).toBe(503);
    expect(unknown.headers.get("retry-after")).toBe("5");
    expect((await errorOf(unknown)).code).toBe("auth_unavailable");
    vi.setSystemTime(t0 + 5 * 60_000 + 1_000); // the last confirmation is now over 5 minutes old
    expect((await languages(base, known)).status).toBe(503);
    db.setDown(false);
    vi.setSystemTime(t0 + 5 * 60_000 + 40_000);
    expect((await languages(base, known)).status).toBe(200);
  });

  it("treats a gateway without a database as unreachable: account tokens get 503, legacy tokens are not checked", async () => {
    const base = await start({}, null);
    const res = await languages(base, await jwt("s-any"));
    expect(res.status).toBe(503);
    expect((await errorOf(res)).code).toBe("auth_unavailable");
    const legacy = signToken({ sub: crypto.randomUUID(), plt: "web" }, Buffer.from(SECRET), 900).token;
    expect((await languages(base, legacy)).status).toBe(200);
  });

  it("tells a speech client that sign-in is unavailable (not that its token is bad) when the session cannot be checked", async () => {
    const base = await start({}, null);
    const url = `${base.replace("http", "ws")}/v1/asr/realtime`;
    const refused = new WebSocket(url, ["verba.v1", `bearer.${await jwt("s-any")}`]);
    expect(await new Promise((resolve) => ((refused.onopen = () => resolve("open")), (refused.onerror = () => resolve("refused"))))).toBe("refused");
    const ws = new WebSocket(url, ["verba.v1"]);
    const messages: Array<{ type: string; code?: string }> = [];
    ws.onmessage = (e) => messages.push(JSON.parse(String(e.data)) as { type: string; code?: string });
    const closed = new Promise<number>((resolve) => (ws.onclose = (e) => resolve(e.code)));
    await new Promise<void>((resolve) => (ws.onopen = () => resolve()));
    ws.send(JSON.stringify({ type: "auth", token: await jwt("s-any") }));
    expect(await closed).toBe(1011);
    expect(messages).toContainEqual(expect.objectContaining({ type: "error", code: "auth_unavailable" }));
  });

  it("closes an open speech session with 4401 and stops the provider once its login session ends", async () => {
    const db = sessionStore();
    const base = await start({ ASR_SESSION_RECHECK_MS: "200" }, db.store);
    db.active.add("s-live");
    const ws = new WebSocket(`${base.replace("http", "ws")}/v1/asr/realtime`, ["verba.v1", `bearer.${await jwt("s-live")}`]);
    const messages: Array<{ type: string; code?: string }> = [];
    ws.onmessage = (e) => messages.push(JSON.parse(String(e.data)) as { type: string; code?: string });
    const closed = new Promise<number>((resolve) => (ws.onclose = (e) => resolve(e.code)));
    const end = Date.now() + 3000;
    while (!messages.some((m) => m.type === "ready") && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
    expect(messages.map((m) => m.type)).toContain("ready");
    const providerClosedBefore = providerClosed;
    await new Promise((r) => setTimeout(r, 500)); // several re-checks while the session is live: still open
    expect(ws.readyState).toBe(WebSocket.OPEN);
    db.active.delete("s-live");
    expect(await closed).toBe(4401);
    expect(messages).toContainEqual(expect.objectContaining({ type: "error", code: "unauthorized" }));
    const stop = Date.now() + 2000;
    while (providerClosed === providerClosedBefore && Date.now() < stop) await new Promise((r) => setTimeout(r, 20));
    expect(providerClosed).toBeGreaterThan(providerClosedBefore);
  });
});

describe("mandatory accounts: no /v1 route without a valid token (legacy sessions off)", () => {
  const routes: Array<[string, string, unknown?]> = [
    ["GET", "/v1/languages"],
    ["GET", "/v1/tts/voices?language=es"],
    ["POST", "/v1/translate", { text: "hi", target: "es" }],
    ["POST", "/v1/tts", { text: "hi", language: "es" }],
    ["GET", "/v1/nope"],
  ];

  async function bypassTokens(): Promise<Array<[string, string | null]>> {
    const now = Math.floor(Date.now() / 1000);
    const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
    const claims = { sub: "user-1", sid: "s-bypass", iss: ISSUER, aud: AUDIENCE, iat: now, exp: now + 300 };
    return [
      ["no token", null],
      ["a garbage token", "abc.def.ghi"],
      ["a legacy HS256 token", signToken({ sub: crypto.randomUUID(), plt: "web" }, Buffer.from(SECRET), 900).token],
      ["an alg:none token", `${b64({ alg: "none", kid: signing.jwk.kid })}.${b64(claims)}.`],
      ["an expired token", await jwt("s-bypass", { iat: now - 600, exp: now - 60 })],
    ];
  }

  it("answers 401 on every /v1 route for every kind of missing or bad token", async () => {
    const db = sessionStore();
    db.active.add("s-bypass");
    const base = await start({ LEGACY_SESSIONS: "false" }, db.store);
    for (const [name, token] of await bypassTokens()) {
      for (const [method, path, body] of routes) {
        const res = await fetch(`${base}${path}`, {
          method,
          headers: { "Content-Type": "application/json", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
          body: body ? JSON.stringify(body) : undefined,
        });
        expect([name, method, path, res.status]).toEqual([name, method, path, 401]);
      }
    }
    // The same routes work with a valid account token (the suite above is not passing for another reason).
    expect((await languages(base, await jwt("s-bypass"))).status).toBe(200);
  });

  it("refuses the speech socket for every kind of missing or bad token", async () => {
    const db = sessionStore();
    const base = await start({ LEGACY_SESSIONS: "false", ASR_AUTH_TIMEOUT_MS: "300" }, db.store);
    const url = `${base.replace("http", "ws")}/v1/asr/realtime`;
    for (const [name, token] of await bypassTokens()) {
      const ws = new WebSocket(url, token ? ["verba.v1", `bearer.${token}`] : ["verba.v1"]);
      const outcome = await new Promise<string>((resolve) => {
        ws.onerror = () => resolve("refused");
        ws.onclose = (e) => resolve(`closed ${e.code}`);
        ws.onmessage = (e) => (JSON.parse(String(e.data)) as { type: string }).type === "ready" && resolve("ready");
      });
      // Without a bearer the socket opens and is closed for not authenticating (policy); with a bad one it is refused.
      expect([name, outcome]).toEqual([name, token ? "refused" : "closed 1008"]);
      ws.close();
    }
  });

  it("answers 410 gone to POST /v1/session, keeps /healthz and /readyz public and CORS preflights unchanged", async () => {
    const base = await start({ LEGACY_SESSIONS: "false" }, sessionStore().store);
    const res = await fetch(`${base}/v1/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "web" }) });
    expect(res.status).toBe(410);
    expect((await errorOf(res)).code).toBe("gone");
    expect((await fetch(`${base}/healthz`)).status).toBe(200);
    expect((await fetch(`${base}/readyz`)).status).toBe(200);
    const preflight = await fetch(`${base}/v1/languages`, { method: "OPTIONS", headers: { Origin: "http://localhost:5173", "Access-Control-Request-Method": "GET" } });
    expect(preflight.status).toBe(204);
    expect(preflight.headers.get("access-control-allow-origin")).toBe("http://localhost:5173");
  });
});
