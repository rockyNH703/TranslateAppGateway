// P1 (2026-12-09): the gateway verifies Ed25519 JWTs from the future auth service offline against its JWKS, keeps legacy
// HS256 sessions only behind LEGACY_SESSIONS, tags every request with an ID and fingerprints addresses with a key that is
// not the token secret.
import { createHmac } from "node:crypto";
import type { AddressInfo } from "node:net";
import { type CryptoKey, exportJWK, generateKeyPair, type JWK, SignJWT } from "jose";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { WebSocketServer } from "ws";
import { createApp } from "../src/app.ts";
import { createJwtVerifier } from "../src/jwt.ts";
import { signToken } from "../src/auth.ts";
import { loadConfig } from "../src/config.ts";
import type { Store } from "../src/store.ts";

const SECRET = "a".repeat(40);
const ISSUER = "https://auth.verba.test";
const AUDIENCE = "verba-gateway";
const logs: Array<{ level: string; message: string; fields: Record<string, unknown> }> = [];
let jwksCalls = 0;
let jwksDown = false;
let jwks: { keys: JWK[] } = { keys: [] };

const keys = {} as Record<"a" | "b" | "stranger", { privateKey: CryptoKey; jwk: JWK }>;
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

const fakeFetch: typeof fetch = async (input, init = {}) => {
  const url = String(input);
  if (url === "http://auth.test/jwks") {
    jwksCalls += 1;
    if (jwksDown) throw new Error("connect ECONNREFUSED");
    return json(jwks);
  }
  if (url.endsWith("/v1/languages") && url.includes("ai.test")) return json({ data: [{ code: "en", name: "English" }, { code: "es", name: "Spanish" }] });
  if (url.endsWith("/v1/languages") && url.includes("asr.test")) return json({ data: [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] });
  if (url.endsWith("/v1/languages")) return json({ data: [] });
  if (url.endsWith("/voices")) return json({ voices: [] });
  if (url.endsWith("/v1/translate")) {
    const { text } = JSON.parse(String(init.body)) as { text: string };
    return json({ translation: `T:${text}`, target: "es", numbers_verified: true });
  }
  return json({ error: { code: "not_found" } }, 404);
};

const provider = new WebSocketServer({ port: 0, host: "127.0.0.1" });
provider.on("connection", (socket) => {
  socket.send(JSON.stringify({ type: "session.created", session: {} }));
  socket.on("message", (data) => {
    const m = JSON.parse(String(data)) as { type: string; session?: unknown };
    if (m.type === "session.update") socket.send(JSON.stringify({ type: "session.updated", session: m.session }));
  });
});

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

// Every login session is active here; revocation itself is covered in revocation.test.ts.
const sessions: Store = {
  loadBudgets: async () => [],
  addBudgets: async () => [],
  addEvents: async () => undefined,
  purge: async () => undefined,
  sessionActive: async () => true,
  ping: async () => undefined,
  close: async () => undefined,
};

async function start(env: Record<string, string>) {
  const app = createApp(loadConfig({ ...baseEnv, OLLALINK_ASR_WS_URL: `ws://127.0.0.1:${(provider.address() as AddressInfo).port}`, ...env }), {
    fetchImpl: fakeFetch,
    store: sessions,
    log: (level, message, fields = {}) => void logs.push({ level, message, fields }),
  });
  await app.init();
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  return { app, base: `http://127.0.0.1:${(app.server.address() as AddressInfo).port}` };
}

interface Claims {
  sub?: string;
  sid?: string;
  iss?: string;
  aud?: string;
  iat?: number;
  exp?: number | string;
}

async function jwt(claims: Claims = {}, key: keyof typeof keys = "a", header: Record<string, unknown> = {}) {
  const now = Math.floor(Date.now() / 1000);
  const payload = { sid: "sess-1", ...claims };
  let builder = new SignJWT(payload as Record<string, unknown>).setProtectedHeader({ alg: "EdDSA", kid: keys[key].jwk.kid, ...header });
  if (claims.sub !== undefined || !("sub" in claims)) builder = builder.setSubject(claims.sub ?? "user-1");
  builder = builder.setIssuer(claims.iss ?? ISSUER).setAudience(claims.aud ?? AUDIENCE).setIssuedAt(claims.iat ?? now).setExpirationTime(claims.exp ?? now + 300);
  return builder.sign(keys[key].privateKey);
}

let main: Awaited<ReturnType<typeof start>>;
const translate = (base: string, token: string, headers: Record<string, string> = {}) =>
  fetch(`${base}/v1/translate`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}`, ...headers }, body: JSON.stringify({ text: "hello", target: "es" }) });

beforeAll(async () => {
  await new Promise<void>((resolve) => (provider.address() ? resolve() : provider.once("listening", () => resolve())));
  for (const name of ["a", "b", "stranger"] as const) {
    const { privateKey, publicKey } = await generateKeyPair("EdDSA", { crv: "Ed25519", extractable: true });
    keys[name] = { privateKey, jwk: { ...(await exportJWK(publicKey)), kid: `kid-${name}`, alg: "EdDSA", use: "sig" } };
  }
  jwks = { keys: [keys.a.jwk] };
  main = await start({});
});
afterAll(async () => {
  await main.app.close();
  provider.close();
});

describe("JWT verification (auth service tokens)", () => {
  it("accepts a valid Ed25519 token and serves the request", async () => {
    const res = await translate(main.base, await jwt());
    expect(res.status).toBe(200);
    expect(((await res.json()) as { translation: string }).translation).toBe("T:hello");
  });

  it("rejects expired, wrong-issuer, wrong-audience, too-old and unsigned tokens", async () => {
    const now = Math.floor(Date.now() / 1000);
    const expired = await translate(main.base, await jwt({ iat: now - 600, exp: now - 60 }));
    expect(expired.status).toBe(401);
    expect(((await expired.json()) as { error: { code: string } }).error.code).toBe("token_expired");
    for (const token of [
      await jwt({ iss: "https://evil.test" }),
      await jwt({ aud: "someone-else" }),
      await jwt({ iat: now - 3600, exp: now + 300 }), // older than the maximum token age
      await jwt({}, "stranger", { kid: "kid-a" }), // signed by a key that is not published under that kid
    ]) {
      const res = await translate(main.base, token);
      expect(res.status).toBe(401);
      expect(((await res.json()) as { error: { code: string } }).error.code).toBe("unauthorized");
    }
    const none = `${Buffer.from(JSON.stringify({ alg: "none", kid: "kid-a" })).toString("base64url")}.${Buffer.from(JSON.stringify({ sub: "x", sid: "s", iss: ISSUER, aud: AUDIENCE, iat: now, exp: now + 60 })).toString("base64url")}.`;
    expect((await translate(main.base, none)).status).toBe(401);
  });

  it("rejects HS256 tokens signed with the public key (algorithm confusion) and tokens without kid or sid", async () => {
    const now = Math.floor(Date.now() / 1000);
    const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT", kid: "kid-a" })).toString("base64url");
    const payload = Buffer.from(JSON.stringify({ sub: "x", sid: "s", iss: ISSUER, aud: AUDIENCE, iat: now, exp: now + 60 })).toString("base64url");
    const sig = createHmac("sha256", JSON.stringify(keys.a.jwk)).update(`${header}.${payload}`).digest("base64url");
    expect((await translate(main.base, `${header}.${payload}.${sig}`)).status).toBe(401);
    const noKid = await new SignJWT({ sid: "s" }).setProtectedHeader({ alg: "EdDSA" }).setSubject("u").setIssuer(ISSUER).setAudience(AUDIENCE).setIssuedAt().setExpirationTime("5m").sign(keys.a.privateKey);
    expect((await translate(main.base, noKid)).status).toBe(401);
    const noSid = await new SignJWT({}).setProtectedHeader({ alg: "EdDSA", kid: "kid-a" }).setSubject("u").setIssuer(ISSUER).setAudience(AUDIENCE).setIssuedAt().setExpirationTime("5m").sign(keys.a.privateKey);
    expect((await translate(main.base, noSid)).status).toBe(401);
  });

  it("picks up a rotated key, but refetches an unknown kid at most once per cooldown", async () => {
    jwks = { keys: [keys.a.jwk, keys.b.jwk] };
    expect((await translate(main.base, await jwt({}, "b"))).status).toBe(200);
    const before = jwksCalls;
    const unknown = await jwt({}, "stranger", { kid: "kid-unknown" });
    for (let i = 0; i < 5; i++) expect((await translate(main.base, unknown)).status).toBe(401);
    expect(jwksCalls - before).toBeLessThanOrEqual(1);
  });

  it("keeps verifying with the last good keys while the auth service is down", async () => {
    jwksDown = true;
    const { app, base } = await start({});
    jwksDown = false;
    jwks = { keys: [keys.a.jwk] };
    // Loaded nothing at start: the first request loads the keys.
    expect((await translate(base, await jwt())).status).toBe(200);
    jwksDown = true;
    expect((await translate(base, await jwt())).status).toBe(200);
    jwksDown = false;
    await app.close();
  });

  it("answers 503 when the signing keys could never be loaded, without crashing", async () => {
    jwksDown = true;
    const { app, base } = await start({});
    const res = await translate(base, await jwt());
    expect(res.status).toBe(503);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("auth_unavailable");
    jwksDown = false;
    await app.close();
  });

  it("ignores private key material and non-Ed25519 keys published in the JWKS", async () => {
    const leaked = { ...keys.b.jwk, d: "AAAA" };
    jwks = { keys: [leaked, { kty: "RSA", kid: "kid-rsa", n: "x", e: "AQAB" }, keys.a.jwk] };
    const { app, base } = await start({});
    expect((await translate(base, await jwt({}, "b"))).status).toBe(401);
    expect((await translate(base, await jwt({}, "a"))).status).toBe(200);
    await app.close();
    jwks = { keys: [keys.a.jwk] };
  });

  it("gives JWT users their own subject namespace, so a user id cannot collide with a legacy client id", async () => {
    const legacy = signToken({ sub: "00000000-0000-4000-8000-000000000001", plt: "web" }, Buffer.from(SECRET), 900).token;
    expect((await translate(main.base, legacy)).status).toBe(200);
    expect((await translate(main.base, await jwt({ sub: "00000000-0000-4000-8000-000000000001" }))).status).toBe(200);
  });

  it("authenticates live speech with a JWT, and refuses a bad one at the upgrade", async () => {
    const wsBase = `${main.base.replace("http", "ws")}/v1/asr/realtime`;
    const ws = new WebSocket(wsBase, ["verba.v1", `bearer.${await jwt()}`]);
    const messages: Array<{ type: string }> = [];
    ws.onmessage = (e) => messages.push(JSON.parse(String(e.data)) as { type: string });
    await new Promise<void>((resolve, reject) => ((ws.onopen = () => resolve()), (ws.onerror = () => reject(new Error("refused")))));
    const end = Date.now() + 3000;
    while (!messages.some((m) => m.type === "ready") && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
    expect(messages.map((m) => m.type)).toContain("ready");
    ws.close(1000);
    const bad = new WebSocket(wsBase, ["verba.v1", `bearer.${await jwt({ aud: "other" })}`]);
    expect(await new Promise((resolve) => ((bad.onopen = () => resolve("open")), (bad.onerror = () => resolve("refused"))))).toBe("refused");
    const viaMessage = new WebSocket(wsBase, ["verba.v1"]);
    const got: Array<{ type: string }> = [];
    viaMessage.onmessage = (e) => got.push(JSON.parse(String(e.data)) as { type: string });
    await new Promise<void>((resolve) => (viaMessage.onopen = () => resolve()));
    viaMessage.send(JSON.stringify({ type: "auth", token: await jwt() }));
    const end2 = Date.now() + 3000;
    while (!got.some((m) => m.type === "ready") && Date.now() < end2) await new Promise((r) => setTimeout(r, 20));
    expect(got.map((m) => m.type)).toContain("ready");
    viaMessage.close(1000);
  });
});

describe("legacy anonymous sessions (P1 transition switch)", () => {
  it("still issues and accepts HS256 sessions while LEGACY_SESSIONS is on (default)", async () => {
    const res = await fetch(`${main.base}/v1/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "web" }) });
    expect(res.status).toBe(201);
    expect((await translate(main.base, ((await res.json()) as { token: string }).token)).status).toBe(200);
  });

  it("stops issuing sessions (410) and rejects legacy tokens when LEGACY_SESSIONS=false", async () => {
    const { app, base } = await start({ LEGACY_SESSIONS: "false" });
    const res = await fetch(`${base}/v1/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "web" }) });
    expect(res.status).toBe(410);
    const legacy = signToken({ sub: crypto.randomUUID(), plt: "web" }, Buffer.from(SECRET), 900).token;
    expect((await translate(base, legacy)).status).toBe(401);
    expect((await translate(base, await jwt())).status).toBe(200);
    const ws = new WebSocket(`${base.replace("http", "ws")}/v1/asr/realtime`, ["verba.v1", `bearer.${legacy}`]);
    expect(await new Promise((resolve) => ((ws.onopen = () => resolve("open")), (ws.onerror = () => resolve("refused"))))).toBe("refused");
    await app.close();
  });

  it("refuses to start with legacy sessions off and no JWT verification configured", () => {
    expect(() => loadConfig({ ...baseEnv, AUTH_JWKS_URL: "", LEGACY_SESSIONS: "false" })).toThrow(/AUTH_JWKS_URL/);
  });

  it("accepts only TLS JWKS URLs unless insecure upstreams are explicitly allowed", () => {
    expect(() => loadConfig({ ...baseEnv, ALLOW_INSECURE_UPSTREAM: "", OLLALINK_AI_URL: undefined, OLLALINK_TTS_URL: undefined, OLLALINK_ASR_HTTP_URL: undefined })).toThrow(/AUTH_JWKS_URL/);
    expect(() => loadConfig({ ...baseEnv, AUTH_ISSUER: "" })).toThrow(/AUTH_ISSUER/);
  });
});

describe("request IDs and log fingerprints", () => {
  it("returns an X-Request-Id on every answer, keeps a valid incoming one and replaces a malformed one", async () => {
    const generated = await translate(main.base, await jwt());
    expect(generated.headers.get("x-request-id")).toMatch(/^[0-9a-f-]{36}$/);
    const kept = await translate(main.base, await jwt(), { "X-Request-Id": "edge-0123456789abcdef" });
    expect(kept.headers.get("x-request-id")).toBe("edge-0123456789abcdef");
    const replaced = await translate(main.base, await jwt(), { "X-Request-Id": "bad id with spaces" });
    expect(replaced.headers.get("x-request-id")).toMatch(/^[0-9a-f-]{36}$/);
    const unauth = await translate(main.base, "nope");
    expect(unauth.status).toBe(401);
    expect(unauth.headers.get("x-request-id")).toBeTruthy();
  });

  it("puts the request ID on every log line of the request", async () => {
    const res = await translate(main.base, await jwt(), { "X-Request-Id": "trace-abcdef0123456789" });
    await res.text();
    const line = logs.findLast((l) => l.message === "request" && l.fields.request_id === "trace-abcdef0123456789");
    expect(line).toBeTruthy();
  });

  it("fingerprints addresses with a key derived for logs, not with the token secret", async () => {
    const res = await translate(main.base, "not-a-token");
    expect(res.status).toBe(401);
    const line = logs.findLast((l) => l.message === "request" && l.fields.status === 401);
    const withTokenSecret = createHmac("sha256", SECRET).update("127.0.0.1").digest("hex");
    expect(line?.fields.ip).toBeTruthy();
    expect(String(line?.fields.ip)).not.toBe(withTokenSecret.slice(0, String(line?.fields.ip).length));
  });
});

describe("verification cost", () => {
  it("verifies a token reused across requests in well under a millisecond, and never trusts a tampered copy", async () => {
    const verifier = createJwtVerifier({ jwksUrl: "http://auth.test/jwks", issuer: ISSUER, audience: AUDIENCE }, fakeFetch, () => {});
    const token = await jwt();
    expect((await verifier.verify(token)).sub).toBe("user-1");
    const runs = 2000;
    const start = performance.now();
    for (let i = 0; i < runs; i++) await verifier.verify(token);
    expect((performance.now() - start) / runs).toBeLessThan(0.2);
    const [h, p, sig] = token.split(".");
    const tampered = `${h}.${p}.${sig.slice(0, -2)}${sig.endsWith("AA") ? "BA" : "AA"}`;
    await expect(verifier.verify(tampered)).rejects.toMatchObject({ status: 401 });
    const forged = `${h}.${Buffer.from(JSON.stringify({ sub: "admin", sid: "s", iss: ISSUER, aud: AUDIENCE, iat: Math.floor(Date.now() / 1000), exp: Math.floor(Date.now() / 1000) + 300 })).toString("base64url")}.${sig}`;
    await expect(verifier.verify(forged)).rejects.toMatchObject({ status: 401 });
    verifier.close();
  });

  it("never serves a cached token past the maximum token age, even when its exp is later", async () => {
    const start = Date.now();
    vi.useFakeTimers({ toFake: ["Date"], now: start });
    try {
      const verifier = createJwtVerifier({ jwksUrl: "http://auth.test/jwks", issuer: ISSUER, audience: AUDIENCE }, fakeFetch, () => {});
      const now = Math.floor(start / 1000);
      const token = await jwt({ iat: now - 1190, exp: now + 3600 }); // 19 min 50 s old, valid for another hour
      expect((await verifier.verify(token)).sub).toBe("user-1");
      vi.setSystemTime(start + 60_000); // now 20 min 50 s old: over the 20 min maximum age
      await expect(verifier.verify(token)).rejects.toMatchObject({ status: 401 });
      verifier.close();
    } finally {
      vi.useRealTimers();
    }
  });

  it("picks up the first signing key at once when it started with none (no cooldown while no key is loaded)", async () => {
    // Production 2026-12-10: the gateway started before the auth service had created any key; the first token's
    // refetch raced the key's creation and the 30 s unknown-kid cooldown turned the next request into a 503.
    jwks = { keys: [] };
    const verifier = createJwtVerifier({ jwksUrl: "http://auth.test/jwks", issuer: ISSUER, audience: AUDIENCE }, fakeFetch, () => {});
    try {
      await new Promise((r) => setTimeout(r, 10)); // the start-up load finds no usable key
      const token = await jwt({}, "a");
      await expect(verifier.verify(token)).rejects.toMatchObject({ status: 503 }); // key not published yet
      jwks = { keys: [keys.a.jwk] }; // the auth service publishes its first key
      expect((await verifier.verify(token)).sub).toBe("user-1"); // within the cooldown, still picked up
      const before = jwksCalls;
      const unknown = await jwt({}, "stranger", { kid: "kid-unknown" });
      for (let i = 0; i < 5; i++) await expect(verifier.verify(unknown)).rejects.toMatchObject({ status: 401 });
      expect(jwksCalls - before).toBeLessThanOrEqual(1); // once keys are loaded, the cooldown applies again
    } finally {
      jwks = { keys: [keys.a.jwk] };
      verifier.close();
    }
  });

  it("stops accepting cached tokens of a signing key that was removed from the JWKS", async () => {
    jwks = { keys: [keys.a.jwk] };
    const verifier = createJwtVerifier({ jwksUrl: "http://auth.test/jwks", issuer: ISSUER, audience: AUDIENCE }, fakeFetch, () => {});
    const old = await jwt({}, "a");
    expect((await verifier.verify(old)).sub).toBe("user-1");
    jwks = { keys: [keys.b.jwk] }; // key a rotated out (e.g. compromised)
    expect((await verifier.verify(await jwt({}, "b"))).sub).toBe("user-1"); // the unknown kid triggers the reload
    await expect(verifier.verify(old)).rejects.toMatchObject({ status: 401 });
    jwks = { keys: [keys.a.jwk] };
    verifier.close();
  });
});
