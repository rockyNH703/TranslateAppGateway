/**
 * Black-box contract and regression test of a running gateway (local, staging or production), through whatever sits in
 * front of it (nginx edge, Cloudflare). Every v1 endpoint with valid and invalid input; checks status codes, error
 * shapes (contract/api.ts), security headers, CORS and the speech WebSocket's auth/origin rules.
 *   BASE_URL=https://<host> ORIGIN=https://<host> npm run test:contract
 * Spends at most 4 provider calls (3 translations, 1 TTS); everything else is rejected before the provider.
 * Accounts (legacy sessions off): CONTRACT_TOKEN=<account JWT, valid 5 min> is used instead of POST /v1/session, which
 * must then answer 410 gone. Without CONTRACT_TOKEN the checks use POST /v1/session tokens as before.
 * Prints no secrets: tokens are never logged. Exit code 1 when any check fails.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { WebSocket } from "ws";

const BASE = (process.env.BASE_URL ?? "http://127.0.0.1:8787").replace(/\/$/, "");
const ORIGIN = process.env.ORIGIN ?? ""; // an allowed browser origin, e.g. the web app's own (optional)
const WS_BASE = BASE.replace(/^http/, "ws");
const TOKEN = process.env.CONTRACT_TOKEN?.trim() || null; // an operator-supplied account JWT (never printed)
const results: Array<{ name: string; ok: boolean }> = [];
let sessionLimited = false; // set when POST /v1/session answered 429 (the per-address limit works)

function check(name: string, ok: boolean, detail = ""): void {
  results.push({ name, ok });
  console.log(`${ok ? "PASS" : "FAIL"} ${name}${detail ? `  (${detail})` : ""}`);
}

type Reply = { status: number; headers: Headers; text: string; data: Record<string, any> | null };

async function call(path: string, init: RequestInit & { json?: unknown } = {}): Promise<Reply> {
  const headers = new Headers(init.headers);
  let body = init.body;
  if ("json" in init) {
    headers.set("content-type", "application/json");
    body = JSON.stringify(init.json);
  }
  let res = await fetch(BASE + path, { ...init, headers, body, redirect: "manual" });
  // POST /v1/session is limited per address (10/min by default): wait as told, so the checks test validation, not the limit.
  for (let tries = 0; res.status === 429 && path === "/v1/session" && tries < 3; tries++) {
    sessionLimited = true;
    await new Promise((resolve) => setTimeout(resolve, (Number(res.headers.get("retry-after")) || 6) * 1000));
    res = await fetch(BASE + path, { ...init, headers, body, redirect: "manual" });
  }
  const text = await res.text();
  let data: Record<string, any> | null = null;
  try {
    data = JSON.parse(text) as Record<string, any>;
  } catch {
    // not JSON
  }
  return { status: res.status, headers: res.headers, text, data };
}

/** An ErrorResponse with the expected status and code (and Retry-After for 429/503). */
function isError(r: Reply, status: number, code: string): [boolean, string] {
  const got = r.data?.error;
  const retry = status === 429 || status === 503 ? Number(r.headers.get("retry-after")) > 0 : true;
  return [r.status === status && got?.code === code && typeof got?.message === "string" && retry, `${r.status} ${got?.code ?? r.text.slice(0, 60)}`];
}

const isHit = (r: Reply) => /provider;dur=0(?:\.0+)?$/.test(r.headers.get("server-timing") ?? "");

async function session(clientId = randomUUID(), platform = "web"): Promise<string> {
  if (TOKEN) return TOKEN;
  return (await call("/v1/session", { method: "POST", json: { client_id: clientId, platform } })).data?.token as string;
}

/** Opens the speech socket; resolves with the HTTP status if refused, else the messages and close code. */
function speech(opts: { token?: string | null; protocols?: string[]; origin?: string; path?: string; send?: (s: WebSocket) => void; waitMs?: number }) {
  return new Promise<{ status?: number; messages: any[]; closeCode?: number }>((resolve) => {
    const origin = opts.origin ?? ORIGIN;
    const socket = new WebSocket(WS_BASE + (opts.path ?? "/v1/asr/realtime"), opts.protocols ?? ["verba.v1"], {
      headers: origin ? { Origin: origin } : {},
      handshakeTimeout: 10_000,
    });
    const messages: any[] = [];
    let done = false;
    const finish = (value: { status?: number; closeCode?: number }) => {
      if (done) return;
      done = true;
      resolve({ messages, ...value });
    };
    socket.on("unexpected-response", (_req, res) => {
      finish({ status: res.statusCode });
      socket.terminate();
    });
    socket.on("open", () => {
      if (opts.token) socket.send(JSON.stringify({ type: "auth", token: opts.token }));
      opts.send?.(socket);
      setTimeout(() => socket.readyState === WebSocket.OPEN && socket.close(1000), opts.waitMs ?? 3_000);
    });
    socket.on("message", (data) => messages.push(JSON.parse(String(data))));
    socket.on("close", (code) => finish({ closeCode: code }));
    socket.on("error", () => finish({}));
  });
}

async function main() {
  // ---- health and unknown routes
  const health = await call("/healthz");
  check("GET /healthz 200 {status:ok}", health.status === 200 && health.data?.status === "ok", String(health.status));
  check("unknown /v1 route without auth is 401", (await call("/v1/nope")).status === 401);

  // ---- session: legacy anonymous sessions, or 410 gone once accounts are mandatory
  const s1 = await call("/v1/session", { method: "POST", json: { client_id: randomUUID(), platform: "web" } });
  const legacyOff = s1.status === 410;
  if (legacyOff) check("POST /v1/session is 410 gone (legacy sessions off)", ...isError(s1, 410, "gone"));
  else await legacySessionChecks(s1);
  await bypassChecks();
  if (legacyOff && !TOKEN) {
    check("CONTRACT_TOKEN is set (legacy sessions are off, so no token can be obtained otherwise)", false);
    return report();
  }

  // ---- auth
  const token = await session();
  const forgedPayload = Buffer.from(JSON.stringify({ sub: randomUUID(), plt: "web", iat: 1, exp: 4102444800, jti: "x" })).toString("base64url");
  const [header, , signature] = token.split(".");
  const authCases: Array<[string, string | undefined]> = [
    ["no Authorization header", undefined],
    ["a Basic scheme", "Basic Zm9vOmJhcg=="],
    ["a garbage token", "Bearer abc.def.ghi"],
    ["a forged payload (signature mismatch)", `Bearer ${header}.${forgedPayload}.${signature}`],
    ["an alg:none token", `Bearer ${Buffer.from('{"alg":"none","typ":"JWT"}').toString("base64url")}.${forgedPayload}.`],
  ];
  for (const [name, value] of authCases) {
    const r = await call("/v1/languages", { headers: value ? { authorization: value } : {} });
    const [ok, detail] = isError(r, 401, "unauthorized");
    check(`languages rejects ${name} with 401`, ok && (r.headers.get("www-authenticate") ?? "").startsWith("Bearer"), detail);
  }
  await authenticatedChecks(token);
  report();
}

/** No /v1 route and no speech socket without a valid token: none, garbage, legacy HS256 format, alg:none. */
async function bypassChecks(): Promise<void> {
  const now = Math.floor(Date.now() / 1000);
  const b64 = (value: unknown) => Buffer.from(JSON.stringify(value)).toString("base64url");
  const tokens: Array<[string, string | null]> = [
    ["no token", null],
    ["a garbage token", "abc.def.ghi"],
    // The exact header of the gateway's legacy tokens, so it takes the HS256 path, with a random signature.
    ["an HS256 legacy-format token", `${b64({ alg: "HS256", typ: "JWT" })}.${b64({ sub: randomUUID(), plt: "web", iat: now, exp: now + 900, jti: "x" })}.${randomBytes(32).toString("base64url")}`],
    ["an alg:none token", `${b64({ alg: "none", typ: "JWT" })}.${b64({ sub: randomUUID(), sid: randomUUID(), iat: now, exp: now + 300 })}.`],
  ];
  const routes: Array<[string, string, unknown?]> = [
    ["GET", "/v1/languages"],
    ["GET", "/v1/tts/voices?language=es"],
    ["POST", "/v1/translate", { text: "hi", target: "es" }],
    ["POST", "/v1/tts", { text: "hi", language: "es" }],
    ["GET", "/v1/nope"],
  ];
  for (const [name, token] of tokens) {
    const wrong: string[] = [];
    for (const [method, path, json] of routes) {
      const r = await call(path, { method, headers: token ? { authorization: `Bearer ${token}` } : {}, ...(json ? { json } : {}) });
      if (!isError(r, 401, "unauthorized")[0]) wrong.push(`${method} ${path} ${r.status}`);
    }
    check(`every /v1 route rejects ${name} with 401`, wrong.length === 0, wrong.join(", "));
    // A bearer subprotocol is checked at the upgrade (401); without one the socket must authenticate within 5 s (1008).
    const ws = await speech({ protocols: token ? ["verba.v1", `bearer.${token}`] : ["verba.v1"], waitMs: 7_000 });
    const refused = token ? ws.status === 401 : ws.closeCode === 1008 && ws.messages.some((m) => m.code === "unauthorized");
    check(`ASR socket rejects ${name}`, refused, String(ws.status ?? ws.closeCode));
  }
}

/** POST /v1/session issuing and validation (only while legacy sessions are on). */
async function legacySessionChecks(s1: Reply): Promise<void> {
  check(
    "POST /v1/session 201 with token, Bearer, expires_in, expires_at",
    s1.status === 201 && typeof s1.data?.token === "string" && s1.data?.token_type === "Bearer" && s1.data?.expires_in > 0 && !Number.isNaN(Date.parse(s1.data?.expires_at)),
    String(s1.status),
  );
  for (const platform of ["windows", "macos", "android", "ios"]) {
    const r = await call("/v1/session", { method: "POST", json: { client_id: randomUUID(), platform } });
    check(`session for platform ${platform}`, r.status === 201, String(r.status));
  }
  const badSessions: Array<[string, RequestInit & { json?: unknown }]> = [
    ["no body", { method: "POST" }],
    ["a text/plain body", { method: "POST", body: JSON.stringify({ client_id: randomUUID(), platform: "web" }), headers: { "content-type": "text/plain" } }],
    ["a JSON array", { method: "POST", json: [1, 2] }],
    ["JSON null", { method: "POST", json: null }],
    ["malformed JSON", { method: "POST", body: "{", headers: { "content-type": "application/json" } }],
    ["a client_id that is not a UUID", { method: "POST", json: { client_id: "abc", platform: "web" } }],
    ["a numeric client_id", { method: "POST", json: { client_id: 12, platform: "web" } }],
    ["an unknown platform", { method: "POST", json: { client_id: randomUUID(), platform: "linux" } }],
    ["an app_version over 32 chars", { method: "POST", json: { client_id: randomUUID(), platform: "web", app_version: "x".repeat(40) } }],
  ];
  for (const [name, init] of badSessions) {
    const r = await call("/v1/session", init);
    const expected = name.includes("app_version") ? ([413, "payload_too_large"] as const) : ([400, "bad_request"] as const);
    const [ok, detail] = isError(r, expected[0], expected[1]);
    check(`session rejects ${name} (${expected[0]})`, ok, detail);
  }
  const big = await call("/v1/session", { method: "POST", json: { client_id: randomUUID(), platform: "web", pad: "x".repeat(5000) } });
  check("session body over 4 KB is 413", big.status === 413, `${big.status} ${big.data?.error?.code ?? ""}`);
}

/** Every route with a valid token: contract shapes, validation, a few real provider calls, CORS and speech. */
async function authenticatedChecks(token: string): Promise<void> {
  // ---- languages and voices
  const auth = { authorization: `Bearer ${token}` };
  const langs = await call("/v1/languages", { headers: auth });
  const list = (langs.data?.data ?? []) as Array<Record<string, any>>;
  check("GET /v1/languages 200 with a non-empty list", langs.status === 200 && list.length > 0, `${list.length} languages`);
  check(
    "every language has code, name, translate flag, and asr/tts objects or null",
    list.length > 0 && list.every((l) => typeof l.code === "string" && typeof l.name === "string" && typeof l.translate === "boolean" && (l.asr === null || typeof l.asr?.locale === "string") && (l.tts === null || Array.isArray(l.tts?.voices))),
  );
  check("API responses are no-store", (langs.headers.get("cache-control") ?? "").includes("no-store"), langs.headers.get("cache-control") ?? "none");
  const voices = await call("/v1/tts/voices?language=es", { headers: auth });
  check("GET /v1/tts/voices?language=es 200, filtered to es", voices.status === 200 && (voices.data?.data ?? []).every((v: any) => v.languages.includes("es")), `${voices.data?.data?.length} voices`);
  const voicesNone = await call("/v1/tts/voices?language=zz", { headers: auth });
  check("voices for an unknown language is an empty list", voicesNone.status === 200 && voicesNone.data?.data?.length === 0);

  // ---- translate: validation (rejected before any provider call)
  const tr = (json: unknown, headers: Record<string, string> = {}) => call("/v1/translate", { method: "POST", json, headers: { ...auth, ...headers } });
  const badTranslate: Array<[string, unknown, number, string]> = [
    ["missing text", { target: "es" }, 400, "bad_request"],
    ["empty text", { text: "", target: "es" }, 400, "bad_request"],
    ["whitespace-only text", { text: "   \n ", target: "es" }, 400, "bad_request"],
    ["non-string text", { text: 42, target: "es" }, 400, "bad_request"],
    ["missing target", { text: "hi" }, 400, "bad_request"],
    ["an unsupported target", { text: "hi", target: "xx" }, 400, "unsupported_language"],
    ["an unsupported source", { text: "hi", source: "xx", target: "es" }, 400, "unsupported_language"],
    ["a target over 20 chars", { text: "hi", target: "e".repeat(30) }, 413, "payload_too_large"],
    ["text over 5000 chars", { text: "a".repeat(5001), target: "es" }, 413, "payload_too_large"],
  ];
  for (const [name, json, status, code] of badTranslate) {
    const [ok, detail] = isError(await tr(json), status, code);
    check(`translate rejects ${name} (${status} ${code})`, ok, detail);
  }
  const form = await call("/v1/translate", { method: "POST", body: "text=hi&target=es", headers: { ...auth, "content-type": "application/x-www-form-urlencoded" } });
  check("translate rejects a form body (no CSRF-able simple request)", isError(form, 400, "bad_request")[0], String(form.status));
  const huge = await call("/v1/translate", { method: "POST", json: { text: "a".repeat(70_000), target: "es" }, headers: auth });
  check("translate body over the size limit is 413", huge.status === 413, String(huge.status));
  check("PUT /v1/translate is 404 not_found", isError(await call("/v1/translate", { method: "PUT", headers: auth }), 404, "not_found")[0]);

  // ---- translate: real provider calls (JSON, then the same text as SSE, then another client); nothing is cached
  const phrase = `Good morning, the meeting is at 10:30 on 5 March. Ref ${randomUUID().slice(0, 8)}.`;
  const t1 = await tr({ text: phrase, source: "en", target: "es" });
  check(
    "translate en->es 200 with contract fields",
    t1.status === 200 && typeof t1.data?.translation === "string" && t1.data.translation.length > 0 && t1.data.target === "es" && typeof t1.data.numbers_verified === "boolean" && typeof t1.data.characters === "number",
    `${t1.status} ${String(t1.data?.translation ?? t1.text).slice(0, 70)}`,
  );
  check("translate keeps 10:30", String(t1.data?.translation ?? "").includes("10:30"));
  check("translate sends Server-Timing gw and provider", /gw;dur=[\d.]+, provider;dur=[\d.]+/.test(t1.headers.get("server-timing") ?? ""), t1.headers.get("server-timing") ?? "none");
  const t2 = await tr({ text: phrase, source: "en", target: "es" }, { accept: "text/event-stream" });
  const events = t2.text.split("\n\n").filter((b) => b.startsWith("data: ")).map((b) => JSON.parse(b.slice(6)) as Record<string, any>);
  check(
    "translate SSE: deltas, then done with the joined translation",
    t2.status === 200 &&
      (t2.headers.get("content-type") ?? "").startsWith("text/event-stream") &&
      events.at(-1)?.done === true &&
      typeof events.at(-1)?.translation === "string" &&
      events.at(-1)?.translation.length > 0 &&
      events.slice(0, -1).map((e) => e.delta ?? "").join("").trim() === String(events.at(-1)?.translation).trim(),
    `${t2.status} ${events.length} events`,
  );
  check("an identical repeat is a fresh provider call (no content cache)", t2.status === 200 && !isHit(t2), t2.headers.get("server-timing") ?? "none");
  const other = await call("/v1/translate", { method: "POST", json: { text: phrase, source: "en", target: "es" }, headers: { authorization: `Bearer ${await session()}` } });
  check("another client's identical text is a provider call too", other.status === 200 && !isHit(other), other.headers.get("server-timing") ?? String(other.status));
  check("every answer carries an X-Request-Id", [t1, t2, other].every((r) => /^[A-Za-z0-9._:-]{8,128}$/.test(r.headers.get("x-request-id") ?? "")), t1.headers.get("x-request-id") ?? "none");

  // ---- tts: validation, then one real call
  const tts = (json: unknown) => call("/v1/tts", { method: "POST", json, headers: auth });
  const badTts: Array<[string, unknown, number, string]> = [
    ["missing text", { language: "en" }, 400, "bad_request"],
    ["missing language", { text: "hi" }, 400, "bad_request"],
    ["an unsupported language", { text: "hi", language: "xx" }, 400, "unsupported_language"],
    ["an unknown format", { text: "hi", language: "en", format: "ogg" }, 400, "bad_request"],
    ["a voice that does not speak the language", { text: "hi", language: "en", voice: "nonexistent-voice" }, 400, "bad_request"],
    ["text over 4000 chars", { text: "a".repeat(4001), language: "en" }, 413, "payload_too_large"],
  ];
  for (const [name, json, status, code] of badTts) {
    const [ok, detail] = isError(await tts(json), status, code);
    check(`tts rejects ${name} (${status} ${code})`, ok, detail);
  }
  const audio = await fetch(`${BASE}/v1/tts`, { method: "POST", headers: { ...auth, "content-type": "application/json" }, body: JSON.stringify({ text: "Thank you very much.", language: "en" }) });
  const bytes = Buffer.from(await audio.arrayBuffer());
  const mp3 = bytes.subarray(0, 3).toString("latin1") === "ID3" || (bytes[0] === 0xff && (bytes[1] & 0xe0) === 0xe0);
  check(
    "tts en 200 audio/mpeg with X-Voice and a real MP3 body",
    audio.status === 200 && (audio.headers.get("content-type") ?? "").startsWith("audio/mpeg") && Boolean(audio.headers.get("x-voice")) && mp3 && bytes.length > 1000,
    `${audio.status} ${bytes.length} B`,
  );

  // ---- CORS
  const pre = await fetch(`${BASE}/v1/translate`, { method: "OPTIONS", headers: { Origin: "https://evil.example", "Access-Control-Request-Method": "POST" } });
  check("a preflight from a foreign origin gets no Access-Control-Allow-Origin", !pre.headers.get("access-control-allow-origin"), String(pre.status));
  if (ORIGIN) {
    const ok = await fetch(`${BASE}/v1/translate`, { method: "OPTIONS", headers: { Origin: ORIGIN, "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "authorization,content-type" } });
    check("a preflight from the allowed origin is allowed", ok.headers.get("access-control-allow-origin") === ORIGIN && (ok.headers.get("access-control-allow-headers") ?? "").toLowerCase().includes("authorization"), String(ok.status));
  }

  // ---- speech WebSocket (one short authenticated session, a few bytes of audio at most)
  const foreign = await speech({ origin: "https://evil.example" });
  check("ASR socket from a foreign origin is refused with 403", foreign.status === 403, String(foreign.status ?? foreign.closeCode));
  const badBearer = await speech({ protocols: ["verba.v1", "bearer.not-a-token"] });
  check("ASR socket with an invalid bearer subprotocol is refused with 401", badBearer.status === 401, String(badBearer.status ?? badBearer.closeCode));
  const noAuth = await speech({ send: (s) => s.send(JSON.stringify({ type: "commit" })), waitMs: 1_500 });
  check("ASR socket answers nothing but auth before authentication", noAuth.messages.some((m) => m.type === "error" && m.code === "unauthorized"), JSON.stringify(noAuth.messages[0] ?? noAuth.status ?? {}).slice(0, 80));
  const badToken = await speech({ token: "garbage" });
  check("ASR socket with a bad token closes with 1008", badToken.closeCode === 1008 && badToken.messages.some((m) => m.code === "unauthorized"), String(badToken.closeCode));
  const good = await speech({ token: await session(), send: (s) => s.send(Buffer.alloc(3)), waitMs: 4_000 });
  check("ASR socket with a valid token sends ready (16 kHz PCM16)", good.messages.some((m) => m.type === "ready" && m.sample_rate === 16000 && m.format === "pcm16"), good.messages.map((m) => m.type).join(",") || String(good.status));
  check("ASR socket rejects an odd-length audio frame without closing", good.messages.some((m) => m.type === "error" && m.code === "bad_request"));
  const wrongPath = await speech({ path: "/v1/asr/other" });
  check("a WebSocket upgrade on another path is refused", wrongPath.status !== undefined && wrongPath.status !== 101, String(wrongPath.status ?? wrongPath.closeCode));

}

function report(): void {
  console.log(`info: session rate limit ${sessionLimited ? "was hit and honoured (429 + Retry-After)" : "was not reached"}`);
  const failed = results.filter((r) => !r.ok);
  console.log(`\n${results.length - failed.length}/${results.length} passed against ${BASE}`);
  process.exit(failed.length ? 1 : 0);
}

main().catch((error) => {
  console.error("FATAL", (error as Error).message);
  process.exit(1);
});
