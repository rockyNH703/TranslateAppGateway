import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.ts";
import { SingleFlight } from "../src/cache.ts";
import { createCatalog } from "../src/catalog.ts";
import { loadConfig } from "../src/config.ts";
import { createUpstream } from "../src/upstream.ts";

// Latency work (2026-12-08): single-flight, Server-Timing, per-client budgets, warm catalog. The response caches were
// removed on 2026-12-09 (owner rule: no translation or speech content is kept, not even in memory).
const ENV = {
  OLLALINK_API_KEY: "perf-partner-key-do-not-leak",
  GATEWAY_TOKEN_SECRET: "p".repeat(40),
  OLLALINK_AI_URL: "http://ai.test",
  OLLALINK_TTS_URL: "http://tts.test",
  OLLALINK_ASR_HTTP_URL: "http://asr.test",
  ALLOW_INSECURE_UPSTREAM: "true",
  ALLOWED_ORIGINS: "http://localhost:5173",
  SESSIONS_PER_IP_PER_MINUTE: "1000",
};
const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const TIMING = /^gw;dur=\d+(\.\d)?, provider;dur=(\d+(\.\d)?)$/;

describe("SingleFlight", () => {
  it("runs once for concurrent callers and aborts the shared run only when every caller has gone", async () => {
    const flights = new SingleFlight<string>();
    let starts = 0;
    let shared: AbortSignal | null = null;
    let finish: (value: string) => void = () => {};
    const start = (signal: AbortSignal) => {
      starts += 1;
      shared = signal;
      return new Promise<string>((resolve) => (finish = resolve));
    };
    const a = new AbortController();
    const b = new AbortController();
    const first = flights.run("k", a.signal, start);
    const second = flights.run("k", b.signal, start);
    expect(starts).toBe(1);
    a.abort();
    expect(shared!.aborted).toBe(false); // b still waits
    finish("done");
    expect(await second).toBe("done");
    expect(await first).toBe("done");
    expect(flights.has("k")).toBe(false);

    const c = new AbortController();
    const third = flights.run("k", c.signal, (signal) => new Promise<string>((_, reject) => signal.addEventListener("abort", () => reject(new Error("aborted")))));
    c.abort();
    await expect(third).rejects.toThrow("aborted");
    expect(flights.has("k")).toBe(false); // the next caller starts afresh
  });
});

describe("gateway latency features", () => {
  const calls: Array<{ url: string; init: RequestInit }> = [];
  let gate: Promise<void> | null = null;
  let audio = new Uint8Array([7, 7, 7]);
  const fakeFetch: typeof fetch = async (input, init = {}) => {
    const url = String(input);
    calls.push({ url, init });
    if (url === "http://ai.test/v1/languages") return json({ data: [{ code: "en", name: "English" }, { code: "es", name: "Spanish" }] });
    if (url === "http://asr.test/v1/languages") return json({ data: [] });
    if (url === "http://tts.test/v1/languages") return json({ data: [{ code: "es", name: "Spanish", default_voice: "noa", voices: ["noa"] }] });
    if (url === "http://tts.test/voices") return json({ voices: [] });
    if (url === "http://ai.test/v1/translate") {
      if (gate) {
        const waiting = gate;
        await new Promise<void>((resolve, reject) => {
          void waiting.then(resolve);
          init.signal?.addEventListener("abort", () => reject(new DOMException("This operation was aborted", "AbortError")), { once: true });
        });
      }
      const body = JSON.parse(String(init.body)) as { text: string; stream?: boolean };
      if (body.text === "cannot translate") return json({ error: { code: "translation_unavailable", message: "internal detail" } }, 503);
      if (body.stream) {
        return new Response(`data: {"delta": "S:"}\n\ndata: {"done": true, "translation": "S:${body.text}", "target": "es", "numbers_verified": true, "characters": 3}\n\n`, {
          headers: { "Content-Type": "text/event-stream" },
        });
      }
      return json({ translation: `T:${body.text}`, source: "en", target: "es", numbers_verified: true, characters: body.text.length });
    }
    if (url === "http://tts.test/v1/audio/speech") return new Response(audio, { headers: { "Content-Type": "audio/mpeg" } });
    return json({}, 404);
  };
  const logs: Array<{ message: string; fields: Record<string, unknown> }> = [];
  const app = createApp(
    loadConfig({ ...ENV, TRANSLATE_CHARS_PER_HOUR: "1000", TRANSLATE_CHARS_PER_CLIENT_PER_HOUR: "100", TTS_CHARS_PER_CLIENT_PER_HOUR: "50" }),
    { fetchImpl: fakeFetch, log: (_level, message, fields = {}) => logs.push({ message, fields }) },
  );
  let base = "";

  beforeAll(async () => {
    await app.init();
    await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
    base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  });
  afterAll(() => app.close());

  const session = async () => {
    const res = await fetch(`${base}/v1/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "web" }) });
    return ((await res.json()) as { token: string }).token;
  };
  const post = (path: string, token: string, body: unknown, headers: Record<string, string> = {}, signal?: AbortSignal) =>
    fetch(`${base}${path}`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}`, ...headers }, body: JSON.stringify(body), signal });
  const upstreamCalls = (path: string) => calls.filter((c) => c.url.endsWith(path)).length;

  it("loads the language catalog at startup, so the first request does not wait for the provider", async () => {
    expect(upstreamCalls("/v1/languages")).toBe(3); // ai, asr, tts: loaded by init() before any request
    const res = await fetch(`${base}/v1/languages`, { headers: { Authorization: `Bearer ${await session()}` } });
    expect(res.status).toBe(200);
    expect(upstreamCalls("/v1/languages")).toBe(3);
    expect(res.headers.get("server-timing")).toMatch(TIMING);
  });

  it("never answers from a cache: every identical translation is a provider call and spends the user's share", async () => {
    const token = await session();
    const text = "x".repeat(60); // the client's hourly share is 100 characters
    const before = upstreamCalls("/v1/translate");
    const first = await post("/v1/translate", token, { text, target: "es" });
    expect(first.status).toBe(200);
    expect(first.headers.get("server-timing")).toMatch(TIMING);
    expect(await first.json()).toEqual({ translation: `T:${text}`, source: "en", target: "es", numbers_verified: true, characters: 60 });
    expect((await post("/v1/translate", token, { text, target: "es" })).status).toBe(429); // 60 + 60 > 100: it was spent
    expect(upstreamCalls("/v1/translate")).toBe(before + 1);
    const streamed = await post("/v1/translate", await session(), { text: "streamed", target: "es" }, { Accept: "text/event-stream" });
    expect(await streamed.text()).toContain('"done":true,"translation":"S:streamed"');
    const again = await post("/v1/translate", await session(), { text: "streamed", target: "es" }, { Accept: "text/event-stream" });
    expect(await again.text()).toContain('"done":true,"translation":"S:streamed"');
    expect(upstreamCalls("/v1/translate")).toBe(before + 3);
    expect(JSON.stringify(logs)).not.toContain(text);
  });

  it("refunds a reservation the provider never served, and never charges a refused request", async () => {
    const token = await session();
    expect((await post("/v1/translate", token, { text: "cannot translate", target: "es" })).status).toBe(502); // 16 chars refunded
    expect((await post("/v1/translate", token, { text: "r".repeat(95), target: "es" })).status).toBe(200);
    expect((await post("/v1/translate", token, { text: "r".repeat(10), target: "es" })).status).toBe(429); // refused: charges nothing
    expect((await post("/v1/translate", token, { text: "r".repeat(5), target: "es" })).status).toBe(200); // 95 + 5 = 100
  });

  it("never overspends a share under concurrent requests", async () => {
    const token = await session();
    const results = await Promise.all(Array.from({ length: 6 }, (_, i) => post("/v1/translate", token, { text: `${i}${"c".repeat(29)}`, target: "es" })));
    expect(results.filter((r) => r.status === 200)).toHaveLength(3); // 3 x 30 <= 100 < 4 x 30
    expect(results.filter((r) => r.status === 429)).toHaveLength(3);
  });

  it("shares one provider call between one client's concurrent identical requests, even when one caller aborts", async () => {
    let release: () => void = () => {};
    gate = new Promise((resolve) => (release = resolve));
    const before = upstreamCalls("/v1/translate");
    const token = await session();
    const leaving = new AbortController();
    const body = { text: "single flight", target: "es" };
    const abandoned = post("/v1/translate", token, body, {}, leaving.signal).catch(() => null);
    // Same client (e.g. a double submit and a retry): caches and flights are per client.
    const waiting = [post("/v1/translate", token, body), post("/v1/translate", token, body)];
    while (upstreamCalls("/v1/translate") === before) await new Promise((r) => setTimeout(r, 5));
    await new Promise((r) => setTimeout(r, 50)); // all three are inside the gateway
    leaving.abort();
    await abandoned;
    await new Promise((r) => setTimeout(r, 20));
    const shared = calls.findLast((c) => c.url.endsWith("/v1/translate"));
    expect(shared?.init.signal?.aborted).toBe(false); // the others still need it
    gate = null;
    release();
    for (const res of await Promise.all(waiting)) expect(await res.json()).toMatchObject({ translation: "T:single flight" });
    expect(upstreamCalls("/v1/translate")).toBe(before + 1);
    expect(logs.filter((l) => l.message === "request" && l.fields.cache === "shared").length).toBeGreaterThanOrEqual(2);
  });

  it("reports the provider's translation_unavailable as a translation failure, not as busy", async () => {
    const res = await post("/v1/translate", await session(), { text: "cannot translate", target: "es" });
    expect(res.status).toBe(502);
    const body = (await res.json()) as { error: { code: string; message: string } };
    expect(body.error.code).toBe("upstream_unavailable");
    expect(body.error.message).not.toContain("internal detail");
    expect(res.headers.get("retry-after")).toBeNull();
  });

  it("logs a request its client abandoned as 499, not as an unhandled error", async () => {
    let release: () => void = () => {};
    gate = new Promise((resolve) => (release = resolve));
    const before = upstreamCalls("/v1/translate");
    const leaving = new AbortController();
    const abandoned = post("/v1/translate", await session(), { text: "abandoned request", target: "es" }, {}, leaving.signal).catch(() => null);
    while (upstreamCalls("/v1/translate") === before) await new Promise((r) => setTimeout(r, 5));
    leaving.abort();
    await abandoned;
    await new Promise((r) => setTimeout(r, 50));
    gate = null;
    release();
    expect(logs.some((l) => l.message === "unhandled request error")).toBe(false);
    expect(logs.some((l) => l.message === "request" && l.fields.status === 499)).toBe(true);
  });

  it("never answers one client from another client's cached translation (no timing oracle)", async () => {
    const body = { text: "a private sentence", target: "es" };
    const before = upstreamCalls("/v1/translate");
    await (await post("/v1/translate", await session(), body)).json();
    const other = await post("/v1/translate", await session(), body);
    await other.json();
    expect(upstreamCalls("/v1/translate")).toBe(before + 2);
  });

  it("gives each client its own hourly share, so one user cannot spend a shared address's budget", async () => {
    const heavy = await session();
    expect((await post("/v1/translate", heavy, { text: "a".repeat(90), target: "es" })).status).toBe(200);
    const limited = await post("/v1/translate", heavy, { text: "b".repeat(20), target: "es" });
    expect(limited.status).toBe(429);
    expect(limited.headers.get("retry-after")).toBeTruthy();
    // Same address, another client: still served.
    expect((await post("/v1/translate", await session(), { text: "b".repeat(20), target: "es" })).status).toBe(200);
  });

  it("never caches text-to-speech audio: identical speech is a provider call each time", async () => {
    const token = await session();
    const before = upstreamCalls("/v1/audio/speech");
    const text = "h".repeat(20); // the client's TTS share is 50 characters
    for (let i = 0; i < 2; i++) {
      const res = await post("/v1/tts", token, { text, language: "es" });
      expect(res.headers.get("server-timing")).toMatch(TIMING);
      expect(res.headers.get("x-voice")).toBe("noa");
      expect(new Uint8Array(await res.arrayBuffer())).toEqual(new Uint8Array([7, 7, 7]));
    }
    expect(upstreamCalls("/v1/audio/speech")).toBe(before + 2);
    expect((await post("/v1/tts", token, { text, language: "es" })).status).toBe(429); // 3 x 20 > 50: each one spent
  });

  it("streams audio over 1 MB without keeping it", async () => {
    audio = new Uint8Array(1024 * 1024 + 1);
    const before = upstreamCalls("/v1/audio/speech");
    for (let i = 0; i < 2; i++) expect((await (await post("/v1/tts", await session(), { text: "long", language: "es" })).arrayBuffer()).byteLength).toBe(audio.length);
    expect(upstreamCalls("/v1/audio/speech")).toBe(before + 2);
    audio = new Uint8Array([7, 7, 7]);
  });

  it("exposes Server-Timing to allowed browser origins", async () => {
    const res = await fetch(`${base}/healthz`, { headers: { Origin: "http://localhost:5173" } });
    expect(res.headers.get("access-control-expose-headers")).toContain("Server-Timing");
  });
});

describe("catalog refresh", () => {
  it("replaces the catalog only when the reload succeeds", async () => {
    let fail = false;
    let name = "English";
    const fetchImpl: typeof fetch = async (input) => {
      if (fail) throw new Error("down");
      const url = String(input);
      if (url.endsWith("/voices")) return json({ voices: [] });
      return json({ data: url.startsWith("http://ai.test") ? [{ code: "en", name }] : [] });
    };
    const config = loadConfig(ENV);
    const catalog = createCatalog(config, createUpstream(config.ollalinkKey, () => {}, fetchImpl));
    expect((await catalog.languages())[0].name).toBe("English");
    name = "Inglés";
    await catalog.refresh();
    expect((await catalog.languages())[0].name).toBe("Inglés");
    fail = true;
    await expect(catalog.refresh()).rejects.toThrow();
    expect((await catalog.languages())[0].name).toBe("Inglés"); // still served, no request waits on the failed reload
  });
});
