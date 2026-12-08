import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.ts";
import { LruCache, SingleFlight } from "../src/cache.ts";
import { createCatalog } from "../src/catalog.ts";
import { loadConfig } from "../src/config.ts";
import { createUpstream } from "../src/upstream.ts";

// Latency work (2026-12-08): response caches, single-flight, Server-Timing, per-client budgets, warm catalog.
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
const providerDur = (res: Response) => Number(TIMING.exec(res.headers.get("server-timing") ?? "")?.[2]);

describe("LruCache", () => {
  it("evicts the least recently used entry when the entry cap is reached", () => {
    const cache = new LruCache<string>(2, 1_000, 60_000);
    cache.set("a", "A", 1);
    cache.set("b", "B", 1);
    expect(cache.get("a")).toBe("A"); // a is now the most recently used
    cache.set("c", "C", 1);
    expect(cache.get("b")).toBeUndefined();
    expect(cache.get("a")).toBe("A");
    expect(cache.get("c")).toBe("C");
  });

  it("evicts until the byte cap holds and never stores a value larger than the cap", () => {
    const cache = new LruCache<string>(100, 10, 60_000);
    cache.set("a", "A", 4);
    cache.set("b", "B", 4);
    cache.set("c", "C", 4);
    expect([cache.size, cache.bytes]).toEqual([2, 8]);
    expect(cache.get("a")).toBeUndefined();
    cache.set("huge", "H", 11);
    expect(cache.get("huge")).toBeUndefined();
    expect(cache.bytes).toBe(8);
  });

  it("expires entries after the TTL, on read and on sweep", () => {
    const cache = new LruCache<string>(10, 100, 1_000);
    cache.set("a", "A", 1, 0);
    cache.set("b", "B", 1, 500);
    expect(cache.get("a", 999)).toBe("A");
    expect(cache.get("a", 1_000)).toBeUndefined();
    cache.sweep(1_500);
    expect([cache.size, cache.bytes]).toEqual([0, 0]);
  });
});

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

  it("answers an identical translation from the cache: no provider call, no budget spent, Server-Timing provider 0", async () => {
    const token = await session();
    const text = "x".repeat(60); // the client's hourly share is 100 characters
    const before = upstreamCalls("/v1/translate");
    const first = await post("/v1/translate", token, { text, target: "es" });
    expect(first.status).toBe(200);
    expect(first.headers.get("server-timing")).toMatch(TIMING);
    for (let i = 0; i < 3; i++) {
      const again = await post("/v1/translate", token, { text, target: "es" });
      expect(again.status).toBe(200); // 4 x 60 characters would be over the share; hits spend nothing
      expect(providerDur(again)).toBe(0);
      expect(await again.json()).toEqual({ translation: `T:${text}`, source: "en", target: "es", numbers_verified: true, characters: 60 });
    }
    expect(upstreamCalls("/v1/translate")).toBe(before + 1);
    // A different text is a provider call and does spend: 60 + 60 > 100.
    expect((await post("/v1/translate", token, { text: "y".repeat(60), target: "es" })).status).toBe(429);
    const line = logs.findLast((l) => l.message === "request" && l.fields.cache === "hit");
    expect(line?.fields).toMatchObject({ path: "/v1/translate", status: 200, upstream_ms: 0 });
    expect(JSON.stringify(logs)).not.toContain(text);
  });

  it("serves a cached translation to an SSE request as one delta and the final event", async () => {
    const token = await session();
    await post("/v1/translate", token, { text: "cached for sse", target: "es" });
    const before = upstreamCalls("/v1/translate");
    const res = await post("/v1/translate", token, { text: "cached for sse", target: "es" }, { Accept: "text/event-stream" });
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    expect(res.headers.get("server-timing")).toMatch(TIMING);
    expect(await res.text()).toBe(
      'data: {"delta":"T:cached for sse"}\n\ndata: {"done":true,"translation":"T:cached for sse","source":"en","target":"es","numbers_verified":true,"characters":14}\n\n',
    );
    expect(upstreamCalls("/v1/translate")).toBe(before);
  });

  it("caches the final result of a provider stream for later JSON requests", async () => {
    const token = await session();
    const streamed = await post("/v1/translate", token, { text: "streamed", target: "es" }, { Accept: "text/event-stream" });
    expect(streamed.headers.get("server-timing")).toMatch(TIMING);
    expect(await streamed.text()).toContain('"done":true,"translation":"S:streamed"');
    const before = upstreamCalls("/v1/translate");
    const res = await post("/v1/translate", token, { text: "streamed", target: "es" });
    expect(await res.json()).toMatchObject({ translation: "S:streamed" });
    expect(upstreamCalls("/v1/translate")).toBe(before);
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

  it("caches text-to-speech audio with its content type and voice; hits skip the provider and the budget", async () => {
    const token = await session();
    const before = upstreamCalls("/v1/audio/speech");
    const text = "h".repeat(30); // the client's TTS share is 50 characters
    const first = await post("/v1/tts", token, { text, language: "es" });
    expect(first.headers.get("server-timing")).toMatch(TIMING);
    expect(new Uint8Array(await first.arrayBuffer())).toEqual(new Uint8Array([7, 7, 7]));
    const hit = await post("/v1/tts", token, { text, language: "es" });
    expect(hit.status).toBe(200);
    expect(hit.headers.get("content-type")).toBe("audio/mpeg");
    expect(hit.headers.get("x-voice")).toBe("noa");
    expect(hit.headers.get("content-length")).toBe("3");
    expect(providerDur(hit)).toBe(0);
    expect(new Uint8Array(await hit.arrayBuffer())).toEqual(new Uint8Array([7, 7, 7]));
    expect(upstreamCalls("/v1/audio/speech")).toBe(before + 1);
    // wav is different audio: a provider call, and 30 + 30 > 50.
    expect((await post("/v1/tts", token, { text, language: "es", format: "wav" })).status).toBe(429);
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
