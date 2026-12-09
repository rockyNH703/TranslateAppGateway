import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/app.ts";
import { signToken } from "../src/auth.ts";
import { loadConfig } from "../src/config.ts";

const KEY = "test-partner-key-do-not-leak";
const SECRET = "s".repeat(40);
const calls: Array<{ url: string; init: RequestInit }> = [];
const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
  new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } });

let translateReply: (body: Record<string, unknown>) => Response = (body) =>
  json({ translation: `T:${body.text}`, source: body.source ?? null, target: body.target, numbers_verified: true, characters: 5 });

const fakeFetch: typeof fetch = async (input, init = {}) => {
  const url = String(input);
  calls.push({ url, init });
  if (url === "http://ai.test/v1/languages") return json({ data: [{ code: "en", name: "English" }, { code: "es", name: "Spanish" }, { code: "pt", name: "Portuguese (Brazilian)" }] });
  if (url === "http://asr.test/v1/languages") return json({ data: [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] });
  if (url === "http://tts.test/v1/languages")
    return json({ data: [{ code: "es", name: "Spanish", default_voice: "noa", voices: ["noa", "design"] }, { code: "ar", name: "Arabic", default_voice: null, voices: ["design"] }, { code: "ru", name: "Russian", default_voice: null, voices: [] }] });
  if (url === "http://tts.test/voices") return json({ voices: [{ id: "noa", name: "Noa", gender: "female", languages: ["es"], default_for: ["es"], engine: "fixed", instructions: false }] });
  if (url === "http://ai.test/v1/translate") return translateReply(JSON.parse(String(init.body)) as Record<string, unknown>);
  if (url === "http://tts.test/v1/audio/speech") return new Response(new Uint8Array([1, 2, 3]), { headers: { "Content-Type": "audio/mpeg" } });
  return json({ error: { code: "not_found", message: "nope" } }, 404);
};

const config = loadConfig({
  OLLALINK_API_KEY: KEY,
  GATEWAY_TOKEN_SECRET: SECRET,
  OLLALINK_AI_URL: "http://ai.test",
  OLLALINK_TTS_URL: "http://tts.test",
  OLLALINK_ASR_HTTP_URL: "http://asr.test",
  ALLOWED_ORIGINS: "http://localhost:5173",
  SESSIONS_PER_IP_PER_MINUTE: "6",
  ALLOW_INSECURE_UPSTREAM: "true",
});
const app = createApp(config, { fetchImpl: fakeFetch, log: () => {} });
let base = "";
let token = "";

beforeAll(async () => {
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
  const res = await fetch(`${base}/v1/session`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "web" }),
  });
  token = ((await res.json()) as { token: string }).token;
});
afterAll(() => app.close());

const api = (path: string, init: RequestInit = {}, auth = token) =>
  fetch(`${base}${path}`, { ...init, headers: { "Content-Type": "application/json", Authorization: `Bearer ${auth}`, ...(init.headers ?? {}) } });

describe("gateway HTTP API", () => {
  it("reports health without auth", async () => {
    expect(await (await fetch(`${base}/healthz`)).json()).toEqual({ status: "ok" });
  });

  it("issues sessions, validates them and rate-limits per IP", async () => {
    const bad = await fetch(`${base}/v1/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: "x", platform: "web" }) });
    expect(bad.status).toBe(400);
    let limited: Response | null = null;
    for (let i = 0; i < 10 && !limited; i++) {
      const res = await fetch(`${base}/v1/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "ios" }) });
      if (res.status === 429) limited = res;
      else expect(res.status).toBe(201);
    }
    expect(limited?.headers.get("retry-after")).toBeTruthy();
    expect(((await limited?.json()) as { error: { code: string } }).error.code).toBe("rate_limited");
  });

  it("requires a valid, unexpired token", async () => {
    expect((await api("/v1/languages", {}, "")).status).toBe(401);
    const expired = signToken({ sub: crypto.randomUUID(), plt: "web" }, Buffer.from(SECRET), 60, Date.now() - 3_600_000).token;
    const res = await api("/v1/languages", {}, expired);
    expect(res.status).toBe(401);
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("token_expired");
  });

  it("merges languages from the three providers", async () => {
    const body = (await (await api("/v1/languages")).json()) as { data: Array<{ code: string; translate: boolean; asr: unknown; tts: unknown }> };
    expect(body.data.find((l) => l.code === "en")).toMatchObject({ translate: true, asr: { locale: "en-US", auto_detect: true } });
    expect(body.data.find((l) => l.code === "ar")).toMatchObject({ translate: false, tts: { default_voice: null } });
  });

  it("translates with app codes mapped, sends the partner key upstream and never back", async () => {
    calls.length = 0;
    const res = await api("/v1/translate", { method: "POST", body: JSON.stringify({ text: "Olá", source: "pt-BR", target: "en-US" }) });
    const text = await res.text();
    expect(res.status).toBe(200);
    expect(JSON.parse(text)).toEqual({ translation: "T:Olá", source: "pt", target: "en", numbers_verified: true, characters: 5 });
    expect(text).not.toContain(KEY);
    const upstreamCall = calls.find((c) => c.url.endsWith("/v1/translate"));
    expect((upstreamCall?.init.headers as Record<string, string>)["X-NH-GPU-Key"]).toBe(KEY);
    expect(JSON.parse(String(upstreamCall?.init.body))).toEqual({ text: "Olá", target: "en", source: "pt" });
  });

  it("rejects unsupported languages and oversized text", async () => {
    const res = await api("/v1/translate", { method: "POST", body: JSON.stringify({ text: "Hi", target: "xx" }) });
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("unsupported_language");
    const big = await api("/v1/translate", { method: "POST", body: JSON.stringify({ text: "a".repeat(5001), target: "es" }) });
    expect(big.status).toBe(413);
  });

  it("maps provider overload to busy with Retry-After", async () => {
    translateReply = () => json({ error: { code: "busy", message: "full" } }, 503, { "Retry-After": "7" });
    const res = await api("/v1/translate", { method: "POST", body: JSON.stringify({ text: "Hi", target: "es" }) });
    expect(res.status).toBe(503);
    expect(res.headers.get("retry-after")).toBe("7");
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("busy");
  });

  it("streams translation events", async () => {
    translateReply = () =>
      new Response('data: {"delta": "Ho"}\n\ndata: {"done": true, "translation": "Hola", "source": null, "target": "es", "numbers_verified": true, "characters": 2}\n\n', {
        headers: { "Content-Type": "text/event-stream" },
      });
    const res = await api("/v1/translate", { method: "POST", headers: { Accept: "text/event-stream" }, body: JSON.stringify({ text: "Hi", target: "es" }) });
    expect(res.headers.get("content-type")).toContain("text/event-stream");
    const body = await res.text();
    // Events are rebuilt from contract fields (compact JSON), not passed through byte for byte.
    expect(body).toContain('data: {"delta":"Ho"}');
    expect(body).toContain('data: {"done":true,"translation":"Hola","source":null,"target":"es","numbers_verified":true,"characters":2}');
  });

  it("routes text-to-speech to the default voice, or the design voice when there is none", async () => {
    calls.length = 0;
    const es = await api("/v1/tts", { method: "POST", body: JSON.stringify({ text: "Hola", language: "es" }) });
    expect(es.headers.get("x-voice")).toBe("noa");
    expect(es.headers.get("content-type")).toBe("audio/mpeg");
    expect(new Uint8Array(await es.arrayBuffer())).toEqual(new Uint8Array([1, 2, 3]));
    const ar = await api("/v1/tts", { method: "POST", body: JSON.stringify({ text: "مرحبا", language: "ar" }) });
    expect(ar.headers.get("x-voice")).toBe("design");
    expect(JSON.parse(String(calls.at(-1)?.init.body))).toMatchObject({ voice: "design", instructions: expect.any(String) });
    const wrong = await api("/v1/tts", { method: "POST", body: JSON.stringify({ text: "Hola", language: "es", voice: "delia" }) });
    expect(wrong.status).toBe(400);
  });

  it("does not offer text-to-speech for a language without any voice (audit 2026-12-09)", async () => {
    const languages = (await (await api("/v1/languages")).json()) as { data: Array<{ code: string; tts: unknown }> };
    expect(languages.data.find((l) => l.code === "ru")?.tts).toBeNull();
    calls.length = 0;
    const ru = await api("/v1/tts", { method: "POST", body: JSON.stringify({ text: "Привет", language: "ru" }) });
    expect(ru.status).toBe(400);
    expect(((await ru.json()) as { error: { code: string } }).error.code).toBe("unsupported_language");
    expect(calls.some((c) => c.url.includes("/v1/audio/speech"))).toBe(false);
  });

  it("answers CORS preflight only for allowed origins", async () => {
    const ok = await fetch(`${base}/v1/translate`, { method: "OPTIONS", headers: { Origin: "http://localhost:5173" } });
    expect(ok.headers.get("access-control-allow-origin")).toBe("http://localhost:5173");
    const evil = await fetch(`${base}/v1/translate`, { method: "OPTIONS", headers: { Origin: "https://evil.example" } });
    expect(evil.headers.get("access-control-allow-origin")).toBeNull();
  });
});
