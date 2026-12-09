// Owner rule (2026-12-09): translation and speech content is never stored or logged. Every route, including its error
// paths, is driven with unique canary text and audio; afterwards no log line, console output or database write may
// contain a canary, and nothing is answered from a content cache.
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import { WebSocketServer } from "ws";
import { createApp } from "../src/app.ts";
import { signToken } from "../src/auth.ts";
import { loadConfig } from "../src/config.ts";
import type { Store } from "../src/store.ts";

const CANARY = "canary-7f3a91-secret-sentence";
const AUDIO_CANARY = "canary-audio-c0ffee";
const SECRET = "p".repeat(40);
const logs: unknown[] = [];
const writes: unknown[] = []; // every argument the gateway handed to the database
const consoleLines: unknown[] = [];
let translateCalls = 0;
let ttsCalls = 0;
let mode: "ok" | "throw" | "bad_json" | "error_body" | "html_audio" = "ok";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

const fakeFetch: typeof fetch = async (input, init = {}) => {
  const url = String(input);
  if (url.endsWith("/v1/languages") && url.includes("ai.test")) return json({ data: [{ code: "en", name: "English" }, { code: "es", name: "Spanish" }] });
  if (url.endsWith("/v1/languages") && url.includes("asr.test")) return json({ data: [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] });
  if (url.endsWith("/v1/languages")) return json({ data: [{ code: "es", name: "Spanish", default_voice: "noa", voices: ["noa"] }] });
  if (url.endsWith("/voices")) return json({ voices: [{ id: "noa", name: "Noa", gender: "female", languages: ["es"], default_for: ["es"], engine: "fixed", instructions: false }] });
  const body = String(init.body ?? "");
  if (mode === "throw") throw new Error(`socket hang up while sending ${body}`);
  if (url.endsWith("/v1/translate")) {
    translateCalls += 1;
    const { text } = JSON.parse(body) as { text: string };
    if (mode === "bad_json") return new Response(`{"translation": "${text}`, { headers: { "Content-Type": "application/json" } });
    if (mode === "error_body") return json({ error: { code: "bad_input", message: `cannot translate ${text}` } }, 400);
    if (body.includes('"stream":true')) {
      return new Response(`data: {"delta":"X ${text}"}\n\ndata: {"done":true,"translation":"X ${text}","target":"es","numbers_verified":true}\n\n`, {
        headers: { "Content-Type": "text/event-stream" },
      });
    }
    return json({ translation: `X ${text}`, target: "es", numbers_verified: true });
  }
  if (url.endsWith("/v1/audio/speech")) {
    ttsCalls += 1;
    if (mode === "html_audio") return new Response(`<html>${body}</html>`, { headers: { "Content-Type": "text/html" } });
    if (mode === "error_body") return json({ error: { message: `voice failed for ${body}` } }, 500);
    return new Response(new TextEncoder().encode(`ID3${AUDIO_CANARY}`), { headers: { "Content-Type": "audio/mpeg" } });
  }
  return json({ error: { code: "not_found", message: body } }, 404);
};

// Records every call into the store, whatever its interface, so the assertion covers all database writes.
const recordingStore = new Proxy({} as Store, {
  get: (_target, method) => async (...args: unknown[]) => {
    writes.push({ method, args });
    return method === "loadBudgets" || method === "addBudgets" ? [] : undefined;
  },
});

// Speech provider stand-in: transcripts, an error event and an unparsable frame all carry the canary.
const provider = new WebSocketServer({ port: 0, host: "127.0.0.1" });
provider.on("connection", (socket) => {
  socket.send(JSON.stringify({ type: "session.created", session: {} }));
  socket.on("message", (data) => {
    const m = JSON.parse(String(data)) as { type: string; session?: unknown };
    if (m.type === "session.update") socket.send(JSON.stringify({ type: "session.updated", session: m.session }));
    if (m.type === "input_audio_buffer.append") {
      socket.send(JSON.stringify({ type: "conversation.item.input_audio_transcription.delta", delta: CANARY }));
      socket.send(JSON.stringify({ type: "conversation.item.input_audio_transcription.completed", transcript: CANARY }));
      socket.send(JSON.stringify({ type: "error", error: { message: CANARY } }));
      socket.send(`{not json ${CANARY}`);
    }
  });
});

let app: ReturnType<typeof createApp>;
let base = "";
const token = () => signToken({ sub: crypto.randomUUID(), plt: "web" }, Buffer.from(SECRET), 900).token;

beforeAll(async () => {
  for (const method of ["log", "error", "warn", "info"] as const) {
    vi.spyOn(console, method).mockImplementation((...args) => void consoleLines.push(args));
  }
  await new Promise<void>((resolve) => (provider.address() ? resolve() : provider.once("listening", () => resolve())));
  const config = loadConfig({
    OLLALINK_API_KEY: "k",
    GATEWAY_TOKEN_SECRET: SECRET,
    OLLALINK_AI_URL: "http://ai.test",
    OLLALINK_TTS_URL: "http://tts.test",
    OLLALINK_ASR_HTTP_URL: "http://asr.test",
    OLLALINK_ASR_WS_URL: `ws://127.0.0.1:${(provider.address() as AddressInfo).port}`,
    ALLOW_INSECURE_UPSTREAM: "true",
    ASR_WARM_POOL: "0",
  });
  app = createApp(config, { fetchImpl: fakeFetch, store: recordingStore, log: (level, message, fields) => void logs.push({ level, message, fields }) });
  await app.init();
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  base = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`;
});
afterAll(() => {
  provider.close();
  vi.restoreAllMocks();
});

const post = (path: string, body: unknown, headers: Record<string, string> = {}) =>
  fetch(`${base}${path}`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token()}`, ...headers }, body: JSON.stringify(body) });

describe("no translation or speech content is cached", () => {
  it("sends an identical translation to the provider every time", async () => {
    mode = "ok";
    const before = translateCalls;
    for (let i = 0; i < 2; i++) expect((await post("/v1/translate", { text: `${CANARY} cache`, target: "es" })).status).toBe(200);
    expect(translateCalls - before).toBe(2);
  });

  it("sends identical speech to the provider every time", async () => {
    mode = "ok";
    const before = ttsCalls;
    for (let i = 0; i < 2; i++) await (await post("/v1/tts", { text: `${CANARY} speech`, language: "es" })).arrayBuffer();
    expect(ttsCalls - before).toBe(2);
  });
});

describe("no translation or speech content is logged or stored", () => {
  it("drives every route and error path with canary content", async () => {
    for (const m of ["ok", "throw", "bad_json", "error_body", "html_audio"] as const) {
      mode = m;
      await (await post("/v1/translate", { text: `${CANARY} json ${m}`, target: "es" })).text();
      await (await post("/v1/translate", { text: `${CANARY} sse ${m}`, target: "es" }, { Accept: "text/event-stream" })).text();
      await (await post("/v1/tts", { text: `${CANARY} tts ${m}`, language: "es" })).arrayBuffer();
    }
    // Invalid requests that echo nothing back but must not be logged either.
    await (await post("/v1/translate", { text: `${CANARY} bad target`, target: "zz" })).text();
    await (await post("/v1/translate", { text: CANARY.repeat(400), target: "es" })).text();
    await (await fetch(`${base}/v1/translate`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token()}` }, body: `{"text":"${CANARY}` })).text();

    // Live speech: transcripts from the provider, a malformed client message and a bad auth message.
    const ws = new WebSocket(`${base.replace("http", "ws")}/v1/asr/realtime?language=en`, ["verba.v1", `bearer.${token()}`]);
    const finals: unknown[] = [];
    ws.onmessage = (e) => finals.push(JSON.parse(String(e.data)));
    await new Promise<void>((resolve) => (ws.onopen = () => resolve()));
    const ready = Date.now() + 3000;
    while (!finals.some((m) => (m as { type: string }).type === "ready") && Date.now() < ready) await new Promise((r) => setTimeout(r, 20));
    ws.send(new Uint8Array(3200));
    ws.send(`{"type":"audio","audio":"${CANARY}"}`);
    ws.send(`not json ${CANARY}`);
    const end = Date.now() + 3000;
    while (!finals.some((m) => (m as { type: string }).type === "final") && Date.now() < end) await new Promise((r) => setTimeout(r, 20));
    expect(finals).toContainEqual(expect.objectContaining({ type: "final", text: CANARY })); // the relay worked
    ws.close(1000);
    await new Promise((r) => setTimeout(r, 100));

    await app.close(); // final flush: everything the database would ever receive is now in `writes`
    const everything = JSON.stringify({ logs, writes, consoleLines });
    expect(everything).not.toContain("canary-7f3a91");
    expect(everything).not.toContain(AUDIO_CANARY);
    expect(writes.length).toBeGreaterThan(0); // the store really was written to
    expect(logs.length).toBeGreaterThan(0);
  });
});
