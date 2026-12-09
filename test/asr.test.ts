import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { WebSocketServer } from "ws";
import { createApp } from "../src/app.ts";
import { signToken } from "../src/auth.ts";
import { loadConfig } from "../src/config.ts";

const KEY = "test-partner-key";
const SECRET = "t".repeat(40);
const seenKeys: Array<string | undefined> = [];
const providerMessages: string[] = []; // message types the provider received, in order
const logs: Array<{ level: string; message: string; fields: Record<string, unknown> }> = [];

// A stand-in for OllaLink's realtime endpoint, speaking the protocol verified against the real service.
const provider = new WebSocketServer({ port: 0, host: "127.0.0.1" });
provider.on("connection", (socket, req) => {
  seenKeys.push(req.headers["x-nh-gpu-key"] as string | undefined);
  let frames = 0;
  socket.send(JSON.stringify({ type: "session.created", session: { input_audio_format: "pcm16", sample_rate: 16000 } }));
  socket.on("message", (data) => {
    const m = JSON.parse(String(data)) as { type: string; session?: { language?: string } };
    providerMessages.push(m.type);
    if (m.type === "session.update") socket.send(JSON.stringify({ type: "session.updated", session: m.session }));
    if (m.type === "input_audio_buffer.append") {
      frames += 1;
      if (frames === 2) {
        socket.send(JSON.stringify({ type: "conversation.item.input_audio_transcription.delta", delta: "Hello" }));
        socket.send(JSON.stringify({ type: "conversation.item.input_audio_transcription.delta", delta: "" }));
        socket.send(JSON.stringify({ type: "conversation.item.input_audio_transcription.delta", delta: " world" }));
      }
      if (frames === 3) socket.send(JSON.stringify({ type: "conversation.item.input_audio_transcription.completed", transcript: "Hello world" }));
    }
    if (m.type === "input_audio_buffer.commit") socket.send(JSON.stringify({ type: "input_audio_buffer.committed" }));
  });
});

const fakeFetch: typeof fetch = async (input) => {
  const url = String(input);
  const data = url.includes("asr.test") ? [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] : [{ code: "en", name: "English" }];
  return new Response(JSON.stringify({ data }), { headers: { "Content-Type": "application/json" } });
};

let app: ReturnType<typeof createApp>;
let wsBase = "";

beforeAll(async () => {
  await new Promise<void>((resolve) => (provider.address() ? resolve() : provider.once("listening", () => resolve())));
  const config = loadConfig({
    OLLALINK_API_KEY: KEY,
    GATEWAY_TOKEN_SECRET: SECRET,
    OLLALINK_AI_URL: "http://ai.test",
    OLLALINK_TTS_URL: "http://tts.test",
    OLLALINK_ASR_HTTP_URL: "http://asr.test",
    OLLALINK_ASR_WS_URL: `ws://127.0.0.1:${(provider.address() as AddressInfo).port}`,
    ASR_AUTH_TIMEOUT_MS: "300",
    ALLOW_INSECURE_UPSTREAM: "true",
    ASR_SOCKETS_PER_IP: "3",
  });
  app = createApp(config, { fetchImpl: fakeFetch, log: (level, message, fields = {}) => logs.push({ level, message, fields }) });
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  wsBase = `ws://127.0.0.1:${(app.server.address() as AddressInfo).port}/v1/asr/realtime`;
});
afterAll(async () => {
  await app.close();
  provider.close();
});

const newToken = (sub: string = crypto.randomUUID()) => signToken({ sub, plt: "web" }, Buffer.from(SECRET), 900).token;

function connect(url: string, protocols: string[]) {
  const ws = new WebSocket(url, protocols);
  ws.binaryType = "arraybuffer";
  const messages: Array<Record<string, unknown>> = [];
  const closed = new Promise<{ code: number; reason: string }>((resolve) => (ws.onclose = (e) => resolve({ code: e.code, reason: e.reason })));
  ws.onmessage = (e) => messages.push(JSON.parse(String(e.data)) as Record<string, unknown>);
  const waitFor = async (type: string, timeout = 3000) => {
    const end = Date.now() + timeout;
    while (Date.now() < end) {
      const found = messages.find((m) => m.type === type);
      if (found) return found;
      await new Promise((r) => setTimeout(r, 20));
    }
    throw new Error(`no ${type} message; got ${JSON.stringify(messages)}`);
  };
  const opened = new Promise<void>((resolve, reject) => {
    ws.onopen = () => resolve();
    ws.onerror = () => reject(new Error("socket error"));
  });
  return { ws, messages, closed, waitFor, opened };
}

describe("realtime ASR relay", () => {
  it("relays audio with the partner key and returns ready, partial, final and committed", async () => {
    const c = connect(`${wsBase}?language=en`, ["verba.v1", `bearer.${newToken()}`]);
    await c.opened;
    expect(c.ws.protocol).toBe("verba.v1");
    expect(await c.waitFor("ready")).toMatchObject({ sample_rate: 16000, format: "pcm16", language: "en-US" });
    for (let i = 0; i < 3; i++) c.ws.send(new Uint8Array(3200));
    expect(await c.waitFor("final")).toEqual({ type: "final", utterance_id: 1, text: "Hello world" });
    expect(c.messages.filter((m) => m.type === "partial").map((m) => m.text)).toEqual(["Hello", "Hello world"]);
    c.ws.send(JSON.stringify({ type: "commit" }));
    await c.waitFor("committed");
    expect(seenKeys.at(-1)).toBe(KEY);
    c.ws.close(1000);
    await c.closed;
  });

  it("accepts the token as the first message", async () => {
    const c = connect(wsBase, ["verba.v1"]);
    await c.opened;
    c.ws.send(JSON.stringify({ type: "auth", token: newToken() }));
    expect(await c.waitFor("ready")).toMatchObject({ language: null });
    c.ws.close(1000);
    await c.closed;
  });

  it("closes unauthenticated sockets with a policy code", async () => {
    const c = connect(wsBase, ["verba.v1"]);
    await c.opened;
    expect((await c.closed).code).toBe(1008);
  });

  it("allows one live session per client", async () => {
    const sub = crypto.randomUUID();
    const first = connect(wsBase, ["verba.v1", `bearer.${newToken(sub)}`]);
    await first.opened;
    await first.waitFor("ready");
    const second = connect(wsBase, ["verba.v1", `bearer.${newToken(sub)}`]);
    expect((await second.closed).code).toBe(1008);
    first.ws.close(1000);
    await first.closed;
  });

  it("rejects malformed audio frames without closing", async () => {
    const c = connect(wsBase, ["verba.v1", `bearer.${newToken()}`]);
    await c.opened;
    await c.waitFor("ready");
    c.ws.send(new Uint8Array(3));
    expect(await c.waitFor("error")).toMatchObject({ code: "bad_request" });
    expect(c.ws.readyState).toBe(WebSocket.OPEN);
    c.ws.close(1000);
    await c.closed;
  });

  it("answers nothing but auth before authentication (GW-05)", async () => {
    const c = connect(wsBase, ["verba.v1"]);
    await c.opened;
    c.ws.send(JSON.stringify({ type: "language", language: "en" }));
    expect(await c.waitFor("error")).toMatchObject({ code: "unauthorized" });
    c.ws.send(JSON.stringify({ type: "auth", token: newToken() }));
    await c.waitFor("ready");
    c.ws.close(1000);
    await c.closed;
  });

  it("caps open sockets per IP even with a new client_id for each (GW-02, GW-05)", async () => {
    const open = [];
    for (let i = 0; i < 3; i++) {
      const c = connect(wsBase, ["verba.v1", `bearer.${newToken()}`]);
      await c.opened;
      await c.waitFor("ready");
      open.push(c);
    }
    const extra = connect(wsBase, ["verba.v1", `bearer.${newToken()}`]);
    await expect(extra.opened).rejects.toThrow();
    for (const c of open) {
      c.ws.close(1000);
      await c.closed;
    }
  });

  it("drops audio sent faster than real time (GW-06)", async () => {
    const seen = logs.length;
    const c = connect(wsBase, ["verba.v1", `bearer.${newToken()}`]);
    await c.opened;
    await c.waitFor("ready");
    for (let i = 0; i < 12; i++) c.ws.send(new Uint8Array(32_000));
    await new Promise((r) => setTimeout(r, 100));
    c.ws.close(1000);
    await c.closed;
    const end = Date.now() + 2000;
    let entry: (typeof logs)[number] | undefined;
    while (!entry && Date.now() < end) {
      // Other tests' sessions may also end in this window; only this one floods.
      entry = logs.slice(seen).find((l) => l.message === "asr session end" && Number(l.fields.dropped) > 0);
      if (!entry) await new Promise((r) => setTimeout(r, 20));
    }
    expect(entry?.fields.dropped).toBeGreaterThan(0);
    expect(entry?.fields.ready_ms).toEqual(expect.any(Number));
  });

  it("ends the session (not the process) when the speech provider refuses the connection", async () => {
    const down = createApp(
      loadConfig({ OLLALINK_API_KEY: KEY, GATEWAY_TOKEN_SECRET: SECRET, OLLALINK_AI_URL: "http://ai.test", OLLALINK_TTS_URL: "http://tts.test", OLLALINK_ASR_HTTP_URL: "http://asr.test", OLLALINK_ASR_WS_URL: "ws://127.0.0.1:1", ALLOW_INSECURE_UPSTREAM: "true" }),
      { fetchImpl: fakeFetch, log: () => {} },
    );
    await new Promise<void>((resolve) => down.server.listen(0, "127.0.0.1", resolve));
    const uncaught: unknown[] = [];
    const onUncaught = (error: unknown) => uncaught.push(error);
    process.on("uncaughtException", onUncaught);
    try {
      const c = connect(`ws://127.0.0.1:${(down.server.address() as AddressInfo).port}/v1/asr/realtime`, ["verba.v1", `bearer.${newToken()}`]);
      await c.opened;
      expect(await c.waitFor("error")).toMatchObject({ code: "upstream_unavailable" });
      await c.closed;
      expect(uncaught).toEqual([]);
    } finally {
      process.off("uncaughtException", onUncaught);
      await down.close();
    }
  });

  it("connects to the provider while the language is still being looked up, and applies it before any audio", async () => {
    let release: () => void = () => {};
    const lookup = new Promise<void>((resolve) => (release = resolve));
    const slowFetch: typeof fetch = async (input, init) => {
      await lookup; // a cold catalog
      return fakeFetch(input, init);
    };
    const port = (provider.address() as AddressInfo).port;
    const slow = createApp(
      loadConfig({ OLLALINK_API_KEY: KEY, GATEWAY_TOKEN_SECRET: SECRET, OLLALINK_AI_URL: "http://ai.test", OLLALINK_TTS_URL: "http://tts.test", OLLALINK_ASR_HTTP_URL: "http://asr.test", OLLALINK_ASR_WS_URL: `ws://127.0.0.1:${port}`, ALLOW_INSECURE_UPSTREAM: "true", ASR_WARM_POOL: "0" }),
      { fetchImpl: slowFetch, log: () => {} },
    );
    await new Promise<void>((resolve) => slow.server.listen(0, "127.0.0.1", resolve));
    try {
      const connections = seenKeys.length;
      const c = connect(`ws://127.0.0.1:${(slow.server.address() as AddressInfo).port}/v1/asr/realtime?language=en`, ["verba.v1", `bearer.${newToken()}`]);
      await c.opened;
      c.ws.send(new Uint8Array(3200)); // audio before ready is queued, not lost
      const end = Date.now() + 2000;
      while (seenKeys.length === connections && Date.now() < end) await new Promise((r) => setTimeout(r, 10));
      expect(seenKeys.length).toBe(connections + 1); // the provider handshake did not wait for the lookup
      expect(c.messages.find((m) => m.type === "ready")).toBeUndefined();
      const seen = providerMessages.length;
      release();
      expect(await c.waitFor("ready")).toMatchObject({ language: "en-US" });
      await new Promise((r) => setTimeout(r, 50));
      expect(providerMessages.slice(seen)).toEqual(["session.update", "input_audio_buffer.append"]);
      c.ws.close(1000);
      await c.closed;
    } finally {
      await slow.close();
    }
  });

  it("rejects an `audio` message that is not base64 PCM16 (audit 2026-12-09)", async () => {
    const c = connect(wsBase, ["verba.v1", `bearer.${newToken()}`]);
    await c.opened;
    await c.waitFor("ready");
    c.ws.send(JSON.stringify({ type: "audio", audio: "not base64!" }));
    expect(await c.waitFor("error")).toMatchObject({ code: "bad_request" });
    expect(c.ws.readyState).toBe(WebSocket.OPEN);
    c.ws.close(1000);
    await c.closed;
  });

  it("closes a session that holds its provider place with token frames, but not one that streams audio (audit 2026-12-09)", async () => {
    const idle = createApp(
      loadConfig({
        OLLALINK_API_KEY: KEY,
        GATEWAY_TOKEN_SECRET: SECRET,
        OLLALINK_AI_URL: "http://ai.test",
        OLLALINK_TTS_URL: "http://tts.test",
        OLLALINK_ASR_HTTP_URL: "http://asr.test",
        OLLALINK_ASR_WS_URL: `ws://127.0.0.1:${(provider.address() as AddressInfo).port}`,
        ALLOW_INSECURE_UPSTREAM: "true",
        ASR_IDLE_SECONDS: "5",
      }),
      { fetchImpl: fakeFetch, log: () => {} },
    );
    await new Promise<void>((resolve) => idle.server.listen(0, "127.0.0.1", resolve));
    const url = `ws://127.0.0.1:${(idle.server.address() as AddressInfo).port}/v1/asr/realtime`;
    const squatter = connect(url, ["verba.v1", `bearer.${newToken()}`]);
    const listener = connect(url, ["verba.v1", `bearer.${newToken()}`]);
    try {
      await Promise.all([squatter.opened, listener.opened]);
      await Promise.all([squatter.waitFor("ready"), listener.waitFor("ready")]);
      // Two bytes a second kept the old "any frame resets the idle timer" check happy forever.
      const tick = setInterval(() => squatter.ws.readyState === WebSocket.OPEN && squatter.ws.send(new Uint8Array(2)), 1000);
      // 100 ms of 16 kHz PCM16 every 100 ms: what real clients send, silence included.
      const stream = setInterval(() => listener.ws.readyState === WebSocket.OPEN && listener.ws.send(new Uint8Array(3200)), 100);
      const closed = await Promise.race([squatter.closed, new Promise<null>((r) => setTimeout(() => r(null), 9000))]);
      clearInterval(tick);
      expect(closed?.code).toBe(1000);
      expect(squatter.messages).toContainEqual(expect.objectContaining({ type: "error", code: "idle_timeout" }));
      expect(listener.ws.readyState).toBe(WebSocket.OPEN);
      expect(listener.messages.some((m) => m.code === "idle_timeout")).toBe(false);
      clearInterval(stream);
    } finally {
      listener.ws.close(1000);
      await idle.close();
    }
  }, 15_000);
});
