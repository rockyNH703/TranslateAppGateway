import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { WebSocketServer } from "ws";
import { createApp } from "../src/app.ts";
import { signToken } from "../src/auth.ts";
import { loadConfig } from "../src/config.ts";

const KEY = "test-partner-key";
const SECRET = "t".repeat(40);
const seenKeys: Array<string | undefined> = [];

// A stand-in for OllaLink's realtime endpoint, speaking the protocol verified against the real service.
const provider = new WebSocketServer({ port: 0, host: "127.0.0.1" });
provider.on("connection", (socket, req) => {
  seenKeys.push(req.headers["x-nh-gpu-key"] as string | undefined);
  let frames = 0;
  socket.send(JSON.stringify({ type: "session.created", session: { input_audio_format: "pcm16", sample_rate: 16000 } }));
  socket.on("message", (data) => {
    const m = JSON.parse(String(data)) as { type: string; session?: { language?: string } };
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
  });
  app = createApp(config, { fetchImpl: fakeFetch, log: () => {} });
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
});
