import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { type WebSocket as ProviderSocket, WebSocketServer } from "ws";
import { createApp } from "../src/app.ts";
import { signToken } from "../src/auth.ts";
import { loadConfig } from "../src/config.ts";

const SECRET = "w".repeat(40);
type Log = { level: string; message: string; fields: Record<string, unknown> };

// Fake provider that records every connection (a connection = one TCP + upgrade handshake) and what it received.
const conns: Array<{ socket: ProviderSocket; messages: string[]; open: boolean }> = [];
const provider = new WebSocketServer({ port: 0, host: "127.0.0.1" });
provider.on("connection", (socket) => {
  const conn = { socket, messages: [] as string[], open: true };
  conns.push(conn);
  socket.on("close", () => (conn.open = false));
  socket.send(JSON.stringify({ type: "session.created" }));
  socket.on("message", (data) => {
    const m = JSON.parse(String(data)) as { type: string; session?: unknown };
    conn.messages.push(m.type);
    if (m.type === "session.update") socket.send(JSON.stringify({ type: "session.updated", session: m.session }));
  });
});
const openConns = () => conns.filter((c) => c.open).length;

const fakeFetch: typeof fetch = async (input) => {
  const data = String(input).includes("asr.test") ? [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] : [];
  return new Response(JSON.stringify({ data }), { headers: { "Content-Type": "application/json" } });
};

beforeAll(() => new Promise<void>((resolve) => (provider.address() ? resolve() : provider.once("listening", () => resolve()))));
afterAll(() => new Promise<void>((resolve) => provider.close(() => resolve())));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function until(check: () => boolean, timeout = 3000) {
  const end = Date.now() + timeout;
  while (!check()) {
    if (Date.now() > end) throw new Error("condition not met in time");
    await sleep(10);
  }
}

async function start(env: Record<string, string>, asrWs = `ws://127.0.0.1:${(provider.address() as AddressInfo).port}`) {
  const logs: Log[] = [];
  const app = createApp(
    loadConfig({ OLLALINK_API_KEY: "pool-key", GATEWAY_TOKEN_SECRET: SECRET, OLLALINK_AI_URL: "http://ai.test", OLLALINK_TTS_URL: "http://tts.test", OLLALINK_ASR_HTTP_URL: "http://asr.test", OLLALINK_ASR_WS_URL: asrWs, ALLOW_INSECURE_UPSTREAM: "true", ...env }),
    { fetchImpl: fakeFetch, log: (level, message, fields = {}) => logs.push({ level, message, fields }) },
  );
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  return { app, logs, url: `ws://127.0.0.1:${(app.server.address() as AddressInfo).port}/v1/asr/realtime` };
}

function connect(url: string) {
  const ws = new WebSocket(url, ["verba.v1", `bearer.${signToken({ sub: crypto.randomUUID(), plt: "web" }, Buffer.from(SECRET), 900).token}`]);
  const messages: Array<Record<string, unknown>> = [];
  const closed = new Promise<{ code: number }>((resolve) => (ws.onclose = (e) => resolve({ code: e.code })));
  ws.onmessage = (e) => messages.push(JSON.parse(String(e.data)) as Record<string, unknown>);
  const opened = new Promise<void>((resolve) => (ws.onopen = () => resolve()));
  const ready = async () => {
    await until(() => messages.some((m) => m.type === "ready"));
    return messages.find((m) => m.type === "ready")!;
  };
  const end = async () => {
    ws.close(1000);
    await closed;
  };
  return { ws, messages, closed, opened, ready, end };
}

const sessionEnds = (logs: Log[]) => logs.filter((l) => l.message === "asr session end").map((l) => l.fields);

describe("ASR warm pool", () => {
  it("serves a session from a pooled socket without a new handshake, applies the language before audio, then refills", async () => {
    const { app, logs, url } = await start({});
    try {
      const base = conns.length;
      const first = connect(url);
      await first.ready();
      await until(() => conns.length === base + 2); // the session's own socket + the pool starting to fill
      await sleep(50); // session.created reaches the pool
      await first.end();

      const before = conns.length;
      const second = connect(`${url}?language=en`);
      await second.opened;
      second.ws.send(new Uint8Array(3200)); // audio before ready waits for the language
      expect(await second.ready()).toMatchObject({ language: "en-US" });
      const used = conns.findIndex((c) => c.messages.includes("session.update") && c.messages.includes("input_audio_buffer.append"));
      expect(used).toBeGreaterThanOrEqual(base);
      expect(used).toBeLessThan(before); // the socket existed before this client connected: no handshake on its path
      expect(conns[used].messages).toEqual(["session.update", "input_audio_buffer.append"]);
      await until(() => conns.length === before + 1); // refilled after use
      await second.end();
      await until(() => !conns[used].open); // a taken socket is closed with its session, never pooled again
      await until(() => sessionEnds(logs).length === 2);
      expect(sessionEnds(logs).map((f) => f.warm)).toEqual([false, true]);
    } finally {
      await app.close();
    }
  });

  it("replaces a pooled socket that the provider closes", async () => {
    const { app, logs, url } = await start({});
    try {
      const c = connect(url);
      await c.ready();
      await c.end();
      await until(() => openConns() === 1);
      const pooled = conns.findLast((x) => x.open)!;
      const before = conns.length;
      pooled.socket.close(1001);
      await until(() => conns.length === before + 1); // after the first backoff step (1 s)
      expect(logs.filter((l) => l.message === "asr warm pool refill failed").map((l) => l.fields.reason)).toEqual(["closed_while_pooled"]);
    } finally {
      await app.close();
    }
  });

  it("learns a shorter provider idle limit instead of backing off", async () => {
    const { app, logs, url } = await start({});
    try {
      const c = connect(url);
      await c.ready();
      await c.end();
      await until(() => openConns() === 1);
      const pooled = conns.findLast((x) => x.open)!;
      await sleep(10_500); // older than the 5 s floor plus the 5 s margin
      const before = conns.length;
      pooled.socket.close(1000); // the provider ends an idle session
      await until(() => conns.length === before + 1, 500); // replaced at once, no backoff step
      expect(logs.some((l) => l.message === "asr warm pool refill failed")).toBe(false);
      expect(logs.find((l) => l.message === "asr warm pool idle age lowered")?.fields.idle_ms).toBeGreaterThanOrEqual(5000);
    } finally {
      await app.close();
    }
  }, 20_000);

  it("retires a pooled socket at its max idle age and opens a fresh one", async () => {
    const { app, logs, url } = await start({ ASR_WARM_POOL_MAX_IDLE_SECONDS: "1" });
    try {
      const c = connect(url);
      await c.ready();
      await c.end();
      await until(() => openConns() === 1);
      const pooled = conns.findLast((x) => x.open)!;
      const before = conns.length;
      await until(() => conns.length === before + 1 && !pooled.open, 2500);
      expect(logs.some((l) => l.level === "warn")).toBe(false);
    } finally {
      await app.close();
    }
  });

  it("backs off exponentially when the provider refuses, with one warning per step", async () => {
    let attempts = 0;
    const refusing = createServer();
    refusing.on("upgrade", (_req, socket) => {
      attempts += 1;
      socket.end("HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n");
    });
    await new Promise<void>((resolve) => refusing.listen(0, "127.0.0.1", resolve));
    const { app, logs, url } = await start({}, `ws://127.0.0.1:${(refusing.address() as AddressInfo).port}`);
    try {
      const c = connect(url);
      expect((await c.closed).code).toBe(1011); // fallback: the session's fresh connection fails exactly as before
      expect(c.messages.find((m) => m.type === "error")).toMatchObject({ code: "upstream_unavailable" });
      await sleep(2500);
      // The session's own attempt, the pool's first, and one retry after 1 s; the next waits 2 s more.
      expect(attempts).toBe(3);
      expect(logs.filter((l) => l.message === "asr warm pool refill failed").map((l) => l.fields.retry_ms)).toEqual([1000, 2000]);
    } finally {
      await app.close();
      await new Promise<void>((resolve) => refusing.close(() => resolve()));
    }
  });

  it("keeps active plus pooled sockets within MAX_ASR_SESSIONS", async () => {
    const { app, logs, url } = await start({ MAX_ASR_SESSIONS: "2", ASR_WARM_POOL: "2" });
    let peak = 0;
    const sample = setInterval(() => (peak = Math.max(peak, openConns())), 2);
    try {
      const a = connect(url);
      await a.ready();
      await sleep(150);
      expect(openConns()).toBe(2); // 1 active + 1 pooled (not 2 pooled: the cap is 2)
      const b = connect(url);
      await b.ready();
      await sleep(150);
      expect(openConns()).toBe(2); // b took the pooled socket; no refill at the cap
      const c = connect(url);
      expect((await c.closed).code).toBe(1013);
      expect(peak).toBe(2);
      clearInterval(sample);
      await b.end();
      await until(() => openConns() === 2 && conns.at(-1)!.open); // the freed place goes back to the pool
      await a.end();
      await until(() => sessionEnds(logs).length === 2);
      expect(sessionEnds(logs).map((f) => f.warm)).toEqual([true, false]); // b, then a
    } finally {
      clearInterval(sample);
      await app.close();
    }
  });

  it("with ASR_WARM_POOL=0 opens one provider socket per session and nothing between sessions", async () => {
    const { app, logs, url } = await start({ ASR_WARM_POOL: "0" });
    try {
      // An earlier test's pool may still be completing a handshake under load: count from a quiet provider.
      for (let last = -1; last !== conns.length; ) {
        last = conns.length;
        await sleep(400);
      }
      const base = conns.length;
      const a = connect(url);
      await a.ready();
      await a.end();
      await sleep(300);
      expect(conns.length).toBe(base + 1);
      const b = connect(url);
      await b.ready();
      expect(conns.length).toBe(base + 2);
      await b.end();
      await until(() => sessionEnds(logs).length === 2);
      expect(sessionEnds(logs).every((f) => f.warm === false)).toBe(true);
    } finally {
      await app.close();
    }
  });

  it("closes pooled sockets on shutdown", async () => {
    const { app, url } = await start({ ASR_WARM_POOL: "2" });
    const c = connect(url);
    await c.ready();
    await c.end();
    await until(() => openConns() === 2);
    await app.close();
    await until(() => openConns() === 0);
  });
});
