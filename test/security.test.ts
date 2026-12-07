import type { IncomingMessage } from "node:http";
import { type AddressInfo, connect as tcpConnect } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { WebSocket as WsClient } from "ws";
import { createApp } from "../src/app.ts";
import { loadConfig } from "../src/config.ts";
import { addressKey, clientIp } from "../src/http.ts";
import { Budget, KeyedBudget } from "../src/rateLimit.ts";

// Regression tests for the 2026-12-07 security review (findings GW-01..GW-11 in the coordination ledger).
const KEY = "sec-partner-key-do-not-leak";
const SECRET = "u".repeat(40);
const BASE_ENV = {
  OLLALINK_API_KEY: KEY,
  GATEWAY_TOKEN_SECRET: SECRET,
  OLLALINK_AI_URL: "http://ai.test",
  OLLALINK_TTS_URL: "http://tts.test",
  OLLALINK_ASR_HTTP_URL: "http://asr.test",
  ALLOW_INSECURE_UPSTREAM: "true",
};

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const calls: RequestInit[] = [];
let translateFails = false;
let streamFails = false;

const fakeFetch: typeof fetch = async (input, init = {}) => {
  const url = String(input);
  calls.push(init);
  if (url === "http://ai.test/v1/languages") return json({ data: [{ code: "en", name: "English" }, { code: "es", name: "Spanish" }] });
  if (url === "http://asr.test/v1/languages") return json({ data: [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] });
  if (url === "http://tts.test/v1/languages") return json({ data: [{ code: "es", name: "Spanish", default_voice: "noa", voices: ["noa"] }] });
  if (url === "http://ai.test/v1/translate") {
    if (streamFails)
      return new Response(
        [
          'data: {"delta": "Ho", "debug": "shard 1"}',
          ": comment from shard 2",
          'data: {"type": "error", "message": "shard 3"}',
          'event: Error \ndata: {"message": "shard 4"}',
          "data: plain text from shard 5",
          'data: {"detail":\ndata: {"error": "shard 6"}}',
          'data: {"done": true, "translation": "Hola", "source": null, "target": "es", "numbers_verified": true, "characters": 2, "node": "shard 7"}',
          "",
        ].join("\n\n"),
        {
        headers: { "Content-Type": "text/event-stream" },
      });
    if (translateFails) return json({ error: { code: "invalid", message: "internal detail: shard 7 at 10.0.0.5" } }, 422);
    return json({ translation: "ok", source: null, target: "es", numbers_verified: true, characters: 2 });
  }
  if (url === "http://tts.test/v1/audio/speech") return new Response(new Uint8Array([1]), { headers: { "Content-Type": "audio/mpeg" } });
  return json({}, 404);
};

const logs: Array<{ level: string; message: string; fields: Record<string, unknown> }> = [];
const app = createApp(loadConfig({ ...BASE_ENV, TRANSLATE_CHARS_PER_HOUR: "20", TTS_PER_IP_PER_MINUTE: "2" }), {
  fetchImpl: fakeFetch,
  log: (level, message, fields = {}) => logs.push({ level, message, fields }),
});
let base = "";
let port = 0;

async function session(): Promise<string> {
  const res = await fetch(`${base}/v1/session`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "web" }),
  });
  return ((await res.json()) as { token: string }).token;
}

const post = (path: string, token: string, body: unknown) =>
  fetch(`${base}${path}`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify(body) });

/** Sends raw bytes over TCP and returns whatever the server answers before closing (or 1 s). */
function raw(request: string): Promise<string> {
  return new Promise((resolve) => {
    const socket = tcpConnect(port, "127.0.0.1", () => socket.write(request));
    let data = "";
    socket.on("data", (chunk) => (data += chunk.toString()));
    socket.on("close", () => resolve(data));
    socket.on("error", () => resolve(data));
    setTimeout(() => socket.destroy(), 1000);
  });
}

beforeAll(async () => {
  await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
  port = (app.server.address() as AddressInfo).port;
  base = `http://127.0.0.1:${port}`;
});
afterAll(() => app.close());

describe("gateway security hardening", () => {
  it("answers a malformed WebSocket upgrade with 400 and keeps serving (GW-01)", async () => {
    const answer = await raw(
      "GET // HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    );
    expect(answer).toMatch(/^HTTP\/1\.1 400/);
    expect((await fetch(`${base}/healthz`)).status).toBe(200);
  });

  it("answers a malformed HTTP request target with 400, not 500", async () => {
    expect(await raw("GET // HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")).toMatch(/^HTTP\/1\.1 400/);
  });

  it("survives an oversized WebSocket frame from an unauthenticated client (GW-11)", async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/asr/realtime`, ["verba.v1"]);
    await new Promise<void>((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = () => reject(new Error("socket error"));
    });
    const closed = new Promise<number>((resolve) => (ws.onclose = (e) => resolve(e.code)));
    ws.send(new Uint8Array(70 * 1024));
    expect(await closed).toBe(1009);
    expect((await fetch(`${base}/healthz`)).status).toBe(200);
  });

  it("rejects a JSON null text frame without crashing (SEC-GW-002)", async () => {
    const ws = new WebSocket(`ws://127.0.0.1:${port}/v1/asr/realtime`, ["verba.v1"]);
    const messages: Array<{ code?: string }> = [];
    ws.onmessage = (e) => messages.push(JSON.parse(String(e.data)) as { code?: string });
    await new Promise<void>((resolve, reject) => {
      ws.onopen = () => resolve();
      ws.onerror = () => reject(new Error("socket error"));
    });
    ws.send("null");
    ws.send("[]");
    await new Promise((r) => setTimeout(r, 100));
    expect(messages.map((m) => m.code)).toEqual(["bad_request", "bad_request"]);
    expect((await fetch(`${base}/healthz`)).status).toBe(200);
    ws.close(1000);
  });

  it("accepts the gateway's own origin (React Native) and refuses other sites' origins", async () => {
    const open = (origin: string) =>
      new Promise<number | "open">((resolve) => {
        const ws = new WsClient(`ws://127.0.0.1:${port}/v1/asr/realtime`, ["verba.v1"], { origin });
        ws.on("open", () => {
          ws.close();
          resolve("open");
        });
        ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
        ws.on("error", () => undefined);
      });
    expect(await open(`http://127.0.0.1:${port}`)).toBe("open");
    expect(await open("https://evil.example")).toBe(403);
  });

  it("does not let a DNS-rebinding page pass as the gateway's own origin (SEC-GW-019)", async () => {
    const status = await new Promise<number | "open">((resolve) => {
      const host = `rebind.evil.example:${port}`;
      const ws = new WsClient(`ws://127.0.0.1:${port}/v1/asr/realtime`, ["verba.v1"], { origin: `http://${host}`, headers: { Host: host } });
      ws.on("open", () => {
        ws.close();
        resolve("open");
      });
      ws.on("unexpected-response", (_req, res) => resolve(res.statusCode ?? 0));
      ws.on("error", () => undefined);
    });
    expect(status).toBe(403);
  });

  // Extra fields, comments, typed errors, odd event names, plain text and multi-line JSON from the provider never reach
  // the client: only rebuilt delta/done events and the gateway's own error event do.
  it("forwards only contract fields from a provider stream and replaces its errors (SEC-GW-011, SEC-GW-022)", async () => {
    streamFails = true;
    const res = await fetch(`${base}/v1/translate`, {
      method: "POST",
      headers: { "Content-Type": "application/json", Accept: "text/event-stream", Authorization: `Bearer ${await session()}` },
      body: JSON.stringify({ text: "Hi", target: "es" }),
    });
    streamFails = false;
    const body = await res.text();
    expect(body).toContain('data: {"delta":"Ho"}');
    expect(body).toContain('"done":true,"translation":"Hola"');
    expect(body).toContain("upstream_unavailable");
    expect(body).not.toContain("shard");
  });

  it("does not pass provider error details to clients and never follows upstream redirects (GW-07, GW-08)", async () => {
    translateFails = true;
    const res = await post("/v1/translate", await session(), { text: "Hi", target: "es" });
    translateFails = false;
    const body = await res.text();
    expect(res.status).toBe(400);
    expect(body).not.toContain("shard");
    expect(body).not.toContain("10.0.0.5");
    expect(calls.at(-1)?.redirect).toBe("error");
  });

  it("stops calling the provider once the hourly translation budget is spent (GW-02)", async () => {
    const token = await session();
    // 2 characters were spent by the previous test; the budget is 20.
    expect((await post("/v1/translate", token, { text: "a".repeat(10), target: "es" })).status).toBe(200);
    const before = calls.length;
    const res = await post("/v1/translate", token, { text: "a".repeat(10), target: "es" });
    expect(res.status).toBe(503);
    expect(res.headers.get("retry-after")).toBeTruthy();
    expect(((await res.json()) as { error: { code: string } }).error.code).toBe("busy");
    expect(calls.length).toBe(before);
    expect(logs.some((l) => l.message === "budget exhausted" && l.fields.budget === "translate")).toBe(true);
  });

  it("limits text-to-speech per IP even when every request uses a new client_id (GW-02)", async () => {
    const statuses: number[] = [];
    for (let i = 0; i < 3; i++) statuses.push((await post("/v1/tts", await session(), { text: "Hola", language: "es" })).status);
    expect(statuses).toEqual([200, 200, 429]);
  });

  it("logs rejected requests with a keyed IP fingerprint, never the raw address (GW-09)", async () => {
    await post("/v1/translate", "not-a-token", { text: "Hi", target: "es" });
    const entry = logs.findLast((l) => l.message === "request" && l.fields.status === 401);
    expect(entry?.level).toBe("warn");
    expect(entry?.fields.ip).toMatch(/^[0-9a-f]{12}$/);
    expect(JSON.stringify(logs)).not.toContain("127.0.0.1");
    expect(JSON.stringify(logs)).not.toContain(KEY);
  });
});

describe("client address behind proxies (GW-03)", () => {
  const req = (forwarded: string | undefined) =>
    ({ headers: forwarded ? { "x-forwarded-for": forwarded } : {}, socket: { remoteAddress: "10.0.0.2" } }) as unknown as IncomingMessage;

  it("ignores X-Forwarded-For unless proxies are trusted", () => {
    expect(clientIp(req("6.6.6.6"), 0)).toBe("10.0.0.2");
  });

  it("takes the address added by the trusted proxy, not the spoofable left end", () => {
    expect(clientIp(req("6.6.6.6, 203.0.113.9"), 1)).toBe("203.0.113.9");
    expect(clientIp(req("6.6.6.6, 203.0.113.9"), 2)).toBe("6.6.6.6");
  });

  it("falls back to the socket address when the chain is shorter than the trusted hops", () => {
    expect(clientIp(req("203.0.113.9"), 2)).toBe("10.0.0.2");
  });

  it("ignores a forwarded entry that is not an IP address (SEC-GW-021)", () => {
    expect(clientIp(req("6.6.6.6, not-an-ip"), 1)).toBe("10.0.0.2");
  });

  it("strips a port the proxy recorded with the address (SEC-GW-023)", () => {
    expect(clientIp(req("6.6.6.6, 203.0.113.9:5678"), 1)).toBe("203.0.113.9");
    expect(clientIp(req("[2001:db8:1:2::1]:443"), 1)).toBe("2001:db8:1:2::/64");
  });

  it("keys IPv6 clients by /64 so rotating inside it does not multiply limits (SEC-GW-020)", () => {
    expect(addressKey("2001:db8:1:2:aaaa::1")).toBe(addressKey("2001:db8:1:2:bbbb:cccc:dddd:2"));
    expect(addressKey("2001:db8:1:2:aaaa::1")).not.toBe(addressKey("2001:db8:1:3::1"));
    expect(addressKey("2001:db8::1")).toBe("2001:db8:0:0::/64");
    expect(addressKey("::ffff:203.0.113.9")).toBe("203.0.113.9");
    expect(addressKey("::ffff:cb00:7109")).toBe("203.0.113.9");
    expect(addressKey("203.0.113.9")).toBe("203.0.113.9");
  });
});

describe("configuration", () => {
  const minimal = { OLLALINK_API_KEY: KEY, GATEWAY_TOKEN_SECRET: SECRET };

  it("requires https/wss upstreams unless insecure ones are explicitly allowed (GW-07)", () => {
    expect(() => loadConfig(minimal)).not.toThrow();
    expect(() => loadConfig({ ...minimal, OLLALINK_AI_URL: "http://ai.example" })).toThrow(/https/);
    expect(() => loadConfig({ ...minimal, OLLALINK_ASR_WS_URL: "ws://asr.example" })).toThrow(/wss/);
    expect(() => loadConfig({ ...minimal, OLLALINK_AI_URL: "http://ai.example", ALLOW_INSECURE_UPSTREAM: "true" })).not.toThrow();
  });

  it("keeps TRUST_PROXY=true working as one trusted hop", () => {
    expect(loadConfig({ ...minimal, TRUST_PROXY: "true" }).trustProxyHops).toBe(1);
    expect(loadConfig({ ...minimal, TRUST_PROXY_HOPS: "2" }).trustProxyHops).toBe(2);
    expect(loadConfig(minimal).trustProxyHops).toBe(0);
  });
});

describe("KeyedBudget", () => {
  it("keeps a separate allowance per key and forgets keys whose window ended", () => {
    const perIp = new KeyedBudget(10, 60_000);
    expect(perIp.spend("a", 10, 0)).toBe(0);
    expect(perIp.spend("a", 1, 0)).toBe(60);
    expect(perIp.spend("b", 10, 0)).toBe(0);
    perIp.sweep(60_000);
    expect(perIp.spend("a", 10, 60_000)).toBe(0);
  });
});

describe("Budget", () => {
  it("allows spending up to the limit per window, then reports the seconds until it resets", () => {
    const budget = new Budget(10, 60_000, 0);
    expect(budget.spend(6, 0)).toBe(0);
    expect(budget.spend(5, 1_000)).toBe(59);
    expect(budget.spend(4, 1_000)).toBe(0);
    expect(budget.spend(10, 60_000)).toBe(0);
  });
});
