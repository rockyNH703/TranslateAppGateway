/**
 * Load test and capacity check: no network, no real provider, no dependencies beyond the gateway's own.
 *   npm run loadtest                     (DURATION_S=10 by default; e.g. DURATION_S=5 npm run loadtest)
 * Three processes, so the numbers are the gateway's alone:
 *   - mock provider: translate answers in a fixed 400 ms, TTS sends 30 KB after 600 ms, ASR is ready at once and answers
 *     each audio frame with a transcription delta;
 *   - the real gateway (src/server.ts) with in-memory budgets and limits raised so they never bind;
 *   - this process: virtual users (session, then translate in a loop), TTS users and real-time-paced ASR sockets.
 * Reports throughput, gateway overhead (client latency minus the mock's fixed delay, and the gateway's own
 * Server-Timing gw - provider), error and 429 counts, gateway RSS and CPU. Prints no secrets (the key is a dummy).
 * Accounts mode (legacy sessions off): CONTRACT_TOKEN=<account JWT> plus the gateway's AUTH_JWKS_URL, AUTH_ISSUER,
 * AUTH_AUDIENCE and DATABASE_URL (session checks read gw.active_sessions). Every virtual user shares that token instead
 * of calling POST /v1/session; ASR then runs one socket only (one live speech session per user). The token lives
 * 5 minutes, so keep DURATION_S small. The token is never printed.
 */
import { fork, type ChildProcess } from "node:child_process";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { WebSocket as WsClient, WebSocketServer } from "ws";

const TRANSLATE_DELAY_MS = 400;
const TTS_DELAY_MS = 600;
const TTS_BYTES = 30 * 1024;
const DURATION_MS = Number(process.env.DURATION_S ?? 10) * 1000;
const FRAME_BYTES = 3200; // 100 ms of 16 kHz PCM16
const role = process.argv[2];
const SHARED_TOKEN = process.env.CONTRACT_TOKEN?.trim() || null;

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

// ---------------------------------------------------------------- mock provider (child process)
async function mockProvider(): Promise<void> {
  const json = (res: import("node:http").ServerResponse, body: unknown) => {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(body));
  };
  const audio = Buffer.alloc(TTS_BYTES, 1);
  let appends = 0;
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c));
    req.on("end", () => {
      const url = req.url ?? "";
      if (url === "/ai/v1/languages") return json(res, { data: [{ code: "en", name: "English" }, { code: "es", name: "Spanish" }] });
      if (url === "/asr/v1/languages") return json(res, { data: [{ code: "en", name: "English", locale: "en-US", auto_detect: true }] });
      if (url === "/tts/v1/languages") return json(res, { data: [{ code: "es", name: "Spanish", default_voice: "noa", voices: ["noa"] }] });
      if (url === "/tts/voices") return json(res, { voices: [] });
      if (url === "/ai/v1/translate") {
        const body = JSON.parse(Buffer.concat(chunks).toString()) as { text: string; target: string };
        return void setTimeout(() => json(res, { translation: `T:${body.text}`, source: "en", target: body.target, numbers_verified: true, characters: body.text.length }), TRANSLATE_DELAY_MS);
      }
      if (url === "/tts/v1/audio/speech") {
        return void setTimeout(() => {
          res.writeHead(200, { "Content-Type": "audio/mpeg", "Content-Length": String(audio.length) });
          res.end(audio);
        }, TTS_DELAY_MS);
      }
      res.writeHead(404).end();
    });
  });
  const wss = new WebSocketServer({ server, path: "/asr-ws" });
  wss.on("connection", (socket) => {
    socket.send(JSON.stringify({ type: "session.created", session: {} }));
    socket.on("message", (data) => {
      const m = JSON.parse(String(data)) as { type: string; session?: unknown };
      if (m.type === "session.update") socket.send(JSON.stringify({ type: "session.updated", session: m.session }));
      if (m.type === "input_audio_buffer.append") {
        appends += 1;
        socket.send(JSON.stringify({ type: "conversation.item.input_audio_transcription.delta", delta: "x" }));
      }
    });
  });
  server.listen(0, "127.0.0.1", () => process.send?.({ port: (server.address() as AddressInfo).port }));
  process.on("message", () => process.send?.({ appends }));
}

// ---------------------------------------------------------------- gateway (child process)
async function gateway(): Promise<void> {
  process.on("message", () => {
    const { rss, heapUsed } = process.memoryUsage();
    process.send?.({ rss, heap: heapUsed, cpu: process.cpuUsage() });
  });
  await import("../src/server.ts");
}

// ---------------------------------------------------------------- load generator (this process)
const percentile = (values: number[], p: number) => {
  if (values.length === 0) return NaN;
  const sorted = [...values].sort((a, b) => a - b);
  return sorted[Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1)];
};
const fmt = (n: number) => (Number.isNaN(n) ? "-" : n.toFixed(1));

function ask<T>(child: ChildProcess): Promise<T> {
  return new Promise((resolve) => {
    child.once("message", (m) => resolve(m as T));
    child.send("report");
  });
}

async function freePort(): Promise<number> {
  const probe = createServer();
  await new Promise<void>((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address() as AddressInfo;
  await new Promise((resolve) => probe.close(resolve));
  return port;
}

interface Sample {
  ms: number;
  status: number;
  gw: number;
  provider: number;
}

async function main(): Promise<void> {
  const script = process.argv[1];
  const mock = fork(script, ["mock"], { stdio: ["ignore", "ignore", "inherit", "ipc"] });
  const { port: mockPort } = await new Promise<{ port: number }>((resolve) => mock.once("message", (m) => resolve(m as { port: number })));
  const gwPort = await freePort();
  const upstream = `http://127.0.0.1:${mockPort}`;
  const env = {
    ...process.env,
    HOST: "127.0.0.1",
    PORT: String(gwPort),
    OLLALINK_API_KEY: "loadtest-dummy-key",
    GATEWAY_TOKEN_SECRET: crypto.randomUUID() + crypto.randomUUID(),
    // In-memory budgets, except in accounts mode: its session checks need the database with gw.active_sessions.
    ...(SHARED_TOKEN ? {} : { DATABASE_URL: "", DATABASE_URL_FILE: "" }),
    OLLALINK_API_KEY_FILE: "",
    GATEWAY_TOKEN_SECRET_FILE: "",
    ALLOW_INSECURE_UPSTREAM: "true",
    OLLALINK_AI_URL: `${upstream}/ai`,
    OLLALINK_TTS_URL: `${upstream}/tts`,
    OLLALINK_ASR_HTTP_URL: `${upstream}/asr`,
    OLLALINK_ASR_WS_URL: `ws://127.0.0.1:${mockPort}/asr-ws`,
    // Limits high so the test measures capacity, not policy.
    SESSIONS_PER_IP_PER_MINUTE: "10000",
    REQUESTS_PER_IP_PER_MINUTE: "1000000",
    REQUESTS_PER_CLIENT_PER_MINUTE: "100000",
    TTS_PER_IP_PER_MINUTE: "100000",
    TTS_PER_CLIENT_PER_MINUTE: "10000",
    ASR_CONNECTS_PER_IP_PER_MINUTE: "10000",
    ASR_SOCKETS_PER_IP: "1000",
    MAX_ASR_SESSIONS: "48",
    TRANSLATE_CHARS_PER_HOUR: "1000000000",
    TTS_CHARS_PER_HOUR: "1000000000",
    TRANSLATE_CHARS_PER_IP_PER_HOUR: "1000000000",
    TTS_CHARS_PER_IP_PER_HOUR: "1000000000",
    TRANSLATE_CHARS_PER_CLIENT_PER_HOUR: "1000000000",
    TTS_CHARS_PER_CLIENT_PER_HOUR: "1000000000",
  };
  // The gateway's request log goes to /dev/null: still written (real cost), not shown.
  // GATEWAY_HEAP_MB caps the gateway's V8 heap, e.g. 160 to approximate the 256 MB container.
  const heapCap = process.env.GATEWAY_HEAP_MB ? [`--max-old-space-size=${Number(process.env.GATEWAY_HEAP_MB)}`] : [];
  const gw = fork(script, ["gateway"], { env, execArgv: [...process.execArgv, ...heapCap], stdio: ["ignore", "ignore", "inherit", "ipc"] });
  const base = `http://127.0.0.1:${gwPort}`;
  for (let i = 0; i < 100; i++) {
    try {
      if ((await fetch(`${base}/healthz`)).ok) break;
    } catch {
      await sleep(100);
    }
  }
  await sleep(300); // catalog warm-up

  if (SHARED_TOKEN && !(process.env.AUTH_JWKS_URL && (process.env.DATABASE_URL || process.env.DATABASE_URL_FILE))) {
    console.error("warning: CONTRACT_TOKEN needs AUTH_JWKS_URL, AUTH_ISSUER and DATABASE_URL for the gateway; expect 401/503 errors");
  }
  const session = async () => {
    if (SHARED_TOKEN) return SHARED_TOKEN;
    const res = await fetch(`${base}/v1/session`, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ client_id: crypto.randomUUID(), platform: "web" }) });
    if (res.status !== 201) throw new Error(`session ${res.status}`);
    return ((await res.json()) as { token: string }).token;
  };
  const serverTiming = (res: Response) => {
    const m = /gw;dur=([\d.]+), provider;dur=([\d.]+)/.exec(res.headers.get("server-timing") ?? "");
    return m ? { gw: Number(m[1]), provider: Number(m[2]) } : { gw: NaN, provider: NaN };
  };

  const rows: string[] = [];
  const usage = async () => ask<{ rss: number; heap: number; cpu: { user: number; system: number } }>(gw);

  /** Runs `vus` users for DURATION_MS, each calling `request` in a loop; returns one result row. */
  async function scenario(name: string, vus: number, delay: number, request: (token: string, vu: number, i: number) => Promise<Response>) {
    const samples: Sample[] = [];
    const sessionMs: number[] = [];
    let failures = 0;
    let peakRss = 0;
    let peakHeap = 0;
    const startUsage = await usage();
    const started = performance.now();
    const deadline = started + DURATION_MS;
    const sampler = setInterval(() => void usage().then((u) => ((peakRss = Math.max(peakRss, u.rss)), (peakHeap = Math.max(peakHeap, u.heap)))), 250);
    await Promise.all(
      Array.from({ length: vus }, async (_, vu) => {
        const s0 = performance.now();
        let token: string;
        try {
          token = await session();
        } catch {
          failures += 1;
          return;
        }
        sessionMs.push(performance.now() - s0);
        for (let i = 0; performance.now() < deadline; i++) {
          const t0 = performance.now();
          try {
            const res = await request(token, vu, i);
            await res.arrayBuffer();
            samples.push({ ms: performance.now() - t0, status: res.status, ...serverTiming(res) });
          } catch {
            failures += 1;
          }
        }
      }),
    );
    const elapsed = (performance.now() - started) / 1000;
    clearInterval(sampler);
    const endUsage = await usage();
    peakRss = Math.max(peakRss, endUsage.rss);
    const ok = samples.filter((s) => s.status === 200);
    const overhead = ok.map((s) => s.ms - delay);
    // Windows timers fire up to ~15 ms late, so "minus the fixed delay" overstates; "minus the measured provider time" does not.
    const nonProvider = ok.map((s) => s.ms - s.provider).filter((n) => !Number.isNaN(n));
    const internal = ok.map((s) => s.gw - s.provider).filter((n) => !Number.isNaN(n));
    const cpuMs = (endUsage.cpu.user + endUsage.cpu.system - startUsage.cpu.user - startUsage.cpu.system) / 1000;
    rows.push(
      `| ${name} | ${vus} | ${samples.length} | ${(ok.length / elapsed).toFixed(1)} | ${fmt(percentile(overhead, 50))} / ${fmt(percentile(overhead, 95))} / ${fmt(percentile(overhead, 99))} | ` +
        `${fmt(percentile(nonProvider, 50))} / ${fmt(percentile(nonProvider, 95))} / ${fmt(percentile(nonProvider, 99))} | ` +
        `${fmt(percentile(internal, 50))} / ${fmt(percentile(internal, 99))} | ${fmt(percentile(sessionMs, 50))} / ${fmt(percentile(sessionMs, 99))} | ` +
        `${samples.filter((s) => s.status === 429).length} | ${samples.filter((s) => s.status !== 200 && s.status !== 429).length + failures} | ` +
        `${(peakRss / 1048576).toFixed(0)} / ${(peakHeap / 1048576).toFixed(0)} | ${((cpuMs / (elapsed * 1000)) * 100).toFixed(0)}% |`,
    );
    console.error(`done: ${name} x${vus}`);
  }

  const translate = (token: string, text: string) =>
    fetch(`${base}/v1/translate`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify({ text, target: "es" }) });
  const run = crypto.randomUUID().slice(0, 8);

  for (const vus of [1, 10, 50, 100, 200]) {
    await scenario("translate (miss)", vus, TRANSLATE_DELAY_MS, (token, vu, i) => translate(token, `Where is the station, please? ${run} ${vus} ${vu} ${i}`));
  }
  // No cache-hit row since 2026-12-09: the gateway keeps no translation or speech content (owner rule).
  await scenario("tts (miss, 30 KB)", 50, TTS_DELAY_MS, (token, vu, i) =>
    fetch(`${base}/v1/tts`, { method: "POST", headers: { "Content-Type": "application/json", Authorization: `Bearer ${token}` }, body: JSON.stringify({ text: `Hola ${run} ${vu} ${i}`, language: "es" }) }),
  );

  // ---- ASR: real-time-paced PCM over N sockets
  const asrRows: string[] = [];
  for (const sockets of SHARED_TOKEN ? [1] : [1, 20, 40]) {
    const readyMs: number[] = [];
    const relayMs: number[] = [];
    let errors = 0;
    let framesSent = 0;
    let peakRss = 0;
    let peakHeap = 0;
    const before = await ask<{ appends: number }>(mock);
    const startUsage = await usage();
    const started = performance.now();
    const sampler = setInterval(() => void usage().then((u) => ((peakRss = Math.max(peakRss, u.rss)), (peakHeap = Math.max(peakHeap, u.heap)))), 250);
    await Promise.all(
      Array.from({ length: sockets }, async () => {
        const token = await session();
        const t0 = performance.now();
        const ws = new WsClient(`ws://127.0.0.1:${gwPort}/v1/asr/realtime?language=en`, ["verba.v1", `bearer.${token}`]);
        const sentAt: number[] = [];
        let timer: ReturnType<typeof setInterval> | undefined;
        await new Promise<void>((resolve) => {
          ws.on("message", (data) => {
            const m = JSON.parse(String(data)) as { type: string };
            if (m.type === "ready") {
              readyMs.push(performance.now() - t0);
              const frame = Buffer.alloc(FRAME_BYTES);
              timer = setInterval(() => {
                sentAt.push(performance.now());
                framesSent += 1;
                ws.send(frame);
              }, 100);
              setTimeout(() => {
                clearInterval(timer);
                ws.close(1000);
              }, DURATION_MS);
            } else if (m.type === "partial") {
              const t = sentAt.shift();
              if (t !== undefined) relayMs.push(performance.now() - t);
            } else if (m.type === "error") errors += 1;
          });
          ws.on("error", () => (errors += 1));
          ws.on("close", (code) => {
            clearInterval(timer);
            if (code !== 1000 && code !== 1005) errors += 1;
            resolve();
          });
        });
      }),
    );
    const elapsed = (performance.now() - started) / 1000;
    clearInterval(sampler);
    const endUsage = await usage();
    await sleep(200);
    const after = await ask<{ appends: number }>(mock);
    const cpuMs = (endUsage.cpu.user + endUsage.cpu.system - startUsage.cpu.user - startUsage.cpu.system) / 1000;
    asrRows.push(
      `| ${sockets} | ${fmt(percentile(readyMs, 50))} / ${fmt(percentile(readyMs, 99))} | ${fmt(percentile(relayMs, 50))} / ${fmt(percentile(relayMs, 95))} / ${fmt(percentile(relayMs, 99))} | ` +
        `${framesSent} / ${after.appends - before.appends} | ${errors} | ${(Math.max(peakRss, endUsage.rss) / 1048576).toFixed(0)} / ${(peakHeap / 1048576).toFixed(0)} | ${((cpuMs / (elapsed * 1000)) * 100).toFixed(0)}% |`,
    );
    console.error(`done: asr x${sockets}`);
  }

  console.log(`\nGateway load test: ${DURATION_MS / 1000} s per row, Node ${process.version}, ${process.platform}, gateway heap cap ${heapCap[0] ?? "default"}. Overhead = client latency - mock delay (${TRANSLATE_DELAY_MS} ms translate, ${TTS_DELAY_MS} ms TTS).`);
  console.log("| scenario | VUs | requests | ok/s | client - mock delay ms p50 / p95 / p99 | client - provider ms p50 / p95 / p99 | gw - provider ms p50 / p99 | session ms p50 / p99 | 429 | errors | peak RSS / heap MB | gateway CPU (1 core) |");
  console.log("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |");
  for (const row of rows) console.log(row);
  console.log("\n| ASR sockets | ready ms p50 / p99 | frame -> partial ms p50 / p95 / p99 | frames sent / reached provider | errors | peak RSS / heap MB | gateway CPU (1 core) |");
  console.log("| --- | --- | --- | --- | --- | --- | --- |");
  for (const row of asrRows) console.log(row);

  gw.kill();
  mock.kill();
}

if (role === "mock") await mockProvider();
else if (role === "gateway") await gateway();
else await main();
