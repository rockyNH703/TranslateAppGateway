import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import { type RawData, type WebSocket as ClientSocket, WebSocketServer } from "ws";
import { ASR_CLOSE, ASR_LIMITS, type AsrServerMessage } from "../contract/api.ts";
import { type TokenClaims, verifyToken } from "./auth.ts";
import type { Catalog } from "./catalog.ts";
import type { Config } from "./config.ts";
import type { RateLimiter } from "./rateLimit.ts";
import type { Logger } from "./upstream.ts";

export type OpenUpstream = (url: string, key: string) => WebSocket;

interface Deps {
  config: Config;
  catalog: Catalog;
  connectsPerClient: RateLimiter;
  log: Logger;
  openUpstream?: OpenUpstream;
}

const PATH = "/v1/asr/realtime";
const MAX_PENDING_FRAMES = 30; // ~3 s of audio while the provider connects
const MAX_UPSTREAM_BUFFER = 512 * 1024; // drop audio rather than fall behind real time

const defaultOpenUpstream: OpenUpstream = (url, key) =>
  new WebSocket(url, { headers: { "X-NH-GPU-Key": key } } as unknown as string[]);

function reject(socket: Duplex, status: number, reason: string): void {
  socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  socket.destroy();
}

/** Realtime speech-to-text: authenticates the client, then relays PCM16 audio to OllaLink and normalised events back. */
export function createAsrRelay({ config, catalog, connectsPerClient, log, openUpstream = defaultOpenUpstream }: Deps) {
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: 64 * 1024,
    handleProtocols: (protocols) => (protocols.has("verba.v1") ? "verba.v1" : false),
  });
  const perClient = new Map<string, number>();
  let active = 0;

  async function resolveLocale(language: string | null): Promise<string | null> {
    if (!language) return null;
    const info = await catalog.language(language);
    if (!info?.asr) return null;
    // Any code or locale of a supported language (es, es-MX, es-ES) maps to the provider's locale for it.
    return info.asr.locale;
  }

  function run(client: ClientSocket, preAuth: TokenClaims | null, requestedLanguage: string | null): void {
    const send = (message: AsrServerMessage) => {
      if (client.readyState === client.OPEN) client.send(JSON.stringify(message));
    };
    const fail = (code: number, message: AsrServerMessage | null, reason: string) => {
      if (message) send(message);
      if (client.readyState === client.OPEN) client.close(code, reason);
    };

    let claims: TokenClaims | null = null;
    let upstream: WebSocket | null = null;
    let upstreamReady = false;
    let readySent = false;
    let wantedLocale: string | null = null;
    let partial = "";
    let utterance = 1;
    let dropped = 0;
    let lastAudioAt = Date.now();
    const startedAt = Date.now();
    const pending: string[] = [];
    let counted = false;

    const authTimer = setTimeout(() => {
      if (!claims) fail(ASR_CLOSE.policy, { type: "error", code: "unauthorized", message: "Authenticate within 5 seconds." }, "auth_required");
    }, config.limits.asrAuthTimeoutMs);

    const watchdog = setInterval(() => {
      const now = Date.now();
      if (claims && now - lastAudioAt > config.limits.asrIdleSeconds * 1000) {
        fail(ASR_CLOSE.normal, { type: "error", code: "idle_timeout", message: "No audio for a while; the session was closed." }, "idle");
      } else if (now - startedAt > config.limits.asrMaxSeconds * 1000) {
        fail(ASR_CLOSE.normal, { type: "error", code: "max_duration", message: "Maximum session length reached." }, "max_duration");
      }
    }, 1000);

    const sendReady = () => {
      if (readySent) return;
      readySent = true;
      send({ type: "ready", sample_rate: 16000, format: "pcm16", language: wantedLocale });
    };

    const upstreamSend = (payload: object) => {
      if (upstream && upstreamReady && upstream.readyState === WebSocket.OPEN) upstream.send(JSON.stringify(payload));
    };

    const forwardAudio = (base64: string) => {
      if (!claims) return;
      lastAudioAt = Date.now();
      if (!upstreamReady) {
        if (pending.length >= MAX_PENDING_FRAMES) pending.shift();
        pending.push(base64);
        return;
      }
      if (upstream && upstream.bufferedAmount > MAX_UPSTREAM_BUFFER) {
        dropped += 1;
        return;
      }
      upstreamSend({ type: "input_audio_buffer.append", audio: base64 });
    };

    const setLanguage = async (language: string | null) => {
      const locale = await resolveLocale(language);
      if (language && !locale) {
        send({ type: "error", code: "unsupported_language", message: "Speech recognition does not support this language; using auto-detect." });
        return;
      }
      wantedLocale = locale;
      if (locale && upstreamReady) upstreamSend({ type: "session.update", session: { language: locale } });
    };

    const openProvider = () => {
      upstream = openUpstream(config.upstream.asrWs, config.ollalinkKey);
      upstream.onmessage = (event) => {
        let message: Record<string, unknown>;
        try {
          message = JSON.parse(String(event.data)) as Record<string, unknown>;
        } catch {
          return;
        }
        switch (message.type) {
          case "session.created":
            upstreamReady = true;
            if (wantedLocale) upstreamSend({ type: "session.update", session: { language: wantedLocale } });
            else sendReady();
            for (const frame of pending.splice(0)) upstreamSend({ type: "input_audio_buffer.append", audio: frame });
            break;
          case "session.updated":
            sendReady();
            break;
          case "conversation.item.input_audio_transcription.delta":
            if (typeof message.delta === "string" && message.delta) {
              partial += message.delta;
              send({ type: "partial", utterance_id: utterance, text: partial.trim() });
            }
            break;
          case "conversation.item.input_audio_transcription.completed": {
            const final = typeof message.transcript === "string" ? message.transcript.trim() : "";
            if (final) {
              send({ type: "final", utterance_id: utterance, text: final });
              utterance += 1;
            }
            partial = "";
            break;
          }
          case "input_audio_buffer.committed":
            send({ type: "committed" });
            break;
          case "error":
            log("warn", "asr provider error event");
            send({ type: "error", code: "upstream_unavailable", message: "The speech service reported an error." });
            break;
        }
      };
      upstream.onclose = (event) => {
        upstreamReady = false;
        if (client.readyState !== client.OPEN) return;
        if (event.code === 1013) fail(ASR_CLOSE.busy, { type: "error", code: "busy", message: "Speech recognition is at capacity. Try again shortly." }, "busy");
        else fail(ASR_CLOSE.upstream, { type: "error", code: "upstream_unavailable", message: "The speech service disconnected." }, "upstream_closed");
      };
    };

    const authorise = (token: TokenClaims) => {
      clearTimeout(authTimer);
      const wait = connectsPerClient.take(token.sub);
      if (wait > 0) return fail(ASR_CLOSE.policy, { type: "error", code: "rate_limited", message: `Too many sessions. Retry in ${wait} s.` }, "rate_limited");
      if ((perClient.get(token.sub) ?? 0) >= ASR_LIMITS.sessionsPerClient) {
        return fail(ASR_CLOSE.policy, { type: "error", code: "rate_limited", message: "Only one live session per device." }, "session_limit");
      }
      if (active >= config.limits.maxAsrSessions) {
        return fail(ASR_CLOSE.busy, { type: "error", code: "busy", message: "Speech recognition is at capacity. Try again shortly." }, "busy");
      }
      claims = token;
      counted = true;
      active += 1;
      perClient.set(token.sub, (perClient.get(token.sub) ?? 0) + 1);
      lastAudioAt = Date.now();
      log("info", "asr session start", { platform: token.plt, active });
      void setLanguage(requestedLanguage).then(openProvider, () => openProvider());
    };

    client.on("message", (data: RawData, isBinary: boolean) => {
      if (isBinary) {
        const buffer = Buffer.isBuffer(data) ? data : Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data);
        if (buffer.length === 0 || buffer.length > ASR_LIMITS.maxFrameBytes || buffer.length % 2 !== 0) {
          send({ type: "error", code: "bad_request", message: "Audio frames must be PCM16 (even length, at most 32000 bytes)." });
          return;
        }
        forwardAudio(buffer.toString("base64"));
        return;
      }
      let message: { type?: unknown; token?: unknown; audio?: unknown; language?: unknown };
      try {
        message = JSON.parse(data.toString()) as typeof message;
      } catch {
        send({ type: "error", code: "bad_request", message: "Messages must be JSON or binary audio." });
        return;
      }
      switch (message.type) {
        case "auth":
          if (claims) return;
          try {
            authorise(verifyToken(String(message.token ?? ""), config.tokenSecret));
          } catch {
            fail(ASR_CLOSE.policy, { type: "error", code: "unauthorized", message: "Invalid or expired session token." }, "unauthorized");
          }
          return;
        case "audio":
          if (typeof message.audio === "string" && message.audio.length <= Math.ceil(ASR_LIMITS.maxFrameBytes / 3) * 4) forwardAudio(message.audio);
          else send({ type: "error", code: "bad_request", message: "`audio` must be base64 PCM16, at most 32000 bytes." });
          return;
        case "commit":
          upstreamSend({ type: "input_audio_buffer.commit" });
          return;
        case "language":
          void setLanguage(typeof message.language === "string" ? message.language : null);
          return;
        default:
          send({ type: "error", code: "bad_request", message: "Unknown message type." });
      }
    });

    client.on("close", () => {
      clearTimeout(authTimer);
      clearInterval(watchdog);
      if (upstream && upstream.readyState <= WebSocket.OPEN) upstream.close(1000);
      if (counted && claims) {
        active -= 1;
        const left = (perClient.get(claims.sub) ?? 1) - 1;
        if (left > 0) perClient.set(claims.sub, left);
        else perClient.delete(claims.sub);
        log("info", "asr session end", { seconds: Math.round((Date.now() - startedAt) / 1000), dropped, active });
      }
    });

    if (preAuth) authorise(preAuth);
  }

  return {
    /** Handles the HTTP upgrade for the ASR route. Returns false for other paths. */
    upgrade(req: IncomingMessage, socket: Duplex, head: Buffer): boolean {
      const url = new URL(req.url ?? "/", "http://gateway.local");
      if (url.pathname !== PATH) return false;
      const origin = req.headers.origin;
      if (origin && !config.allowedOrigins.has(origin) && !origin.startsWith("file://")) {
        reject(socket, 403, "Forbidden");
        return true;
      }
      const offered = String(req.headers["sec-websocket-protocol"] ?? "").split(",").map((p) => p.trim());
      const bearer = offered.find((p) => p.startsWith("bearer."))?.slice("bearer.".length) ?? null;
      let claims: TokenClaims | null = null;
      if (bearer) {
        try {
          claims = verifyToken(bearer, config.tokenSecret);
        } catch {
          reject(socket, 401, "Unauthorized");
          return true;
        }
      }
      const language = url.searchParams.get("language");
      wss.handleUpgrade(req, socket, head, (client) => run(client, claims, language));
      return true;
    },
    close(): void {
      for (const client of wss.clients) client.close(ASR_CLOSE.normal, "shutdown");
      wss.close();
    },
    get activeSessions(): number {
      return active;
    },
  };
}
