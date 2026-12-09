import type { IncomingMessage } from "node:http";
import type { Duplex } from "node:stream";
import { type RawData, type WebSocket as ClientSocket, WebSocketServer } from "ws";
import { ASR_CLOSE, ASR_LIMITS, type AsrServerMessage } from "../contract/api.ts";
import { createAsrPool } from "./asrPool.ts";
import type { Authenticate, Principal } from "./auth.ts";
import { errorTag, HttpError } from "./errors.ts";
import type { Catalog } from "./catalog.ts";
import { isIP } from "node:net";
import type { Config } from "./config.ts";
import { clientIp, fingerprint } from "./http.ts";
import type { RateLimiter } from "./rateLimit.ts";
import type { SessionCheck } from "./sessions.ts";
import type { Logger } from "./upstream.ts";

export type OpenUpstream = (url: string, key: string) => WebSocket;

interface Deps {
  config: Config;
  catalog: Catalog;
  connectsPerClient: RateLimiter;
  connectsPerIp: RateLimiter;
  /** Counts a rejected connection for the security-event store. */
  audit?: (reason: string, ipFingerprint: string) => void;
  log: Logger;
  authenticate: Authenticate;
  /** Re-checks an account token's login session while its speech session is open. */
  checkSession: SessionCheck;
  openUpstream?: OpenUpstream;
}

const PATH = "/v1/asr/realtime";
const MAX_PENDING_FRAMES = 30; // ~3 s of audio while the provider connects
const MAX_UPSTREAM_BUFFER = 512 * 1024; // drop audio rather than fall behind real time
// 16 kHz PCM16 is 32,000 B/s: accept up to 1.5x real time with a 5 s burst (the client queues up to 3 s while connecting).
const AUDIO_BYTES_PER_SECOND = 48_000;
const AUDIO_BURST_BYTES = 160_000;
const UPSTREAM_CONNECT_TIMEOUT_MS = 10_000;
// Clients stream the microphone continuously (silence included), ~32,000 B/s. A session that sends less than a quarter
// of that over an idle window is holding a provider place with token frames, not listening: it is closed as idle.
const MIN_AUDIO_BYTES_PER_SECOND = 8_000;
const BASE64 = /^[A-Za-z0-9+/]*={0,2}$/;

const defaultOpenUpstream: OpenUpstream = (url, key) =>
  new WebSocket(url, { headers: { "X-NH-GPU-Key": key } } as unknown as string[]);

function reject(socket: Duplex, status: number, reason: string): void {
  socket.write(`HTTP/1.1 ${status} ${reason}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`);
  socket.destroy();
}

/** Realtime speech-to-text: authenticates the client, then relays PCM16 audio to OllaLink and normalised events back. */
export function createAsrRelay({ config, catalog, connectsPerClient, connectsPerIp, log: baseLog, authenticate, checkSession, audit, openUpstream = defaultOpenUpstream }: Deps) {
  const log = baseLog;
  const wss = new WebSocketServer({
    noServer: true,
    maxPayload: 64 * 1024,
    handleProtocols: (protocols) => (protocols.has("verba.v1") ? "verba.v1" : false),
  });
  const perClient = new Map<string, number>();
  const perIp = new Map<string, number>(); // open sockets, authenticated or not
  let active = 0;
  const tag = (ip: string) => fingerprint(config.logKey, ip);
  // Filled by warm() (the server calls it once listening; tests do not), then after every session.
  const pool =
    config.limits.asrWarmPool > 0
      ? createAsrPool({
          size: config.limits.asrWarmPool,
          maxIdleMs: config.limits.asrWarmPoolMaxIdleSeconds * 1000,
          maxSessions: config.limits.maxAsrSessions,
          activeSessions: () => active,
          open: () => openUpstream(config.upstream.asrWs, config.ollalinkKey),
          log,
        })
      : null;

  async function resolveLocale(language: string | null): Promise<string | null> {
    if (!language) return null;
    const info = await catalog.language(language);
    if (!info?.asr) return null;
    // Any code or locale of a supported language (es, es-MX, es-ES) maps to the provider's locale for it.
    return info.asr.locale;
  }

  function run(client: ClientSocket, preAuth: Principal | null, requestedLanguage: string | null, ip: string, requestId: string | undefined): void {
    // Session events arrive outside the upgrade request's async context: carry its ID explicitly.
    const log: Logger = (level, message, fields = {}) => baseLog(level, message, requestId ? { ...fields, request_id: requestId } : fields);
    perIp.set(ip, (perIp.get(ip) ?? 0) + 1);
    // Without a listener, a protocol error (e.g. a frame over maxPayload) is an unhandled 'error' that kills the process.
    client.on("error", (error) => log("warn", "asr client protocol error", { error: errorTag(error), ip: tag(ip) }));
    const send = (message: AsrServerMessage) => {
      if (client.readyState === client.OPEN) client.send(JSON.stringify(message));
    };
    const fail = (code: number, message: AsrServerMessage | null, reason: string) => {
      if (message) send(message);
      if (client.readyState === client.OPEN) client.close(code, reason);
    };

    let claims: Principal | null = null;
    let authPending = false;
    let upstream: WebSocket | null = null;
    let upstreamReady = false;
    let readySent = false;
    let readyMs: number | null = null;
    let wantedLocale: string | null = null;
    let languagePending = false; // the requested language is still being looked up; ready waits for it
    let partial = "";
    let utterance = 1;
    let dropped = 0;
    let lastAudioAt = Date.now();
    let windowStartedAt = Date.now(); // the current idle window, for the minimum audio volume
    let windowBytes = 0;
    let audioAllowance = AUDIO_BURST_BYTES;
    let audioCheckedAt = Date.now();
    let providerOpenedAt = 0;
    let warm = false; // the provider socket came from the pool, already past session.created
    const startedAt = Date.now();
    const pending: string[] = [];
    let counted = false;
    let sessionTimer: ReturnType<typeof setInterval> | null = null;

    const authTimer = setTimeout(() => {
      if (!claims) fail(ASR_CLOSE.policy, { type: "error", code: "unauthorized", message: "Authenticate within 5 seconds." }, "auth_required");
    }, config.limits.asrAuthTimeoutMs);

    const watchdog = setInterval(() => {
      const now = Date.now();
      const idleMs = config.limits.asrIdleSeconds * 1000;
      const starved = claims && now - windowStartedAt >= idleMs && windowBytes < (MIN_AUDIO_BYTES_PER_SECOND * (now - windowStartedAt)) / 1000;
      if (claims && now - windowStartedAt >= idleMs) {
        windowStartedAt = now;
        windowBytes = 0;
      }
      if ((claims && now - lastAudioAt > idleMs) || starved) {
        fail(ASR_CLOSE.normal, { type: "error", code: "idle_timeout", message: "No audio for a while; the session was closed." }, "idle");
      } else if (claims && upstream && !readySent && now - providerOpenedAt > UPSTREAM_CONNECT_TIMEOUT_MS) {
        // Until `ready`: also covers a pooled socket that went dead silently (it looks open and past session.created).
        fail(ASR_CLOSE.upstream, { type: "error", code: "upstream_unavailable", message: "The speech service did not answer." }, "upstream_timeout");
      } else if (now - startedAt > config.limits.asrMaxSeconds * 1000) {
        fail(ASR_CLOSE.normal, { type: "error", code: "max_duration", message: "Maximum session length reached." }, "max_duration");
      }
    }, 1000);

    const sendReady = () => {
      if (readySent) return;
      readySent = true;
      readyMs = Date.now() - startedAt;
      send({ type: "ready", sample_rate: 16000, format: "pcm16", language: wantedLocale });
    };

    const upstreamSend = (payload: object) => {
      if (upstream && upstreamReady && upstream.readyState === WebSocket.OPEN) upstream.send(JSON.stringify(payload));
    };

    /** Token bucket over audio bytes, so a client cannot push provider audio faster than real time. */
    const withinRealtime = (bytes: number): boolean => {
      const now = Date.now();
      audioAllowance = Math.min(AUDIO_BURST_BYTES, audioAllowance + ((now - audioCheckedAt) / 1000) * AUDIO_BYTES_PER_SECOND);
      audioCheckedAt = now;
      if (audioAllowance < bytes) return false;
      audioAllowance -= bytes;
      return true;
    };

    const forwardAudio = (base64: string, bytes: number) => {
      if (!claims) return;
      if (!withinRealtime(bytes)) {
        dropped += 1;
        return;
      }
      lastAudioAt = Date.now();
      windowBytes += bytes;
      if (!upstreamReady || languagePending) {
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

    const flushPending = () => {
      for (const frame of pending.splice(0)) upstreamSend({ type: "input_audio_buffer.append", audio: frame });
    };

    /** Once the provider session exists and the language is known: apply it (ready follows session.updated), then the queued audio. */
    let providerStarted = false;
    let languageSeq = 0;
    const startProviderSession = () => {
      if (providerStarted) return;
      providerStarted = true;
      if (wantedLocale) upstreamSend({ type: "session.update", session: { language: wantedLocale } });
      else sendReady();
      flushPending();
    };

    /**
     * Never rejects: it runs detached, and an unhandled rejection would stop the process. When the provider is already
     * ready, applies the result at once.
     */
    const setLanguage = async (language: string | null) => {
      const seq = ++languageSeq;
      let changed = false;
      try {
        const locale = await resolveLocale(language);
        if (seq !== languageSeq) return; // a newer language request superseded this lookup
        if (language && !locale) {
          send({ type: "error", code: "unsupported_language", message: "Speech recognition does not support this language; using auto-detect." });
        } else {
          wantedLocale = locale;
          changed = locale !== null;
        }
      } catch {
        send({ type: "error", code: "upstream_unavailable", message: "Could not check the language; using auto-detect." });
      }
      if (seq !== languageSeq) return;
      languagePending = false;
      if (!upstreamReady) return; // session.created applies it
      if (!providerStarted) startProviderSession();
      else if (changed) upstreamSend({ type: "session.update", session: { language: wantedLocale } });
    };

    const openProvider = () => {
      // The client may have left during authentication; opening now would leak a provider slot.
      if (client.readyState !== client.OPEN) return;
      const pooled = pool?.take() ?? null;
      warm = pooled !== null;
      try {
        upstream = pooled ?? openUpstream(config.upstream.asrWs, config.ollalinkKey);
      } catch (error) {
        log("error", "asr provider connect failed", { error: errorTag(error) });
        return fail(ASR_CLOSE.upstream, { type: "error", code: "upstream_unavailable", message: "The speech service is unavailable." }, "upstream_failed");
      }
      providerOpenedAt = Date.now();
      // An unhandled `error` event (refused, TLS or upgrade failure) would crash the whole process; `onclose` follows
      // it and ends this session cleanly.
      upstream.onerror = () => log("warn", "asr provider socket error");
      upstream.onmessage = (event) => {
        let message: Record<string, unknown>;
        try {
          message = JSON.parse(String(event.data)) as Record<string, unknown>;
        } catch {
          return;
        }
        switch (message.type) {
          case "session.created":
            sessionCreated();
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
      if (pooled) sessionCreated(); // the pool already received it
    };

    const sessionCreated = () => {
      upstreamReady = true;
      if (!languagePending) startProviderSession(); // otherwise setLanguage starts it when the lookup ends
    };

    const authorise = (token: Principal) => {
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
      windowStartedAt = lastAudioAt;
      windowBytes = 0;
      log("info", "asr session start", { kind: token.kind, platform: token.plt, active });
      if (token.sid) watchSession(token.sid);
      // The provider handshake (TLS + WebSocket + session.created) and the language lookup run in parallel.
      languagePending = true;
      openProvider();
      void setLanguage(requestedLanguage);
      pool?.refill(); // replaces a taken socket, or trims the pool so active + pooled stays within the cap
    };

    /** A signed-out or revoked login session ends the speech session too: the provider stops, the client gets 4401. */
    const watchSession = (sid: string) => {
      let checking = false;
      sessionTimer = setInterval(() => {
        if (checking) return;
        checking = true;
        checkSession(sid, true)
          .catch((error: unknown) => {
            if (client.readyState !== client.OPEN) return;
            if (error instanceof HttpError && error.status === 401) {
              fail(ASR_CLOSE.sessionEnded, { type: "error", code: "unauthorized", message: "Session ended. Sign in again." }, "session_ended");
            } else {
              fail(ASR_CLOSE.upstream, { type: "error", code: "auth_unavailable", message: "Sign-in is temporarily unavailable." }, "auth_unavailable");
            }
            if (upstream && upstream.readyState <= WebSocket.OPEN) upstream.close(1000);
          })
          .finally(() => (checking = false));
      }, config.limits.asrSessionRecheckMs);
    };

    const onMessage = (data: RawData, isBinary: boolean) => {
      if (isBinary) {
        const buffer = Buffer.isBuffer(data) ? data : Array.isArray(data) ? Buffer.concat(data) : Buffer.from(data);
        if (buffer.length === 0 || buffer.length > ASR_LIMITS.maxFrameBytes || buffer.length % 2 !== 0) {
          send({ type: "error", code: "bad_request", message: "Audio frames must be PCM16 (even length, at most 32000 bytes)." });
          return;
        }
        forwardAudio(buffer.toString("base64"), buffer.length);
        return;
      }
      let message: { type?: unknown; token?: unknown; audio?: unknown; language?: unknown };
      try {
        message = JSON.parse(data.toString()) as typeof message;
      } catch {
        send({ type: "error", code: "bad_request", message: "Messages must be JSON or binary audio." });
        return;
      }
      // `null`, numbers and arrays parse as JSON too; reading `.type` on null would throw.
      if (!message || typeof message !== "object" || Array.isArray(message)) {
        send({ type: "error", code: "bad_request", message: "Messages must be JSON objects." });
        return;
      }
      // Before authentication only `auth` is processed: nothing else may reach the catalog or the provider.
      if (!claims && message.type !== "auth") {
        send({ type: "error", code: "unauthorized", message: "Send {\"type\":\"auth\"} first." });
        return;
      }
      switch (message.type) {
        case "auth":
          if (claims || authPending) return;
          authPending = true;
          authenticate(String(message.token ?? "")).then(
            (principal) => {
              authPending = false;
              if (client.readyState === client.OPEN && !claims) authorise(principal);
            },
            (error: unknown) => {
              authPending = false;
              if (error instanceof HttpError && error.status === 503) {
                fail(ASR_CLOSE.upstream, { type: "error", code: "auth_unavailable", message: "Sign-in is temporarily unavailable." }, "auth_unavailable");
              } else {
                fail(ASR_CLOSE.policy, { type: "error", code: "unauthorized", message: "Invalid or expired session token." }, "unauthorized");
              }
            },
          ).catch((error: unknown) => {
            // A throw while starting the session must end this session only, never the process.
            log("error", "asr session start failed", { error: errorTag(error), ip: tag(ip) });
            fail(ASR_CLOSE.upstream, { type: "error", code: "upstream_unavailable", message: "Something went wrong." }, "internal_error");
          });
          return;
        case "audio":
          if (typeof message.audio === "string" && message.audio.length > 0 && message.audio.length % 4 === 0 && message.audio.length <= Math.ceil(ASR_LIMITS.maxFrameBytes / 3) * 4 && BASE64.test(message.audio)) forwardAudio(message.audio, Math.floor((message.audio.length * 3) / 4));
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
    };

    // A throw inside a socket listener escapes to the process; contain it to this session.
    client.on("message", (data: RawData, isBinary: boolean) => {
      try {
        onMessage(data, isBinary);
      } catch (error) {
        log("error", "asr message handling failed", { error: errorTag(error), ip: tag(ip) });
        fail(ASR_CLOSE.upstream, { type: "error", code: "upstream_unavailable", message: "Something went wrong." }, "internal_error");
      }
    });

    client.on("close", () => {
      clearTimeout(authTimer);
      clearInterval(watchdog);
      if (sessionTimer) clearInterval(sessionTimer);
      const left = (perIp.get(ip) ?? 1) - 1;
      if (left > 0) perIp.set(ip, left);
      else perIp.delete(ip);
      if (upstream && upstream.readyState <= WebSocket.OPEN) upstream.close(1000);
      if (counted && claims) {
        active -= 1;
        const left = (perClient.get(claims.sub) ?? 1) - 1;
        if (left > 0) perClient.set(claims.sub, left);
        else perClient.delete(claims.sub);
        log("info", "asr session end", { seconds: Math.round((Date.now() - startedAt) / 1000), ready_ms: readyMs, warm, dropped, active });
        pool?.refill(); // a provider place was freed
      }
    });

    if (preAuth) authorise(preAuth);
  }

  return {
    /** Opens the warm provider sockets now (server start), so even the first session after a deploy is warm. */
    warm(): void {
      pool?.refill();
    },
    /** Handles the HTTP upgrade for the ASR route. Returns false for other paths. */
    upgrade(req: IncomingMessage, socket: Duplex, head: Buffer): boolean {
      const url = new URL(req.url ?? "/", "http://gateway.local"); // throws on a malformed target; the caller answers 400
      if (url.pathname !== PATH) return false;
      const ip = clientIp(req, config.trustProxyHops);
      const refuse = (status: number, reason: string, why: string) => {
        log("warn", "asr upgrade rejected", { reason: why, ip: tag(ip) });
        audit?.(why, tag(ip));
        reject(socket, status, reason);
        return true;
      };
      const origin = req.headers.origin;
      // React Native sends the socket URL's own origin; the gateway serves no pages, so no page can run there. The Host
      // header is client-controlled, so trust it only for IP literals and localhost (a DNS-rebinding page has a name);
      // a named public gateway origin belongs in ALLOWED_ORIGINS.
      const host = req.headers.host ?? "";
      const hostName = host.replace(/:\d+$/, "").replace(/^\[|\]$/g, "");
      const own = isIP(hostName) || hostName === "localhost" ? [`http://${host}`, `https://${host}`] : [];
      if (origin && !config.allowedOrigins.has(origin) && !own.includes(origin) && !origin.startsWith("file://")) {
        return refuse(403, "Forbidden", "origin");
      }
      // client_id is client-chosen, so the address is what bounds unauthenticated sockets and session churn.
      if (connectsPerIp.take(ip) > 0) return refuse(429, "Too Many Requests", "rate_limited");
      if ((perIp.get(ip) ?? 0) >= config.limits.asrSocketsPerIp) return refuse(429, "Too Many Requests", "socket_limit");
      const offered = String(req.headers["sec-websocket-protocol"] ?? "").split(",").map((p) => p.trim());
      const bearer = offered.find((p) => p.startsWith("bearer."))?.slice("bearer.".length) ?? null;
      const language = url.searchParams.get("language");
      const requestId = typeof req.headers["x-request-id"] === "string" ? req.headers["x-request-id"] : undefined;
      const accept = (principal: Principal | null) => {
        if (socket.destroyed) return; // the client left while its token was being checked
        wss.handleUpgrade(req, socket, head, (client) => run(client, principal, language, ip, requestId));
      };
      if (!bearer) {
        accept(null);
        return true;
      }
      authenticate(bearer)
        .then(accept, (error: unknown) => {
          if (socket.destroyed) return;
          if (error instanceof HttpError && error.status === 503) refuse(503, "Service Unavailable", "auth_unavailable");
          else refuse(401, "Unauthorized", "token");
        })
        .catch((error: unknown) => {
          // Outside the upgrade listener's try/catch now: contain it to this socket.
          log("warn", "bad upgrade request", { error: errorTag(error), ip: tag(ip) });
          socket.destroy();
        });
      return true;
    },
    close(): void {
      pool?.close();
      for (const client of wss.clients) client.close(ASR_CLOSE.normal, "shutdown");
      wss.close();
    },
    get activeSessions(): number {
      return active;
    },
  };
}
