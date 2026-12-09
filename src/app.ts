import { AsyncLocalStorage } from "node:async_hooks";
import { randomUUID } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { createAsrRelay, type OpenUpstream } from "./asr.ts";
import { createAuthenticator } from "./auth.ts";
import { CATALOG_REFRESH_MS, createCatalog } from "./catalog.ts";
import type { Config } from "./config.ts";
import { errorTag } from "./errors.ts";
import { applyCors, clientIp, fingerprint, sendError, sendJson } from "./http.ts";
import { createJwtVerifier } from "./jwt.ts";
import { createPersistence } from "./persistence.ts";
import { Budget, KeyedBudget, RateLimiter } from "./rateLimit.ts";
import { createRoutes, type RequestTiming } from "./routes.ts";
import { createSessionCheck } from "./sessions.ts";
import type { Store } from "./store.ts";
import { createUpstream, type Logger } from "./upstream.ts";

const DRAIN_MS = 8_000; // in-flight requests get this long after SIGTERM before connections are cut
const CLIENT_CLOSED = 499; // logged when the client left before the answer (nginx convention); never sent

export interface AppOptions {
  fetchImpl?: typeof fetch;
  openUpstream?: OpenUpstream;
  log?: Logger;
  /** Persistent store; null keeps everything in memory. */
  store?: Store | null;
  /** True when a database is configured but could not be reached at startup (/readyz then reports 503). */
  storeRequired?: boolean;
}

export interface App {
  server: Server;
  /** Restores persisted budgets and starts loading the language catalog (kept warm in the background); call before listening. */
  init: () => Promise<void>;
  /** Hands over a database that became reachable after startup. */
  attachStore: (store: Store) => Promise<void>;
  /** Opens the warm speech-provider sockets (call once listening; tests leave it off). */
  warmSpeech: () => void;
  close: () => Promise<void>;
}

/** Structured JSON logs. Never pass secrets, tokens, audio or user text to the logger. */
export const jsonLogger: Logger = (level, message, fields = {}) => {
  const line = JSON.stringify({ time: new Date().toISOString(), level, message, ...fields });
  if (level === "error") console.error(line);
  else console.log(line);
};

/** A caller-supplied request ID is kept only in this shape (the edge sends nginx's 32-hex $request_id). */
const REQUEST_ID = /^[A-Za-z0-9._:-]{8,128}$/;

/** The request's ID: a well-formed incoming X-Request-Id, else a new UUID. Written back to the request headers. */
function requestIdOf(req: IncomingMessage): string {
  const given = req.headers["x-request-id"];
  const id = typeof given === "string" && REQUEST_ID.test(given) ? given : randomUUID();
  req.headers["x-request-id"] = id;
  return id;
}

export function createApp(config: Config, options: AppOptions = {}): App {
  const baseLog = options.log ?? jsonLogger;
  // Every log line written while a request is handled carries its ID (AsyncLocalStorage follows the awaits).
  const requestIds = new AsyncLocalStorage<string>();
  const log: Logger = (level, message, fields = {}) => {
    const id = requestIds.getStore();
    baseLog(level, message, id ? { ...fields, request_id: id } : fields);
  };
  const upstream = createUpstream(config.ollalinkKey, log, options.fetchImpl);
  const verifier = config.auth ? createJwtVerifier(config.auth, options.fetchImpl ?? fetch, log) : null;
  let store = options.store ?? null;
  const checkSession = createSessionCheck(() => store, log);
  const authenticate = createAuthenticator(config, verifier, checkSession);
  const catalog = createCatalog(config, upstream);
  const limiters = {
    sessionsPerIp: new RateLimiter(config.limits.sessionsPerIpPerMinute),
    requestsPerIp: new RateLimiter(config.limits.requestsPerIpPerMinute),
    requestsPerClient: new RateLimiter(config.limits.requestsPerClientPerMinute),
    ttsPerClient: new RateLimiter(config.limits.ttsPerClientPerMinute),
    ttsPerIp: new RateLimiter(config.limits.ttsPerIpPerMinute),
  };
  const budgets = {
    translateChars: new Budget(config.limits.translateCharsPerHour),
    ttsChars: new Budget(config.limits.ttsCharsPerHour),
    translateCharsPerIp: new KeyedBudget(config.limits.translateCharsPerIpPerHour),
    ttsCharsPerIp: new KeyedBudget(config.limits.ttsCharsPerIpPerHour),
    translateCharsPerClient: new KeyedBudget(config.limits.translateCharsPerClientPerHour),
    ttsCharsPerClient: new KeyedBudget(config.limits.ttsCharsPerClientPerHour),
  };
  const asrConnects = new RateLimiter(config.limits.asrConnectsPerClientPerMinute);
  const asrConnectsPerIp = new RateLimiter(config.limits.asrConnectsPerIpPerMinute);
  const handle = createRoutes({ config, catalog, upstream, limiters, budgets, authenticate, log });
  const persistence = createPersistence(
    store,
    {
      global: { translate: budgets.translateChars, tts: budgets.ttsChars },
      perIp: {
        translate_ip: budgets.translateCharsPerIp,
        tts_ip: budgets.ttsCharsPerIp,
        translate_client: budgets.translateCharsPerClient, // per user (account or legacy client)
        tts_client: budgets.ttsCharsPerClient,
      },
    },
    log,
    { required: options.storeRequired },
  );
  const asr = createAsrRelay({
    config,
    catalog,
    connectsPerClient: asrConnects,
    connectsPerIp: asrConnectsPerIp,
    log,
    authenticate,
    checkSession,
    openUpstream: options.openUpstream,
    audit: (reason, ipFingerprint) => persistence.record(`asr_${reason}`, ipFingerprint),
  });
  const tag = (ip: string) => fingerprint(config.logKey, ip);

  const sweep = setInterval(() => {
    for (const limiter of [...Object.values(limiters), asrConnects, asrConnectsPerIp, ...Object.values(budgets)]) {
      if ("sweep" in limiter) limiter.sweep();
    }
  }, 60_000);
  sweep.unref();

  const server = createServer((req, res) => {
    const requestId = requestIdOf(req);
    res.setHeader("X-Request-Id", requestId);
    void requestIds.run(requestId, () => serve(req, res));
  });

  async function serve(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const timing: RequestTiming = { started: performance.now() };
    let status = 200;
    try {
      if (applyCors(req, res, config.allowedOrigins)) {
        status = 204;
        return;
      }
      if (req.method === "GET" && req.url === "/readyz") {
        // Readiness for deploys and monitors: configuration loaded and persistence reachable. /healthz stays liveness.
        const ok = await persistence.ready();
        sendJson(res, ok ? 200 : 503, { status: ok ? "ready" : "database_unavailable" });
        status = res.statusCode;
        return;
      }
      await handle(req, res, timing);
      status = res.statusCode;
    } catch (error) {
      if (error instanceof Error && error.name === "AbortError" && (req.destroyed || res.destroyed || req.socket.destroyed)) {
        // The client left (superseded request, closed tab): nothing to answer and nothing went wrong here.
        status = CLIENT_CLOSED;
        if (!res.destroyed) res.destroy();
        return;
      }
      if (!(error instanceof Error && error.name === "HttpError")) log("error", "unhandled request error", { error: errorTag(error) });
      status = sendError(res, error);
    } finally {
      const path = (req.url ?? "/").split("?")[0];
      const fields: Record<string, unknown> = { method: req.method, path, status, ms: Math.round(performance.now() - timing.started) };
      if (timing.upstreamMs !== undefined) fields.upstream_ms = Math.round(timing.upstreamMs);
      if (timing.cache) fields.cache = timing.cache;
      // Security events carry a keyed address fingerprint so abuse can be traced without logging addresses.
      const security = status === 401 || status === 403 || status === 413 || status === 429;
      if (security) {
        fields.ip = tag(clientIp(req, config.trustProxyHops));
        persistence.record(`http_${status}`, fields.ip as string);
      }
      if (path !== "/healthz" && path !== "/readyz") log(security ? "warn" : "info", "request", fields);
    }
  }
  server.headersTimeout = 15_000;
  server.requestTimeout = 120_000;
  server.on("upgrade", (req, socket, head) => {
    // This listener runs outside the request try/catch: a throw here would take the whole process down.
    socket.on("error", () => socket.destroy());
    try {
      const requestId = requestIdOf(req);
      if (requestIds.run(requestId, () => asr.upgrade(req, socket, head))) return;
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    } catch (error) {
      log("warn", "bad upgrade request", { error: errorTag(error), ip: tag(clientIp(req, config.trustProxyHops)) });
      socket.write("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    }
    socket.destroy();
  });

  let keepWarm: ReturnType<typeof setInterval> | null = null;
  const warmFailed = (error: unknown) => log("warn", "language catalog refresh failed", { error: errorTag(error) });

  return {
    server,
    init: async () => {
      await persistence.restore();
      // Start the catalog load now (requests that arrive meanwhile join it) and refresh it before it expires, so no
      // user request waits for the provider round trip (~800 ms cold).
      Promise.all([catalog.languages(), catalog.voices()]).catch(warmFailed);
      keepWarm ??= setInterval(() => catalog.refresh().catch(warmFailed), CATALOG_REFRESH_MS);
      keepWarm.unref();
    },
    attachStore: (late) => {
      store ??= late; // session checks use it from now on
      return persistence.attach(late);
    },
    warmSpeech: () => asr.warm(),
    // Graceful: stop accepting, let in-flight requests finish (bounded), end live speech sessions, flush budgets.
    close: async () => {
      clearInterval(sweep);
      verifier?.close();
      if (keepWarm) clearInterval(keepWarm);
      asr.close();
      const closed = new Promise<void>((resolve) => server.close(() => resolve()));
      server.closeIdleConnections();
      const cut = setTimeout(() => server.closeAllConnections(), DRAIN_MS);
      await closed;
      clearTimeout(cut);
      await persistence.close();
    },
  };
}
