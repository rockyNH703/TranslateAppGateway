import { createServer, type Server } from "node:http";
import { createAsrRelay, type OpenUpstream } from "./asr.ts";
import { createCatalog } from "./catalog.ts";
import type { Config } from "./config.ts";
import { applyCors, sendError } from "./http.ts";
import { RateLimiter } from "./rateLimit.ts";
import { createRoutes } from "./routes.ts";
import { createUpstream, type Logger } from "./upstream.ts";

export interface AppOptions {
  fetchImpl?: typeof fetch;
  openUpstream?: OpenUpstream;
  log?: Logger;
}

/** Structured JSON logs. Never pass secrets, tokens, audio or user text to the logger. */
export const jsonLogger: Logger = (level, message, fields = {}) => {
  const line = JSON.stringify({ time: new Date().toISOString(), level, message, ...fields });
  if (level === "error") console.error(line);
  else console.log(line);
};

export function createApp(config: Config, options: AppOptions = {}): { server: Server; close: () => Promise<void> } {
  const log = options.log ?? jsonLogger;
  const upstream = createUpstream(config.ollalinkKey, log, options.fetchImpl);
  const catalog = createCatalog(config, upstream);
  const limiters = {
    sessionsPerIp: new RateLimiter(config.limits.sessionsPerIpPerMinute),
    requestsPerIp: new RateLimiter(config.limits.requestsPerIpPerMinute),
    requestsPerClient: new RateLimiter(config.limits.requestsPerClientPerMinute),
    ttsPerClient: new RateLimiter(config.limits.ttsPerClientPerMinute),
  };
  const asrConnects = new RateLimiter(config.limits.asrConnectsPerClientPerMinute);
  const handle = createRoutes({ config, catalog, upstream, limiters, log });
  const asr = createAsrRelay({ config, catalog, connectsPerClient: asrConnects, log, openUpstream: options.openUpstream });

  const sweep = setInterval(() => {
    for (const limiter of [...Object.values(limiters), asrConnects]) limiter.sweep();
  }, 60_000);
  sweep.unref();

  const server = createServer(async (req, res) => {
    const started = performance.now();
    let status = 200;
    try {
      if (applyCors(req, res, config.allowedOrigins)) {
        status = 204;
        return;
      }
      await handle(req, res);
      status = res.statusCode;
    } catch (error) {
      if (!(error instanceof Error && error.name === "HttpError")) log("error", "unhandled request error", { error: (error as Error)?.message });
      status = sendError(res, error);
    } finally {
      const path = (req.url ?? "/").split("?")[0];
      if (path !== "/healthz") log("info", "request", { method: req.method, path, status, ms: Math.round(performance.now() - started) });
    }
  });
  server.headersTimeout = 15_000;
  server.requestTimeout = 120_000;
  server.on("upgrade", (req, socket, head) => {
    if (!asr.upgrade(req, socket, head)) {
      socket.write("HTTP/1.1 404 Not Found\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
      socket.destroy();
    }
  });

  return {
    server,
    close: () =>
      new Promise<void>((resolve) => {
        clearInterval(sweep);
        asr.close();
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}
