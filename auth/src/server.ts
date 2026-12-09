import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { toNodeHandler } from "better-auth/node";
import { type AuthDeps, BASE_PATH, createAuth } from "./auth.ts";
import type { AuthServiceConfig } from "./config.ts";

const REQUEST_ID = /^[A-Za-z0-9-]{8,64}$/;

/** The path as it may be logged: no query string, and no token embedded in a path segment. */
export function loggablePath(url: string | undefined): string {
  const path = (url ?? "/").split("?")[0];
  return path.replace(/^(\/v1\/auth\/reset-password)\/[^/]+/, "$1/:token").slice(0, 120);
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  res.end(JSON.stringify(body));
}

/**
 * The account service: Better Auth under /v1/auth, plus /healthz, /readyz and the public client config the web needs
 * (the Turnstile site key). One request log line per request: method, path without query or tokens, status, time.
 */
export function createAuthApp(config: AuthServiceConfig, deps: AuthDeps & { ready?: () => Promise<boolean> }) {
  const auth = createAuth(config, deps);
  const handle = toNodeHandler(auth.handler);
  const clientConfig = { turnstileSiteKey: config.turnstile.siteKey };

  const server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const started = performance.now();
    const id = req.headers["x-request-id"];
    res.on("finish", () =>
      deps.log("info", "request", {
        request_id: typeof id === "string" && REQUEST_ID.test(id) ? id : undefined,
        method: req.method,
        path: loggablePath(req.url),
        status: res.statusCode,
        ms: Math.round(performance.now() - started),
      }),
    );
    const path = (req.url ?? "/").split("?")[0];
    if (path === "/healthz") return json(res, 200, { status: "ok" });
    if (path === "/readyz") {
      void (deps.ready?.() ?? Promise.resolve(true)).then(
        (ok) => json(res, ok ? 200 : 503, { status: ok ? "ready" : "database unavailable" }),
        () => json(res, 503, { status: "database unavailable" }),
      );
      return;
    }
    if (path === `${BASE_PATH}/client-config` && req.method === "GET") return json(res, 200, clientConfig);
    if (path !== BASE_PATH && !path.startsWith(`${BASE_PATH}/`)) return json(res, 404, { error: { code: "not_found", message: "Not found." } });
    void Promise.resolve(handle(req, res)).catch((error: unknown) => {
      deps.log("error", "auth handler failed", { error: error instanceof Error ? error.name : "unknown" });
      if (!res.headersSent) json(res, 500, { error: { code: "internal", message: "Something went wrong. Try again." } });
      else res.destroy();
    });
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 15_000;
  return { server, auth };
}
