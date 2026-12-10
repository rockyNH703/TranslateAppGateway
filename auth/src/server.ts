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

/** Drops one response header however the handler sets it (setHeader or writeHead), and from the expose list. */
function withoutHeader(res: ServerResponse, name: string): void {
  const drop = (key: string) => key.toLowerCase() === name;
  const cleanExpose = (value: unknown) => String(value).split(",").map((v) => v.trim()).filter((v) => v && !drop(v)).join(", ");
  const setHeader = res.setHeader.bind(res);
  res.setHeader = ((key: string, value: number | string | readonly string[]) => {
    if (drop(key)) return res;
    if (key.toLowerCase() === "access-control-expose-headers") return setHeader(key, cleanExpose(value));
    return setHeader(key, value);
  }) as typeof res.setHeader;
  const writeHead = res.writeHead.bind(res) as (...args: unknown[]) => ServerResponse;
  res.writeHead = ((status: number, ...rest: unknown[]) => {
    const last = rest[rest.length - 1];
    if (last && typeof last === "object" && !Array.isArray(last)) {
      const headers = { ...(last as Record<string, unknown>) };
      for (const key of Object.keys(headers)) {
        if (drop(key)) delete headers[key];
        else if (key.toLowerCase() === "access-control-expose-headers") headers[key] = cleanExpose(headers[key]);
      }
      rest[rest.length - 1] = headers;
    } else if (Array.isArray(last)) {
      const flat = last as unknown[];
      const kept: unknown[] = [];
      for (let i = 0; i < flat.length; i += 2) if (!drop(String(flat[i]))) kept.push(flat[i], flat[i + 1]);
      rest[rest.length - 1] = kept;
    }
    return writeHead(status, ...rest);
  }) as typeof res.writeHead;
}

/**
 * Native apps keep no cookie jar for us: the two cookies of two-step sign-in travel as headers instead.
 * two_factor = the 10-minute "password ok, code pending" state; trust_device = "skip the code on this device".
 */
const NATIVE_COOKIES = [
  { cookie: "__Secure-better-auth.two_factor", responseHeader: "set-two-factor-token", requestHeader: "x-two-factor-token" },
  { cookie: "__Secure-better-auth.trust_device", responseHeader: "set-trust-device-token", requestHeader: "x-trust-device-token" },
];
const COOKIE_VALUE = /^[A-Za-z0-9%._~!*'()+/=-]{1,512}$/;
/** Response headers a desktop webview may read (CORS hides any other): the session, 2FA state, and when to retry. */
const NATIVE_EXPOSED = ["set-auth-token", ...NATIVE_COOKIES.map((c) => c.responseHeader), "retry-after", "x-retry-after"];

/** Sets the desktop app's expose list and keeps it whole: Better Auth's bearer plugin sets its own, which would replace it. */
function exposeToNativeApp(res: ServerResponse): void {
  const setHeader = res.setHeader.bind(res);
  const merge = (value: unknown) => {
    const names = [...String(res.getHeader("access-control-expose-headers") ?? "").split(","), ...String(value).split(",")];
    return [...new Set(names.map((n) => n.trim().toLowerCase()).filter(Boolean))].join(", ");
  };
  res.setHeader = ((key: string, value: number | string | readonly string[]) =>
    setHeader(key, key.toLowerCase() === "access-control-expose-headers" ? merge(value) : value)) as typeof res.setHeader;
  res.setHeader("Access-Control-Expose-Headers", NATIVE_EXPOSED.join(", "));
}

function bridgeNativeCookies(req: IncomingMessage, res: ServerResponse, publicOrigin: string): void {
  const extra: string[] = [];
  for (const c of NATIVE_COOKIES) {
    const value = req.headers[c.requestHeader];
    if (typeof value === "string" && COOKIE_VALUE.test(value)) extra.push(`${c.cookie}=${value}`);
  }
  if (extra.length) {
    req.headers.cookie = [req.headers.cookie, ...extra].filter(Boolean).join("; ");
    // Better Auth checks the Origin of any request that carries cookies (a CSRF guard for browsers). This request is
    // not from a browser: it has no Origin and no Sec-Fetch-* headers, which every browser sends on a cross-site POST.
    // So it is marked as coming from Verba itself, or from the desktop app origin it already named.
    if (!req.headers.origin) req.headers.origin = publicOrigin;
  }
  const setHeader = res.setHeader.bind(res);
  res.setHeader = ((key: string, value: number | string | readonly string[]) => {
    if (key.toLowerCase() === "set-cookie") {
      for (const line of ([] as string[]).concat(value as string | string[])) {
        for (const c of NATIVE_COOKIES) {
          if (!line.startsWith(`${c.cookie}=`)) continue;
          const v = line.slice(c.cookie.length + 1).split(";")[0];
          setHeader(c.responseHeader, /max-age=0/i.test(line) ? "" : v);
        }
      }
    }
    return setHeader(key, value);
  }) as typeof res.setHeader;
}

function json(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { "Content-Type": "application/json", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" });
  res.end(JSON.stringify(body));
}

/**
 * The account service: Better Auth under /v1/auth, plus /healthz and /readyz. One request log line per request: method, path without query or tokens, status, time.
 */
export function createAuthApp(config: AuthServiceConfig, deps: AuthDeps & { ready?: () => Promise<boolean> }) {
  const auth = createAuth(config, deps);
  const handle = toNodeHandler(auth.handler);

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
    if (path !== BASE_PATH && !path.startsWith(`${BASE_PATH}/`)) return json(res, 404, { error: { code: "not_found", message: "Not found." } });
    const origin = typeof req.headers.origin === "string" ? req.headers.origin : "";
    const nativeApp = config.nativeOrigins.includes(origin);
    if (nativeApp) {
      // Verba's desktop apps (webview origins): bearer tokens, no cookies, so no credentials mode.
      res.setHeader("Access-Control-Allow-Origin", origin);
      res.setHeader("Vary", "Origin");
      if (req.method === "OPTIONS") {
        res.writeHead(204, {
          "Access-Control-Allow-Methods": "GET, POST",
          "Access-Control-Allow-Headers": `authorization, content-type, ${NATIVE_COOKIES.map((c) => c.requestHeader).join(", ")}`,
          "Access-Control-Max-Age": "600",
        });
        return res.end();
      }
      exposeToNativeApp(res);
    }
    // The bearer copy of the session token (set-auth-token) and the 2FA cookies' header copies go to native apps
    // only: a browser page (it sends an Origin or Sec-Fetch-* headers) keeps them in HttpOnly cookies.
    const browser = !nativeApp && Boolean(origin || req.headers["sec-fetch-site"] || req.headers["sec-fetch-mode"]);
    if (browser) withoutHeader(res, "set-auth-token");
    else bridgeNativeCookies(req, res, config.publicOrigin);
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
