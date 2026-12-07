import { createHmac } from "node:crypto";
import type { IncomingMessage, ServerResponse } from "node:http";
import { errorBody, HttpError } from "./errors.ts";

const SECURITY_HEADERS = {
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Cache-Control": "no-store",
  "Cross-Origin-Resource-Policy": "cross-origin",
};

export function sendJson(res: ServerResponse, status: number, body: unknown, headers: Record<string, string> = {}): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, { ...SECURITY_HEADERS, "Content-Type": "application/json; charset=utf-8", ...headers });
  res.end(payload);
}

export function sendError(res: ServerResponse, error: unknown): number {
  const known = error instanceof HttpError ? error : new HttpError(500, "internal_error", "Something went wrong.");
  if (res.headersSent) {
    res.end();
    return known.status;
  }
  const headers: Record<string, string> = known.retryAfter ? { "Retry-After": String(known.retryAfter) } : {};
  if (known.status === 401) headers["WWW-Authenticate"] = `Bearer error="${known.code === "token_expired" ? "invalid_token" : "invalid_request"}"`;
  sendJson(res, known.status, errorBody(known.code, known.message, known.retryAfter), headers);
  return known.status;
}

export async function readJson(req: IncomingMessage, maxBytes = 64 * 1024): Promise<Record<string, unknown>> {
  if (!(req.headers["content-type"] ?? "").includes("application/json")) {
    throw new HttpError(400, "bad_request", "Send a JSON body with Content-Type: application/json.");
  }
  const chunks: Buffer[] = [];
  let size = 0;
  for await (const chunk of req) {
    size += (chunk as Buffer).length;
    if (size > maxBytes) throw new HttpError(413, "payload_too_large", "The request body is too large.");
    chunks.push(chunk as Buffer);
  }
  try {
    const value = JSON.parse(Buffer.concat(chunks).toString("utf8")) as unknown;
    if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  } catch {
    // fall through to the error below
  }
  throw new HttpError(400, "bad_request", "The body must be a JSON object.");
}

/** Adds CORS headers for allowed browser origins. Returns true when it fully answered a preflight request. */
export function applyCors(req: IncomingMessage, res: ServerResponse, allowed: Set<string>): boolean {
  const origin = req.headers.origin;
  if (origin && allowed.has(origin)) {
    res.setHeader("Access-Control-Allow-Origin", origin);
    res.setHeader("Vary", "Origin");
    res.setHeader("Access-Control-Expose-Headers", "X-Voice, Retry-After");
  }
  if (req.method !== "OPTIONS") return false;
  if (origin && allowed.has(origin)) {
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept");
    res.setHeader("Access-Control-Max-Age", "600");
  }
  res.writeHead(204, SECURITY_HEADERS);
  res.end();
  return true;
}

/**
 * The caller's address. Behind `hops` trusted proxies, each appends the address it saw, so the entry `hops` from
 * the right was written by our outermost proxy; everything to its left is client-controlled and ignored.
 */
export function clientIp(req: IncomingMessage, hops: number): string {
  if (hops > 0) {
    const header = req.headers["x-forwarded-for"];
    const chain = (Array.isArray(header) ? header.join(",") : (header ?? ""))
      .split(",")
      .map((entry) => entry.trim())
      .filter(Boolean);
    if (chain.length >= hops) return chain[chain.length - hops];
  }
  return req.socket.remoteAddress ?? "unknown";
}

/** A short keyed hash for logs: correlates abuse from one address without storing the address itself. */
export function fingerprint(secret: Buffer, value: string): string {
  return createHmac("sha256", secret).update(value).digest("hex").slice(0, 12);
}
