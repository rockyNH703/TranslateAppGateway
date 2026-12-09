import { createHmac } from "node:crypto";
import { isIP, isIPv4 } from "node:net";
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
  // The rest of an oversized body is never read: close the connection so the client is not left uploading into a stall.
  if (known.status === 413) headers.Connection = "close";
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
    res.setHeader("Access-Control-Expose-Headers", "X-Voice, Retry-After, Server-Timing, X-Request-Id");
  }
  if (req.method !== "OPTIONS") return false;
  if (origin && allowed.has(origin)) {
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Authorization, Content-Type, Accept, X-Request-Id");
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
    const entry = chain.length >= hops ? withoutPort(chain[chain.length - hops]) : "";
    if (isIP(entry)) return addressKey(entry);
  }
  // The socket is null once a request has been cut (e.g. after an early 413): reading it then crashed the process.
  return addressKey(req.socket?.remoteAddress ?? "unknown");
}

/** Some proxies record the client's port too: "203.0.113.9:5678" or "[2001:db8::1]:443". */
function withoutPort(entry: string): string {
  const bracketed = /^\[([^\]]+)\](?::\d+)?$/.exec(entry);
  if (bracketed) return bracketed[1];
  return /^[\d.]+:\d+$/.test(entry) ? entry.slice(0, entry.lastIndexOf(":")) : entry;
}

/** IPv4 as is; IPv6 by its /64 (one subscriber's block), so rotating inside it does not multiply per-address limits. */
export function addressKey(ip: string): string {
  let lower = ip.toLowerCase().split("%")[0];
  // One canonical form per address (0:0:0:0:0:ffff:… and ::ffff:1.2.3.4 both become ::ffff:hex:hex).
  if (isIP(lower) === 6) lower = new URL(`http://[${lower}]`).hostname.slice(1, -1);
  const mapped = lower.startsWith("::ffff:") ? lower.slice(7) : lower;
  if (isIPv4(mapped)) return mapped;
  if (mapped !== lower && /^[0-9a-f]{1,4}:[0-9a-f]{1,4}$/.test(mapped)) {
    // hex form of an IPv4-mapped address (::ffff:cb00:7109 = 203.0.113.9)
    const [high, low] = mapped.split(":").map((group) => parseInt(group, 16));
    return [high >> 8, high & 255, low >> 8, low & 255].join(".");
  }
  if (isIP(lower) !== 6) return ip;
  const [head = "", tail = ""] = lower.split("%")[0].split("::");
  const width = (part: string) => (part ? part.split(":").reduce((n, group) => n + (group.includes(".") ? 2 : 1), 0) : 0);
  const groups = [...(head ? head.split(":") : []), ...Array<string>(8 - width(head) - width(tail)).fill("0"), ...(tail ? tail.split(":") : [])];
  return `${groups
    .slice(0, 4)
    .map((group) => parseInt(group, 16).toString(16))
    .join(":")}::/64`;
}

/** A short keyed hash for logs: correlates abuse from one address without storing the address itself. */
export function fingerprint(secret: Buffer, value: string): string {
  return createHmac("sha256", secret).update(value).digest("hex").slice(0, 12);
}
