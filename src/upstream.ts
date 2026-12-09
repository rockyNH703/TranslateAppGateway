import { Agent, fetch as undiciFetch, type RequestInit as UndiciRequestInit } from "undici";
import { errorTag, HttpError, providerAnswered } from "./errors.ts";

export interface UpstreamRequest {
  method?: "GET" | "POST";
  body?: unknown;
  timeoutMs?: number;
  signal?: AbortSignal;
  accept?: string;
}

export interface Upstream {
  /** Calls the provider and returns the parsed JSON body, mapping failures to gateway errors. */
  json(url: string, request?: UpstreamRequest): Promise<unknown>;
  /** Calls the provider and returns the successful response with its body unread (audio, SSE). */
  raw(url: string, request?: UpstreamRequest): Promise<Response>;
}

export type Logger = (level: "info" | "warn" | "error", message: string, fields?: Record<string, unknown>) => void;

async function providerMessage(response: Response): Promise<{ code?: string; message?: string }> {
  try {
    const data = (await response.json()) as { error?: { code?: string; message?: string; type?: string } | string };
    if (typeof data.error === "string") return { message: data.error };
    return { code: data.error?.code ?? data.error?.type, message: data.error?.message };
  } catch {
    return {};
  }
}

/** Translates a provider failure into the gateway's error contract without leaking credentials or internals. */
async function mapFailure(response: Response, log: Logger, url: string): Promise<HttpError> {
  const { code } = await providerMessage(response);
  const status = response.status;
  if (status === 400 || status === 422) {
    // Fixed wording: provider messages can carry internal details.
    if (code === "unsupported_language") return new HttpError(400, "unsupported_language", "This language is not supported.");
    log("warn", "provider rejected a request", { url: new URL(url).host, status, code });
    return new HttpError(400, "bad_request", "The request could not be processed.");
  }
  if (status === 413) return new HttpError(413, "payload_too_large", "The request is too large.");
  if (status === 503 && code === "translation_unavailable") {
    // Not capacity: seen reproducibly in production, e.g. English text sent with source "es". Saying "busy" would
    // send users and clients into pointless retries.
    log("warn", "provider could not translate", { url: new URL(url).host, status, code });
    return new HttpError(502, "upstream_unavailable", "The AI service could not translate this text. It may already be in the target language, or the source language may be wrong.");
  }
  if (status === 429 || status === 503) {
    const retry = Number(response.headers.get("retry-after")) || 5;
    log("warn", "provider busy", { url: new URL(url).host, status, code: code?.slice(0, 40), retry_after: retry }); // capacity tracking
    return new HttpError(503, "busy", "The AI service is busy. Try again shortly.", retry);
  }
  if (status === 401 || status === 403) log("error", "provider rejected the gateway credentials", { url: new URL(url).host, status });
  else log("warn", "provider error", { url: new URL(url).host, status });
  return new HttpError(502, "upstream_unavailable", "The AI service is unavailable. Try again shortly.");
}

/**
 * Provider calls over connections kept open between requests. The provider is ~155 ms away and keeps idle connections
 * for at least 65 s (measured 2026-12-08), but Node's built-in fetch drops them after 4 s, so a user who pauses longer
 * than that paid a fresh TCP + TLS handshake (+~330 ms) on the next call. 30 s keeps a wide margin under the provider's
 * window, so a reused connection is never one the provider is about to close (a POST on it would fail, not retry).
 */
const providerAgent = new Agent({ keepAliveTimeout: 30_000, keepAliveMaxTimeout: 30_000, connect: { timeout: 10_000 } });
const keepAliveFetch = ((url: string, init?: RequestInit) =>
  undiciFetch(url, { ...(init as UndiciRequestInit), dispatcher: providerAgent })) as unknown as typeof fetch;

export function createUpstream(key: string, log: Logger, fetchImpl: typeof fetch = keepAliveFetch): Upstream {
  async function raw(url: string, request: UpstreamRequest = {}): Promise<Response> {
    const timeout = AbortSignal.timeout(request.timeoutMs ?? 30_000);
    const signal = request.signal ? AbortSignal.any([timeout, request.signal]) : timeout;
    const hasBody = request.body !== undefined;
    let response: Response;
    try {
      response = await fetchImpl(url, {
        method: request.method ?? (hasBody ? "POST" : "GET"),
        headers: {
          "X-NH-GPU-Key": key,
          Accept: request.accept ?? "application/json",
          ...(hasBody ? { "Content-Type": "application/json" } : {}),
        },
        body: hasBody ? JSON.stringify(request.body) : undefined,
        signal,
        // A redirect would resend the partner key to wherever it points; the provider never redirects.
        redirect: "error",
      });
    } catch (error) {
      if (timeout.aborted) throw new HttpError(504, "upstream_timeout", "The AI service took too long to answer.");
      if (request.signal?.aborted) throw error;
      log("warn", "provider unreachable", { url: new URL(url).host, error: errorTag(error) });
      throw new HttpError(502, "upstream_unavailable", "The AI service is unreachable. Try again shortly.");
    }
    if (!response.ok) throw await mapFailure(response, log, url);
    return response;
  }

  return {
    raw,
    async json(url, request) {
      const response = await raw(url, request);
      try {
        return (await response.json()) as unknown;
      } catch {
        throw providerAnswered(new HttpError(502, "upstream_unavailable", "The AI service sent an unreadable answer."));
      }
    },
  };
}
