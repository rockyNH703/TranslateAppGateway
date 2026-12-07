import type { IncomingMessage, ServerResponse } from "node:http";
import type { Platform, SessionResponse, TranslateResponse } from "../contract/api.ts";
import { bearerToken, PLATFORMS, signToken, type TokenClaims, verifyToken } from "./auth.ts";
import { type Catalog, normalizeCode } from "./catalog.ts";
import type { Config } from "./config.ts";
import { badRequest, errorBody, HttpError } from "./errors.ts";
import { clientIp, readJson, sendJson } from "./http.ts";
import type { Budget, KeyedBudget, RateLimiter } from "./rateLimit.ts";
import type { Logger, Upstream } from "./upstream.ts";

export interface Limiters {
  sessionsPerIp: RateLimiter;
  requestsPerIp: RateLimiter;
  requestsPerClient: RateLimiter;
  ttsPerClient: RateLimiter;
  ttsPerIp: RateLimiter;
}

export interface Budgets {
  translateChars: Budget;
  ttsChars: Budget;
  translateCharsPerIp: KeyedBudget;
  ttsCharsPerIp: KeyedBudget;
}

interface Deps {
  config: Config;
  catalog: Catalog;
  upstream: Upstream;
  limiters: Limiters;
  budgets: Budgets;
  log: Logger;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DESIGN_INSTRUCTIONS = "A calm, clear, natural speaking voice.";
const STREAM_ERROR = `event: error\ndata: ${JSON.stringify(errorBody("upstream_unavailable", "The translation stream was interrupted."))}`;

const MAX_STREAM_EVENT_CHARS = 256 * 1024; // far above any real delta or final result

/** What a TranslateResponse needs besides the provider's answer. */
interface ResultContext {
  target: string;
  inputLength: number;
  /** Catalog codes of translation languages: the only values allowed in `source` and `target`. */
  codes: ReadonlySet<string>;
}

/** A provider language code as the catalog's code, or null when it is not a language the gateway knows. */
function catalogCode(value: unknown, codes: ReadonlySet<string>): string | null {
  if (typeof value !== "string") return null;
  const code = normalizeCode(value);
  return codes.has(code) ? code : null;
}

/** The contract's TranslateResponse, built only from known provider fields; codes must be catalog languages. */
function translateResult(data: Record<string, unknown>, translation: string, { target, inputLength, codes }: ResultContext): TranslateResponse {
  return {
    translation,
    source: catalogCode(data.source, codes),
    target: catalogCode(data.target, codes) ?? target,
    numbers_verified: data.numbers_verified === true,
    characters: typeof data.characters === "number" ? data.characters : inputLength,
  };
}

/**
 * Allowlist for provider SSE events: deltas and the final result are rebuilt from contract fields, error events become
 * the gateway's fixed error event, and anything else (comments, unknown events, non-JSON) is dropped, so provider text
 * never reaches clients. Returns null to drop.
 */
function cleanEvent(block: string, context: ResultContext): string | null {
  if (block.length > MAX_STREAM_EVENT_CHARS) return STREAM_ERROR; // a complete event can arrive in one network chunk
  const lines = block.split("\n");
  // Per the SSE spec the last `event:` line names the event.
  const event = lines.filter((line) => line.startsWith("event:")).at(-1)?.slice(6).trim().toLowerCase();
  if (event === "error") return STREAM_ERROR;
  const raw = lines
    .filter((line) => line.startsWith("data:"))
    .map((line) => line.slice(5).replace(/^ /, ""))
    .join("\n");
  let data: unknown;
  try {
    data = JSON.parse(raw);
  } catch {
    return null;
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) return null;
  const fields = data as Record<string, unknown>;
  if (typeof fields.delta === "string") return `data: ${JSON.stringify({ delta: fields.delta })}`;
  if (fields.done === true && typeof fields.translation === "string") {
    return `data: ${JSON.stringify({ done: true, ...translateResult(fields, fields.translation, context) })}`;
  }
  return "error" in fields || fields.type === "error" ? STREAM_ERROR : null;
}

function text(value: unknown, field: string, max: number): string {
  if (typeof value !== "string" || !value.trim()) throw badRequest(`\`${field}\` must be a non-empty string.`);
  if (value.length > max) throw new HttpError(413, "payload_too_large", `\`${field}\` is longer than ${max} characters.`);
  return value;
}

function optional(value: unknown, field: string, max: number): string | undefined {
  if (value === undefined || value === null || value === "") return undefined;
  return text(value, field, max);
}

function limit(limiter: RateLimiter, key: string): void {
  const wait = limiter.take(key);
  if (wait > 0) throw new HttpError(429, "rate_limited", "Too many requests. Slow down and retry.", wait);
}

export function createRoutes({ config, catalog, upstream, limiters, budgets, log }: Deps) {
  /** Global provider-spend ceiling: once spent, answer busy instead of calling the provider. */
  function spend(budget: Budget, amount: number, name: string): void {
    const wait = budget.spend(amount);
    if (wait === 0) return;
    log("warn", "budget exhausted", { budget: name, retry_after: wait });
    throw new HttpError(503, "busy", "The service is at its usage limit. Try again later.", wait);
  }

  /** Per-address share of the provider budget: a 429 for that address only. */
  function spendPerIp(budget: KeyedBudget, ip: string, amount: number): void {
    const wait = budget.spend(ip, amount);
    if (wait > 0) throw new HttpError(429, "rate_limited", "Usage limit reached for now. Try again later.", wait);
  }

  function authenticate(req: IncomingMessage): TokenClaims {
    const token = bearerToken(req.headers.authorization);
    if (!token) throw new HttpError(401, "unauthorized", "Send Authorization: Bearer <token> from POST /v1/session.");
    return verifyToken(token, config.tokenSecret);
  }

  /** Aborts the provider call when the client goes away, so abandoned requests do not burn capacity. */
  function clientAbort(res: ServerResponse): AbortSignal {
    const controller = new AbortController();
    res.on("close", () => {
      if (!res.writableFinished) controller.abort();
    });
    return controller.signal;
  }

  async function session(req: IncomingMessage, res: ServerResponse) {
    limit(limiters.sessionsPerIp, clientIp(req, config.trustProxyHops));
    const body = await readJson(req, 4096);
    if (typeof body.client_id !== "string" || !UUID.test(body.client_id)) throw badRequest("`client_id` must be a UUID.");
    if (!PLATFORMS.includes(body.platform as Platform)) throw badRequest(`\`platform\` must be one of: ${PLATFORMS.join(", ")}.`);
    optional(body.app_version, "app_version", 32);
    const { token, claims } = signToken({ sub: body.client_id.toLowerCase(), plt: body.platform as Platform }, config.tokenSecret, config.tokenTtlSeconds);
    const response: SessionResponse = {
      token,
      token_type: "Bearer",
      expires_in: config.tokenTtlSeconds,
      expires_at: new Date(claims.exp * 1000).toISOString(),
    };
    sendJson(res, 201, response);
  }

  async function translateCode(value: string, field: string): Promise<string> {
    const language = await catalog.language(value);
    if (!language?.translate) {
      const supported = (await catalog.languages()).filter((l) => l.translate).map((l) => l.code);
      throw new HttpError(400, "unsupported_language", `\`${field}\` must be one of: ${supported.join(", ")}.`);
    }
    return language.code;
  }

  async function translate(req: IncomingMessage, res: ServerResponse, ip: string) {
    const body = await readJson(req, 32 * 1024);
    const input = text(body.text, "text", 5000);
    const target = await translateCode(text(body.target, "target", 20), "target");
    const sourceRaw = optional(body.source, "source", 20);
    const source = sourceRaw && sourceRaw !== "auto" ? await translateCode(sourceRaw, "source") : undefined;
    const stream = (req.headers.accept ?? "").includes("text/event-stream");
    const upstreamBody = { text: input, target, ...(source ? { source } : {}), ...(stream ? { stream: true } : {}) };
    spendPerIp(budgets.translateCharsPerIp, ip, input.length);
    spend(budgets.translateChars, input.length, "translate");
    const codes = new Set((await catalog.languages()).filter((l) => l.translate).map((l) => l.code)); // cached catalog
    const context: ResultContext = { target, inputLength: input.length, codes };
    const signal = clientAbort(res);
    const url = `${config.upstream.ai}/v1/translate`;

    if (stream) {
      const response = await upstream.raw(url, { body: upstreamBody, signal, accept: "text/event-stream" });
      res.writeHead(200, {
        "Content-Type": "text/event-stream; charset=utf-8",
        "Cache-Control": "no-store",
        Connection: "keep-alive",
        "X-Accel-Buffering": "no",
        "X-Content-Type-Options": "nosniff",
      });
      try {
        // The provider's SSE events already match the contract (delta / done); each event is forwarded as soon as it is complete.
        const decoder = new TextDecoder();
        let pending = "";
        let ended = false; // a done or error event has been sent; later provider events are ignored
        const forward = (block: string) => {
          if (ended) return;
          const event = cleanEvent(block, context);
          if (!event) return;
          ended = event === STREAM_ERROR || event.startsWith('data: {"done":true');
          res.write(`${event}\n\n`);
        };
        // CRLF, CR and LF all end lines; a CR at the end of a chunk waits, its LF may be in the next one.
        const normalise = (text: string) => text.replace(/\r\n?/g, "\n");
        for await (const chunk of response.body ?? []) {
          pending += decoder.decode(chunk, { stream: true });
          const heldCr = pending.endsWith("\r");
          pending = normalise(heldCr ? pending.slice(0, -1) : pending) + (heldCr ? "\r" : "");
          for (let end = pending.indexOf("\n\n"); end !== -1; end = pending.indexOf("\n\n")) {
            forward(pending.slice(0, end));
            pending = pending.slice(end + 2);
          }
          if (ended || pending.length > MAX_STREAM_EVENT_CHARS) break; // stops reading the provider stream
        }
        if (!ended && pending.length <= MAX_STREAM_EVENT_CHARS && pending.trim()) forward(normalise(pending));
        // Truncated, oversized or never finished: clients always get a definite end.
        if (!ended && !signal.aborted) forward(STREAM_ERROR);
      } catch (error) {
        if (!signal.aborted) {
          log("warn", "translate stream interrupted", { error: (error as Error).message });
          res.write(`event: error\ndata: ${JSON.stringify(errorBody("upstream_unavailable", "The translation stream was interrupted."))}\n\n`);
        }
      }
      res.end();
      return;
    }

    const data = (await upstream.json(url, { body: upstreamBody, signal })) as Record<string, unknown>;
    if (typeof data.translation !== "string") throw new HttpError(502, "upstream_unavailable", "The AI service sent an unexpected answer.");
    sendJson(res, 200, translateResult(data, data.translation, context));
  }

  async function voices(url: URL, res: ServerResponse) {
    const language = url.searchParams.get("language");
    const all = await catalog.voices();
    const code = language ? normalizeCode(language) : null;
    sendJson(res, 200, { data: code ? all.filter((v) => v.languages.includes(code)) : all });
  }

  async function tts(req: IncomingMessage, res: ServerResponse, claims: TokenClaims, ip: string) {
    limit(limiters.ttsPerIp, ip);
    limit(limiters.ttsPerClient, claims.sub);
    const body = await readJson(req, 32 * 1024);
    const input = text(body.text, "text", 4000);
    const languageCode = text(body.language, "language", 20);
    const requestedVoice = optional(body.voice, "voice", 40);
    const instructions = optional(body.instructions, "instructions", 300);
    if (body.format !== undefined && body.format !== "mp3" && body.format !== "wav") throw badRequest("`format` must be mp3 or wav.");
    const format = body.format === "wav" ? "wav" : "mp3";

    const language = await catalog.language(languageCode);
    if (!language?.tts) throw new HttpError(400, "unsupported_language", "Text-to-speech does not support this language.");
    if (requestedVoice && !language.tts.voices.includes(requestedVoice)) {
      throw badRequest(`Voice "${requestedVoice}" does not speak ${language.name}. GET /v1/tts/voices?language=${language.code} lists the voices.`);
    }
    spendPerIp(budgets.ttsCharsPerIp, ip, input.length);
    spend(budgets.ttsChars, input.length, "tts");
    const voice = requestedVoice ?? language.tts.default_voice ?? "design";
    const design = voice === "design";
    const upstreamBody = { input, voice, ...(design ? { instructions: instructions ?? DESIGN_INSTRUCTIONS } : {}) };
    const route = format === "wav" ? "/tts" : "/v1/audio/speech";
    const response = await upstream.raw(`${config.upstream.tts}${route}`, {
      body: upstreamBody,
      // The design voice (VoxCPM2) loads on demand and can take ~35 s on a cold start.
      timeoutMs: design ? 90_000 : 30_000,
      signal: clientAbort(res),
      accept: format === "wav" ? "audio/wav" : "audio/mpeg",
    });
    const headers: Record<string, string> = {
      "Content-Type": format === "wav" ? "audio/wav" : "audio/mpeg",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Voice": voice,
    };
    const length = response.headers.get("content-length");
    if (length) headers["Content-Length"] = length;
    res.writeHead(200, headers);
    for await (const chunk of response.body ?? []) res.write(chunk);
    res.end();
  }

  return async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    let url: URL;
    try {
      url = new URL(req.url ?? "/", "http://gateway.local");
    } catch {
      throw badRequest("Malformed request target.");
    }
    const route = `${req.method} ${url.pathname}`;
    if (route === "GET /healthz") return sendJson(res, 200, { status: "ok" });
    if (route === "POST /v1/session") return session(req, res);
    if (!url.pathname.startsWith("/v1/")) throw new HttpError(404, "not_found", "No such route.");

    const claims = authenticate(req);
    const ip = clientIp(req, config.trustProxyHops);
    limit(limiters.requestsPerIp, ip);
    limit(limiters.requestsPerClient, claims.sub);
    switch (route) {
      case "GET /v1/languages":
        return sendJson(res, 200, { data: await catalog.languages() });
      case "POST /v1/translate":
        return translate(req, res, ip);
      case "GET /v1/tts/voices":
        return voices(url, res);
      case "POST /v1/tts":
        return tts(req, res, claims, ip);
      default:
        throw new HttpError(404, "not_found", "No such route.");
    }
  };
}
