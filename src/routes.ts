import type { IncomingMessage, ServerResponse } from "node:http";
import type { Platform, SessionResponse, TranslateResponse } from "../contract/api.ts";
import { bearerToken, PLATFORMS, signToken, type TokenClaims, verifyToken } from "./auth.ts";
import { cacheKey, type LruCache, SingleFlight } from "./cache.ts";
import { type Catalog, normalizeCode } from "./catalog.ts";
import type { Config } from "./config.ts";
import { badRequest, errorBody, HttpError } from "./errors.ts";
import { once } from "node:events";
import { clientIp, fingerprint, readJson, sendJson } from "./http.ts";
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
  translateCharsPerClient: KeyedBudget;
  ttsCharsPerClient: KeyedBudget;
}

/** Finished TTS audio, replayed byte for byte on a hit. */
export interface CachedAudio {
  body: Buffer;
  contentType: string;
  voice: string;
}

export interface Caches {
  translations: LruCache<TranslateResponse>;
  speech: LruCache<CachedAudio>;
}

/** Filled by the routes for the request log (app.ts) and the Server-Timing header. */
export interface RequestTiming {
  /** performance.now() when the request arrived. */
  started: number;
  /** Provider time: the whole answer for JSON, time to the first byte (response headers) for streams. */
  upstreamMs?: number;
  /** hit: served from the cache; shared: joined an identical in-flight provider call; miss: called the provider. */
  cache?: "hit" | "shared" | "miss";
}

interface Deps {
  config: Config;
  catalog: Catalog;
  upstream: Upstream;
  limiters: Limiters;
  budgets: Budgets;
  caches: Caches;
  log: Logger;
}

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
const DESIGN_INSTRUCTIONS = "A calm, clear, natural speaking voice.";
const STREAM_ERROR = `event: error\ndata: ${JSON.stringify(errorBody("upstream_unavailable", "The translation stream was interrupted."))}`;

const MAX_STREAM_EVENT_CHARS = 256 * 1024; // far above any real delta or final result
const MAX_CACHED_AUDIO_BYTES = 1024 * 1024; // longer audio is streamed but not kept

const round = (ms: number) => Math.round(ms * 10) / 10;

/** `gw` is the gateway's whole time until the header is sent (provider included); `provider` is the provider's part. */
function serverTiming(timing: RequestTiming): Record<string, string> {
  return { "Server-Timing": `gw;dur=${round(performance.now() - timing.started)}, provider;dur=${timing.upstreamMs ?? 0}` };
}

/** Awaits a provider call and records how long it took. */
async function timed<T>(timing: RequestTiming, call: () => Promise<T>): Promise<T> {
  const start = performance.now();
  try {
    return await call();
  } finally {
    timing.upstreamMs = round(performance.now() - start);
  }
}

/** Approximate heap cost of a cached translation (UTF-16 strings plus object overhead). */
const resultBytes = (key: string, result: TranslateResponse) => (key.length + JSON.stringify(result).length) * 2 + 128;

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

/** Only a clean answer is worth keeping: an empty or number-unverified one may come out right on a retry. */
const cacheable = (result: TranslateResponse): boolean => result.numbers_verified && result.translation.trim().length > 0;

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

export function createRoutes({ config, catalog, upstream, limiters, budgets, caches, log }: Deps) {
  const translateFlights = new SingleFlight<TranslateResponse>();

  /** Global provider-spend ceiling: once spent, answer busy instead of calling the provider. */
  function spend(budget: Budget, amount: number, name: string): void {
    const wait = budget.spend(amount);
    if (wait === 0) return;
    log("warn", "budget exhausted", { budget: name, retry_after: wait });
    throw new HttpError(503, "busy", "The service is at its usage limit. Try again later.", wait);
  }

  /** Per-client or per-address share of the provider budget: a 429 for that key only. */
  function spendShare(budget: KeyedBudget, key: string, amount: number): void {
    const wait = budget.spend(key, amount);
    if (wait > 0) throw new HttpError(429, "rate_limited", "Usage limit reached for now. Try again later.", wait);
  }

  /** Only provider calls spend budgets: cache hits and shared in-flight calls are free (they still passed the rate limits). */
  function spendChars(perClient: KeyedBudget, perIp: KeyedBudget, global: Budget, name: string, claims: TokenClaims, ip: string, amount: number): void {
    // Keyed fingerprints, not raw addresses or client ids: these keys are persisted to Postgres (budget_windows).
    spendShare(perClient, fingerprint(config.tokenSecret, `client:${claims.sub}`), amount);
    spendShare(perIp, fingerprint(config.tokenSecret, ip), amount);
    spend(global, amount, name);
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

  /** One provider call for a JSON translation; the result is cached for identical later requests. */
  async function fetchTranslation(key: string, body: object, context: ResultContext, signal: AbortSignal): Promise<TranslateResponse> {
    const data = (await upstream.json(`${config.upstream.ai}/v1/translate`, { body, signal })) as Record<string, unknown>;
    if (typeof data.translation !== "string") throw new HttpError(502, "upstream_unavailable", "The AI service sent an unexpected answer.");
    const result = Object.freeze(translateResult(data, data.translation, context));
    if (cacheable(result)) caches.translations.set(key, result, resultBytes(key, result));
    return result;
  }

  const sseHeaders = (timing: RequestTiming) => ({
    "Content-Type": "text/event-stream; charset=utf-8",
    "Cache-Control": "no-store",
    Connection: "keep-alive",
    "X-Accel-Buffering": "no",
    "X-Content-Type-Options": "nosniff",
    ...serverTiming(timing),
  });

  async function translate(req: IncomingMessage, res: ServerResponse, claims: TokenClaims, ip: string, timing: RequestTiming) {
    const body = await readJson(req, 32 * 1024);
    const input = text(body.text, "text", 5000);
    const target = await translateCode(text(body.target, "target", 20), "target");
    const sourceRaw = optional(body.source, "source", 20);
    const source = sourceRaw && sourceRaw !== "auto" ? await translateCode(sourceRaw, "source") : undefined;
    const stream = (req.headers.accept ?? "").includes("text/event-stream");
    const upstreamBody = { text: input, target, ...(source ? { source } : {}) };
    // Per client: a shared cache would let anyone confirm, by timing, that someone else translated an exact text.
    const key = cacheKey([claims.sub, source ?? "auto", target, input]);
    const codes = new Set((await catalog.languages()).filter((l) => l.translate).map((l) => l.code)); // cached catalog
    const context: ResultContext = { target, inputLength: input.length, codes };
    const signal = clientAbort(res);

    // Same language on both sides: nothing to translate. The provider answers 503 translation_unavailable for these
    // (82% of 50 audit calls), which reached users as an error; answer with the text itself, without a provider call.
    let result = source === target ? Object.freeze({ translation: input, source, target, numbers_verified: true, characters: input.length }) : caches.translations.get(key);
    if (source === target) {
      timing.cache = "hit";
      timing.upstreamMs = 0;
    } else if (result) {
      timing.cache = "hit";
      timing.upstreamMs = 0;
    } else if (!stream || translateFlights.has(key)) {
      // JSON requests, and streams that find an identical JSON call in flight, share one provider call.
      timing.cache = translateFlights.has(key) ? "shared" : "miss";
      if (timing.cache === "miss") spendChars(budgets.translateCharsPerClient, budgets.translateCharsPerIp, budgets.translateChars, "translate", claims, ip, input.length);
      result = await timed(timing, () => translateFlights.run(key, signal, (shared) => fetchTranslation(key, upstreamBody, context, shared)));
    }
    if (result) {
      if (!stream) return sendJson(res, 200, result, serverTiming(timing));
      // The same events a provider stream produces, in one write: the whole text as one delta, then the final result.
      res.writeHead(200, sseHeaders(timing));
      res.end(`data: ${JSON.stringify({ delta: result.translation })}\n\ndata: ${JSON.stringify({ done: true, ...result })}\n\n`);
      return;
    }

    timing.cache = "miss";
    spendChars(budgets.translateCharsPerClient, budgets.translateCharsPerIp, budgets.translateChars, "translate", claims, ip, input.length);
    const response = await timed(timing, () =>
      upstream.raw(`${config.upstream.ai}/v1/translate`, { body: { ...upstreamBody, stream: true }, signal, accept: "text/event-stream" }),
    );
    res.writeHead(200, sseHeaders(timing));
    try {
      // The provider's SSE events already match the contract (delta / done); each event is forwarded as soon as it is complete.
      const decoder = new TextDecoder();
      let pending = "";
      let ended = false; // a done or error event has been sent; later provider events are ignored
      const forward = (block: string) => {
        if (ended) return;
        const event = cleanEvent(block, context);
        if (!event) return;
        const done = event.startsWith('data: {"done":true');
        ended = done || event === STREAM_ERROR;
        res.write(`${event}\n\n`);
        if (done) {
          // The final event carries the whole translation, rebuilt from contract fields, so it is safe to replay.
          const { done: _, ...final } = JSON.parse(event.slice(6)) as TranslateResponse & { done: true };
          const frozen = Object.freeze(final);
          if (cacheable(frozen)) caches.translations.set(key, frozen, resultBytes(key, frozen));
        }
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
  }

  async function voices(url: URL, res: ServerResponse) {
    const language = url.searchParams.get("language");
    const all = await catalog.voices();
    const code = language ? normalizeCode(language) : null;
    sendJson(res, 200, { data: code ? all.filter((v) => v.languages.includes(code)) : all });
  }

  async function tts(req: IncomingMessage, res: ServerResponse, claims: TokenClaims, ip: string, timing: RequestTiming) {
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
    // The design voice only when the provider still lists it for this language (it was withdrawn on 2026-12-09).
    const voice = requestedVoice ?? language.tts.default_voice ?? (language.tts.voices.includes("design") ? "design" : null);
    if (!voice) throw new HttpError(400, "unsupported_language", "Text-to-speech does not support this language.");
    const design = voice === "design";
    const upstreamBody = { input, voice, ...(design ? { instructions: instructions ?? DESIGN_INSTRUCTIONS } : {}) };
    const contentType = format === "wav" ? "audio/wav" : "audio/mpeg";
    const audioHeaders = (length: string | null): Record<string, string> => ({
      "Content-Type": contentType,
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      "X-Voice": voice,
      ...(length ? { "Content-Length": length } : {}),
      ...serverTiming(timing),
    });
    // Everything that shapes the audio: voice, format, language and, for the design voice, its instructions.
    const key = cacheKey([claims.sub, voice, format, language.code, upstreamBody]); // per client, as for translations
    const hit = caches.speech.get(key);
    if (hit) {
      timing.cache = "hit";
      timing.upstreamMs = 0;
      res.writeHead(200, { ...audioHeaders(String(hit.body.length)), "Content-Type": hit.contentType, "X-Voice": hit.voice });
      res.end(hit.body);
      return;
    }

    timing.cache = "miss";
    spendChars(budgets.ttsCharsPerClient, budgets.ttsCharsPerIp, budgets.ttsChars, "tts", claims, ip, input.length);
    const route = format === "wav" ? "/tts" : "/v1/audio/speech";
    const signal = clientAbort(res);
    const response = await timed(timing, () =>
      upstream.raw(`${config.upstream.tts}${route}`, {
        body: upstreamBody,
        // The design voice (VoxCPM2) loads on demand and can take ~35 s on a cold start.
        timeoutMs: design ? 90_000 : 30_000,
        signal,
        accept: format === "wav" ? "audio/wav" : "audio/mpeg",
      }),
    );
    // A provider error page or JSON with status 200 must not reach clients labelled as audio.
    const providerType = response.headers.get("content-type");
    if (providerType && !/^(audio\/|application\/octet-stream)/i.test(providerType)) {
      log("warn", "provider sent non-audio speech", { content_type: providerType.slice(0, 40) });
      await response.body?.cancel();
      throw new HttpError(502, "upstream_unavailable", "The speech service sent an unexpected answer.");
    }
    res.writeHead(200, audioHeaders(response.headers.get("content-length")));
    // Each chunk goes to the client as it arrives (no buffering); a copy is kept only while the audio is small enough.
    let kept: Uint8Array[] | null = [];
    let size = 0;
    for await (const chunk of response.body ?? []) {
      // Backpressure: a slow reader pauses the provider stream instead of making the gateway buffer the whole audio.
      if (!res.write(chunk)) await once(res, "drain", { signal });
      size += chunk.byteLength;
      if (kept && size <= MAX_CACHED_AUDIO_BYTES) kept.push(chunk);
      else kept = null;
    }
    res.end();
    // Reached only when the provider stream completed (an abort or a broken stream throws above).
    // Keep only real, complete audio: an audio content type and, when the provider declared it, the full length.
    const declared = Number(response.headers.get("content-length") ?? NaN);
    const complete = Number.isNaN(declared) || declared === size;
    const isAudio = (response.headers.get("content-type") ?? "audio/").startsWith("audio/");
    if (kept && size > 0 && complete && isAudio) caches.speech.set(key, { body: Buffer.concat(kept, size), contentType, voice }, size + key.length * 2 + 256);
  }

  return async function handle(req: IncomingMessage, res: ServerResponse, timing: RequestTiming): Promise<void> {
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

    const ip = clientIp(req, config.trustProxyHops);
    // Before authentication: a flood of bad tokens is throttled per address like any other traffic.
    limit(limiters.requestsPerIp, ip);
    const claims = authenticate(req);
    limit(limiters.requestsPerClient, claims.sub);
    switch (route) {
      case "GET /v1/languages": {
        const data = await timed(timing, () => catalog.languages()); // 0 ms while the catalog is warm
        return sendJson(res, 200, { data }, serverTiming(timing));
      }
      case "POST /v1/translate":
        return translate(req, res, claims, ip, timing);
      case "GET /v1/tts/voices":
        return voices(url, res);
      case "POST /v1/tts":
        return tts(req, res, claims, ip, timing);
      default:
        throw new HttpError(404, "not_found", "No such route.");
    }
  };
}
