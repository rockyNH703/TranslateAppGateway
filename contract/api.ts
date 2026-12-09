/**
 * TranslateApp gateway API v1: the one contract shared by the web/desktop client (F:\TanslateAppWebWinMacos)
 * and the mobile client (F:\TranslateAppAndroidIOS). JSON fields are snake_case, matching the provider.
 * Breaking changes need a new version (/v2) and a HANDOFF.md entry in .claude-coordination.
 *
 * Auth: every /v1 route needs `Authorization: Bearer <token>` (GET /v1/languages and /v1/tts/voices included; only
 * /healthz and /readyz are public). Tokens are the auth service's account JWTs; while the transition switch
 * LEGACY_SESSIONS is on, POST /v1/session still issues anonymous tokens (15 min), afterwards it answers 410 gone.
 * An account token is accepted only while its login session (claim sid) is active: after a sign-out or revocation the
 * gateway answers 401 unauthorized ("Session ended. Sign in again.") within 30 s; sign in again, do not just refresh.
 * WebSocket auth: subprotocols ["verba.v1", "bearer.<token>"] (browsers, React Native), or the first message
 * {type:"auth", token} within 5 s. The server always selects "verba.v1", so clients must offer it.
 */

export type Platform = "web" | "windows" | "macos" | "android" | "ios";

/**
 * POST /v1/session (no auth; legacy, only while LEGACY_SESSIONS is on, else 410 gone). client_id: a UUID generated
 * once per install and persisted.
 */
export interface SessionRequest {
  client_id: string;
  platform: Platform;
  app_version?: string;
}

/** 201. Refresh by calling /v1/session again when under 60 s remain, or once after a 401 token_expired. */
export interface SessionResponse {
  token: string;
  token_type: "Bearer";
  expires_in: number;
  /** ISO 8601. */
  expires_at: string;
}

/** GET /v1/languages. Codes are provider codes: en hi es fr zh de ar pt ru ko it nl vi translate. */
export interface LanguageInfo {
  code: string;
  name: string;
  translate: boolean;
  asr: { locale: string; auto_detect: boolean } | null;
  tts: { default_voice: string | null; voices: string[] } | null;
}
export interface LanguagesResponse {
  data: LanguageInfo[];
}

/**
 * POST /v1/translate. Codes may be app codes ("pt-BR", "zh-Hans", "en-US"): the gateway maps them to the
 * provider code (base language). Omit source (or send "auto") to auto-detect; the provider does not report the
 * detected language, so `source` is then null.
 * Streaming: send `Accept: text/event-stream` -> `data: {"delta":"..."}` events, then
 * `data: {"done":true, ...TranslateResponse}`; a failure mid-stream arrives as `event: error` + ErrorResponse.
 */
export interface TranslateRequest {
  text: string;
  target: string;
  source?: string;
}
export interface TranslateResponse {
  translation: string;
  source: string | null;
  target: string;
  numbers_verified: boolean;
  characters: number;
}
export type TranslateStreamEvent = { delta: string } | ({ done: true } & TranslateResponse);

/** GET /v1/tts/voices?language=xx */
export interface Voice {
  id: string;
  name: string;
  gender: string | null;
  languages: string[];
  default_for: string[];
  engine: string;
  /** True when the voice accepts free-text `instructions` (the "design" voice). */
  instructions: boolean;
}
export interface VoicesResponse {
  data: Voice[];
}

/**
 * POST /v1/tts -> complete audio body (audio/mpeg for mp3, audio/wav for wav), header X-Voice = voice used.
 * Voice routing: the requested voice (must speak the language), else the language's default voice, else
 * "design" (VoxCPM2) with neutral instructions when the provider lists it for the language (~35 s cold start).
 * The provider withdrew "design" on 2026-12-09: languages with no voice (zh, ar, ru, ko, it, nl, vi) have `tts: null`
 * in GET /v1/languages and POST /v1/tts answers 400 unsupported_language for them. Check `tts` before offering Listen.
 */
export interface TtsRequest {
  text: string;
  language: string;
  voice?: string;
  instructions?: string;
  format?: "mp3" | "wav";
}

export type ErrorCode =
  | "bad_request"
  | "unsupported_language"
  /** 401: no, malformed, forged or wrongly signed token, an ended anonymous session, or a signed-out/revoked login session. */
  | "unauthorized"
  | "token_expired"
  | "payload_too_large"
  | "rate_limited"
  | "busy"
  | "upstream_unavailable"
  | "upstream_timeout"
  | "not_found"
  /** 410 from POST /v1/session once anonymous sessions are switched off (accounts are required). */
  | "gone"
  /**
   * 503: the gateway cannot verify sign-in right now (signing keys not loaded yet, or the login session cannot be checked
   * and was not confirmed in the last 5 minutes); retry after Retry-After (5 s). Not a reason to sign out.
   */
  | "auth_unavailable"
  | "internal_error";

/** Every HTTP error. 429 and 503 also carry a Retry-After header (seconds). */
export interface ErrorResponse {
  error: { code: ErrorCode; message: string; retry_after?: number };
}

/**
 * WS /v1/asr/realtime?language=<code or locale, optional>
 * Audio: PCM16 little-endian, mono, 16 kHz. Send binary frames (preferred; 20-1000 ms each, <= 32000 bytes) or
 * {type:"audio", audio:<base64>}. Auto-detect works for en, hi, es, fr; pin other languages with `language`.
 * Stream the microphone continuously, silence included: a session with no audio for idleTimeoutSeconds, or with less
 * than a quarter of real-time audio over that window, is closed with `idle_timeout`.
 */
export type AsrClientMessage =
  | { type: "auth"; token: string }
  | { type: "audio"; audio: string }
  | { type: "commit" }
  | { type: "language"; language: string };

export type AsrServerMessage =
  | { type: "ready"; sample_rate: 16000; format: "pcm16"; language: string | null }
  /** The whole current utterance so far; replaces the previous partial with the same utterance_id. */
  | { type: "partial"; utterance_id: number; text: string }
  /** The utterance is finished; empty finals are never sent. */
  | { type: "final"; utterance_id: number; text: string }
  /** After {type:"commit"}: all audio sent so far has been processed. */
  | { type: "committed" }
  | { type: "error"; code: ErrorCode | "idle_timeout" | "max_duration"; message: string };

/**
 * Close codes: normal/idle/max duration, auth or policy, upstream failure (also auth_unavailable), busy (retry later),
 * and sessionEnded: the account's login session was signed out, revoked or expired while the socket was open (checked
 * every 30 s); sign in again before reconnecting.
 */
export const ASR_CLOSE = { normal: 1000, policy: 1008, upstream: 1011, busy: 1013, sessionEnded: 4401 } as const;

/** Limits clients should respect (the gateway enforces them). */
export const ASR_LIMITS = {
  sampleRate: 16000,
  maxFrameBytes: 32000,
  idleTimeoutSeconds: 20,
  maxSessionSeconds: 600,
  sessionsPerClient: 1,
} as const;
