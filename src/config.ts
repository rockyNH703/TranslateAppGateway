import { readFileSync } from "node:fs";

export interface Limits {
  sessionsPerIpPerMinute: number;
  requestsPerClientPerMinute: number;
  requestsPerIpPerMinute: number;
  ttsPerClientPerMinute: number;
  asrConnectsPerClientPerMinute: number;
  maxAsrSessions: number;
  asrIdleSeconds: number;
  asrMaxSeconds: number;
  asrAuthTimeoutMs: number;
}

export interface Config {
  port: number;
  host: string;
  ollalinkKey: string;
  tokenSecret: Buffer;
  tokenTtlSeconds: number;
  allowedOrigins: Set<string>;
  trustProxy: boolean;
  upstream: { ai: string; tts: string; asrHttp: string; asrWs: string };
  limits: Limits;
}

type Env = Record<string, string | undefined>;

function int(env: Env, name: string, fallback: number, min: number, max: number): number {
  const raw = env[name]?.trim();
  if (!raw) return fallback;
  const value = Number(raw);
  if (!Number.isInteger(value) || value < min || value > max) throw new Error(`${name} must be an integer from ${min} to ${max}`);
  return value;
}

function partnerKey(env: Env): string {
  const file = env.OLLALINK_API_KEY_FILE?.trim();
  const key = (file ? readFileSync(file, "utf8") : env.OLLALINK_API_KEY ?? "").trim();
  if (!key) throw new Error("OLLALINK_API_KEY (or OLLALINK_API_KEY_FILE) is required");
  return key;
}

/** Reads and validates all configuration once at startup; a bad value stops the process with a clear message. */
export function loadConfig(env: Env = process.env): Config {
  const secret = env.GATEWAY_TOKEN_SECRET?.trim() ?? "";
  if (secret.length < 32) throw new Error("GATEWAY_TOKEN_SECRET must be at least 32 characters");
  const origins = (env.ALLOWED_ORIGINS ?? "http://localhost:5173,http://localhost:4173,tauri://localhost,http://tauri.localhost")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
  return {
    port: int(env, "PORT", 8787, 0, 65535),
    host: env.HOST?.trim() || "0.0.0.0",
    ollalinkKey: partnerKey(env),
    tokenSecret: Buffer.from(secret, "utf8"),
    tokenTtlSeconds: int(env, "TOKEN_TTL_SECONDS", 900, 60, 86_400),
    allowedOrigins: new Set(origins),
    trustProxy: env.TRUST_PROXY?.trim() === "true",
    upstream: {
      ai: env.OLLALINK_AI_URL?.trim() || "https://ai.ollalink.com",
      tts: env.OLLALINK_TTS_URL?.trim() || "https://gpu-tts.ollalink.com",
      asrHttp: env.OLLALINK_ASR_HTTP_URL?.trim() || "https://gpu-asr.ollalink.com",
      asrWs: env.OLLALINK_ASR_WS_URL?.trim() || "wss://gpu-asr.ollalink.com/v1/audio/transcriptions/realtime",
    },
    limits: {
      sessionsPerIpPerMinute: int(env, "SESSIONS_PER_IP_PER_MINUTE", 10, 1, 10_000),
      requestsPerClientPerMinute: int(env, "REQUESTS_PER_CLIENT_PER_MINUTE", 60, 1, 100_000),
      requestsPerIpPerMinute: int(env, "REQUESTS_PER_IP_PER_MINUTE", 300, 1, 1_000_000),
      ttsPerClientPerMinute: int(env, "TTS_PER_CLIENT_PER_MINUTE", 20, 1, 10_000),
      asrConnectsPerClientPerMinute: int(env, "ASR_CONNECTS_PER_CLIENT_PER_MINUTE", 6, 1, 1_000),
      maxAsrSessions: int(env, "MAX_ASR_SESSIONS", 40, 1, 48),
      asrIdleSeconds: int(env, "ASR_IDLE_SECONDS", 20, 5, 600),
      asrMaxSeconds: int(env, "ASR_MAX_SECONDS", 600, 10, 7_200),
      asrAuthTimeoutMs: int(env, "ASR_AUTH_TIMEOUT_MS", 5000, 100, 60_000),
    },
  };
}
