import { readFileSync } from "node:fs";

export interface Limits {
  sessionsPerIpPerMinute: number;
  requestsPerClientPerMinute: number;
  requestsPerIpPerMinute: number;
  ttsPerClientPerMinute: number;
  asrConnectsPerClientPerMinute: number;
  maxAsrSessions: number;
  /** Pre-opened provider sockets (0 = off); they count toward maxAsrSessions. */
  asrWarmPool: number;
  asrWarmPoolMaxIdleSeconds: number;
  asrIdleSeconds: number;
  asrMaxSeconds: number;
  asrAuthTimeoutMs: number;
  asrConnectsPerIpPerMinute: number;
  asrSocketsPerIp: number;
  ttsPerIpPerMinute: number;
  translateCharsPerHour: number;
  ttsCharsPerHour: number;
  translateCharsPerIpPerHour: number;
  ttsCharsPerIpPerHour: number;
  translateCharsPerClientPerHour: number;
  ttsCharsPerClientPerHour: number;
}

export interface Config {
  port: number;
  host: string;
  ollalinkKey: string;
  tokenSecret: Buffer;
  tokenTtlSeconds: number;
  /** Postgres for budgets that survive restarts and audit counts; null = in-memory only (dev, tests). */
  databaseUrl: string | null;
  allowedOrigins: Set<string>;
  /** Reverse proxies in front of the gateway that append to X-Forwarded-For (0 = use the socket address). */
  trustProxyHops: number;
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

/** A secret from NAME, or from the file named by NAME_FILE (container secrets). Messages never contain the value. */
function secret(env: Env, name: string): string {
  const file = env[`${name}_FILE`]?.trim();
  if (!file) return (env[name] ?? "").trim();
  const value = readFileSync(file, "utf8").trim();
  // A configured but empty file is a broken deploy, not "feature off" (I9-5).
  if (!value) throw new Error(`${name}_FILE points to an empty file`);
  return value;
}

function partnerKey(env: Env): string {
  const key = secret(env, "OLLALINK_API_KEY");
  if (!key) throw new Error("OLLALINK_API_KEY (or OLLALINK_API_KEY_FILE) is required");
  return key;
}

/** Upstreams receive the partner key with every request, so they must use TLS unless a test explicitly allows otherwise. */
function upstreamUrl(env: Env, name: string, fallback: string, secure: "https:" | "wss:"): string {
  const value = env[name]?.trim() || fallback;
  let protocol: string;
  try {
    protocol = new URL(value).protocol;
  } catch {
    throw new Error(`${name} must be a URL`);
  }
  const insecure = secure === "https:" ? "http:" : "ws:";
  if (protocol === secure || (protocol === insecure && env.ALLOW_INSECURE_UPSTREAM?.trim() === "true")) return value;
  throw new Error(`${name} must use ${secure.slice(0, -1)}:// because the partner key travels with every request`);
}

/** Reads and validates all configuration once at startup; a bad value stops the process with a clear message. */
export function loadConfig(env: Env = process.env): Config {
  const tokenSecret = secret(env, "GATEWAY_TOKEN_SECRET");
  if (tokenSecret.length < 32) throw new Error("GATEWAY_TOKEN_SECRET (or GATEWAY_TOKEN_SECRET_FILE) must be at least 32 characters");
  const databaseUrl = secret(env, "DATABASE_URL");
  const origins = (env.ALLOWED_ORIGINS ?? "http://localhost:5173,http://localhost:4173,tauri://localhost,http://tauri.localhost")
    .split(",")
    .map((o) => o.trim())
    .filter(Boolean);
  return {
    port: int(env, "PORT", 8787, 0, 65535),
    host: env.HOST?.trim() || "0.0.0.0",
    ollalinkKey: partnerKey(env),
    tokenSecret: Buffer.from(tokenSecret, "utf8"),
    databaseUrl: databaseUrl || null,
    tokenTtlSeconds: int(env, "TOKEN_TTL_SECONDS", 900, 60, 86_400),
    allowedOrigins: new Set(origins),
    trustProxyHops: int(env, "TRUST_PROXY_HOPS", env.TRUST_PROXY?.trim() === "true" ? 1 : 0, 0, 10),
    upstream: {
      ai: upstreamUrl(env, "OLLALINK_AI_URL", "https://ai.ollalink.com", "https:"),
      tts: upstreamUrl(env, "OLLALINK_TTS_URL", "https://gpu-tts.ollalink.com", "https:"),
      asrHttp: upstreamUrl(env, "OLLALINK_ASR_HTTP_URL", "https://gpu-asr.ollalink.com", "https:"),
      asrWs: upstreamUrl(env, "OLLALINK_ASR_WS_URL", "wss://gpu-asr.ollalink.com/v1/audio/transcriptions/realtime", "wss:"),
    },
    limits: {
      sessionsPerIpPerMinute: int(env, "SESSIONS_PER_IP_PER_MINUTE", 10, 1, 10_000),
      requestsPerClientPerMinute: int(env, "REQUESTS_PER_CLIENT_PER_MINUTE", 60, 1, 100_000),
      requestsPerIpPerMinute: int(env, "REQUESTS_PER_IP_PER_MINUTE", 300, 1, 1_000_000),
      ttsPerClientPerMinute: int(env, "TTS_PER_CLIENT_PER_MINUTE", 20, 1, 10_000),
      asrConnectsPerClientPerMinute: int(env, "ASR_CONNECTS_PER_CLIENT_PER_MINUTE", 6, 1, 1_000),
      maxAsrSessions: int(env, "MAX_ASR_SESSIONS", 40, 1, 48),
      asrWarmPool: int(env, "ASR_WARM_POOL", 1, 0, 4),
      // Below the provider's own idle timeout, so a pooled socket is replaced before the provider drops it.
      asrWarmPoolMaxIdleSeconds: int(env, "ASR_WARM_POOL_MAX_IDLE_SECONDS", 45, 1, 600),
      asrIdleSeconds: int(env, "ASR_IDLE_SECONDS", 20, 5, 600),
      asrMaxSeconds: int(env, "ASR_MAX_SECONDS", 600, 10, 7_200),
      asrAuthTimeoutMs: int(env, "ASR_AUTH_TIMEOUT_MS", 5000, 100, 60_000),
      // client_id is chosen by the client, so per-IP limits and global budgets are the binding ones.
      asrConnectsPerIpPerMinute: int(env, "ASR_CONNECTS_PER_IP_PER_MINUTE", 30, 1, 10_000),
      asrSocketsPerIp: int(env, "ASR_SOCKETS_PER_IP", 4, 1, 1_000),
      ttsPerIpPerMinute: int(env, "TTS_PER_IP_PER_MINUTE", 60, 1, 100_000),
      // Provider spend ceilings for the whole gateway; tune to the OllaLink plan.
      translateCharsPerHour: int(env, "TRANSLATE_CHARS_PER_HOUR", 2_000_000, 1, 1_000_000_000),
      ttsCharsPerHour: int(env, "TTS_CHARS_PER_HOUR", 500_000, 1, 1_000_000_000),
      // So one address cannot spend the whole global budget and lock everyone else out.
      translateCharsPerIpPerHour: int(env, "TRANSLATE_CHARS_PER_IP_PER_HOUR", 100_000, 1, 1_000_000_000),
      ttsCharsPerIpPerHour: int(env, "TTS_CHARS_PER_IP_PER_HOUR", 30_000, 1, 1_000_000_000),
      // So one user behind a shared address (NAT, office) cannot spend that address's whole share; rotating client ids is
      // still capped by the per-address and global budgets.
      translateCharsPerClientPerHour: int(env, "TRANSLATE_CHARS_PER_CLIENT_PER_HOUR", 25_000, 1, 1_000_000_000),
      ttsCharsPerClientPerHour: int(env, "TTS_CHARS_PER_CLIENT_PER_HOUR", 8_000, 1, 1_000_000_000),
    },
  };
}
