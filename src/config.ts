import { hkdfSync } from "node:crypto";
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
  /** How often an open speech session's login session is re-checked (account tokens). */
  asrSessionRecheckMs: number;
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

/** Verification of the auth service's tokens (Ed25519 JWTs, keys from its JWKS); null = not configured yet. */
export interface AuthConfig {
  jwksUrl: string;
  issuer: string;
  audience: string;
}

export interface Config {
  port: number;
  host: string;
  ollalinkKey: string;
  /** Signs legacy anonymous sessions only. */
  tokenSecret: Buffer;
  /** Keys the address and client fingerprints in logs and budgets; derived, so it never equals the token secret. */
  logKey: Buffer;
  tokenTtlSeconds: number;
  /** Legacy anonymous HS256 sessions (POST /v1/session): on during the P1 transition, off once accounts are mandatory. */
  legacySessions: boolean;
  auth: AuthConfig | null;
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

function bool(env: Env, name: string, fallback: boolean): boolean {
  const raw = env[name]?.trim().toLowerCase();
  if (!raw) return fallback;
  if (raw === "true" || raw === "1") return true;
  if (raw === "false" || raw === "0") return false;
  throw new Error(`${name} must be true or false`);
}

/** The JWKS must come over TLS (it decides who is signed in), except from a local or compose-internal host in tests and dev. */
function authConfig(env: Env): AuthConfig | null {
  const jwksUrl = env.AUTH_JWKS_URL?.trim();
  if (!jwksUrl) return null;
  let url: URL;
  try {
    url = new URL(jwksUrl);
  } catch {
    throw new Error("AUTH_JWKS_URL must be a URL");
  }
  const internal = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname) || !url.hostname.includes(".");
  const insecureAllowed = env.ALLOW_INSECURE_UPSTREAM?.trim() === "true" || internal;
  if (url.protocol !== "https:" && !(url.protocol === "http:" && insecureAllowed)) {
    throw new Error("AUTH_JWKS_URL must use https:// (http:// only for a local or compose-internal host)");
  }
  const issuer = env.AUTH_ISSUER?.trim();
  if (!issuer) throw new Error("AUTH_ISSUER is required with AUTH_JWKS_URL");
  return { jwksUrl, issuer, audience: env.AUTH_AUDIENCE?.trim() || "verba-gateway" };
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
  const auth = authConfig(env);
  const legacySessions = bool(env, "LEGACY_SESSIONS", true);
  if (!legacySessions && !auth) throw new Error("LEGACY_SESSIONS=false needs AUTH_JWKS_URL, or no request could ever be authenticated");
  return {
    port: int(env, "PORT", 8787, 0, 65535),
    host: env.HOST?.trim() || "0.0.0.0",
    ollalinkKey: partnerKey(env),
    tokenSecret: Buffer.from(tokenSecret, "utf8"),
    logKey: Buffer.from(hkdfSync("sha256", tokenSecret, "", "verba/log-fingerprint/v1", 32)),
    legacySessions,
    auth,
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
      asrSessionRecheckMs: int(env, "ASR_SESSION_RECHECK_MS", 30_000, 100, 300_000),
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
