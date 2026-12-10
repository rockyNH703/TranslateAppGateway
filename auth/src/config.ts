import { readFileSync } from "node:fs";

type Env = Record<string, string | undefined>;

/** ollastack: the owner's OllaStack Agent Mail service (production); capture: staging and tests only. */
export type EmailMode = "ollastack" | "capture";

export interface AuthServiceConfig {
  environment: "prod" | "staging" | "dev";
  port: number;
  host: string;
  /** The one origin the web app is served from, e.g. https://verba.example.com. Also the JWT issuer. */
  publicOrigin: string;
  /** Signs cookies and encrypts the JWT private keys at rest (>= 32 characters). */
  secret: string;
  /** Postgres login of role auth_rw (search_path auth); null = in-memory (tests only). */
  databaseUrl: string | null;
  audience: string;
  /**
   * Origins of Verba's own native apps (desktop webviews), trusted for CORS and origin checks; they authenticate with
   * a bearer session token instead of cookies. Mobile apps send no Origin. Web stays cookie-only.
   */
  nativeOrigins: string[];
  /** Google sign-in: web client id first, then the Android/iOS client ids accepted in native ID tokens. */
  google: { clientIds: string[]; clientSecret: string } | null;
  /** Sign in with Apple: the Services ID (web), team, key (.p8) and the app bundle ids accepted in native ID tokens. */
  apple: { servicesId: string; teamId: string; keyId: string; privateKey: string; bundleIds: string[] } | null;
  /** Account emails: OllaStack token (mail.agent send scope) and the sending mailbox; hourlyCap bounds all sends. */
  email: { mode: EmailMode; mailToken: string; mailboxId: string; hourlyCap: number };
}

/** A secret from NAME, or from the file named by NAME_FILE (container secrets). Messages never contain the value. */
function secret(env: Env, name: string): string {
  const file = env[`${name}_FILE`]?.trim();
  if (!file) return (env[name] ?? "").trim();
  const value = readFileSync(file, "utf8").trim();
  if (!value) throw new Error(`${name}_FILE points to an empty file`);
  return value;
}

function required(value: string, name: string): string {
  if (!value) throw new Error(`${name} is required`);
  return value;
}

/** Reads and validates all configuration once at startup; a bad value stops the process with a clear message. */
export function loadAuthConfig(env: Env = process.env): AuthServiceConfig {
  const environment = env.AUTH_ENVIRONMENT?.trim() || "dev";
  if (environment !== "prod" && environment !== "staging" && environment !== "dev") throw new Error("AUTH_ENVIRONMENT must be prod, staging or dev");

  const publicOrigin = required(env.PUBLIC_ORIGIN?.trim() ?? "", "PUBLIC_ORIGIN");
  let origin: URL;
  try {
    origin = new URL(publicOrigin);
  } catch {
    throw new Error("PUBLIC_ORIGIN must be a URL");
  }
  if (origin.origin !== publicOrigin) throw new Error("PUBLIC_ORIGIN must be an origin only (scheme://host[:port], no path)");
  if (environment === "prod" && origin.protocol !== "https:") throw new Error("PUBLIC_ORIGIN must use https:// in prod");

  const authSecret = required(secret(env, "BETTER_AUTH_SECRET"), "BETTER_AUTH_SECRET");
  if (authSecret.length < 32) throw new Error("BETTER_AUTH_SECRET must be at least 32 characters");

  const mode = (env.EMAIL_MODE?.trim() || "ollastack") as EmailMode;
  if (mode !== "ollastack" && mode !== "capture") throw new Error("EMAIL_MODE must be ollastack or capture");
  if (mode === "capture" && environment === "prod") throw new Error("EMAIL_MODE=capture is for staging and tests only");
  const mailToken = mode === "ollastack" ? required(secret(env, "OLLASTACK_MAIL_TOKEN"), "OLLASTACK_MAIL_TOKEN") : "";
  const mailboxId = mode === "ollastack" ? required(env.OLLASTACK_MAILBOX_ID?.trim() ?? "", "OLLASTACK_MAILBOX_ID") : "";
  if (mailboxId && !/^[A-Za-z0-9_-]{1,64}$/.test(mailboxId)) throw new Error("OLLASTACK_MAILBOX_ID must be a mailbox id (letters, digits, _ and -)");
  const hourlyCap = Number(env.EMAIL_HOURLY_CAP?.trim() || 200);
  if (!Number.isInteger(hourlyCap) || hourlyCap < 1) throw new Error("EMAIL_HOURLY_CAP must be a positive integer");

  const databaseUrl = secret(env, "AUTH_DATABASE_URL");
  if (!databaseUrl && environment !== "dev") throw new Error("AUTH_DATABASE_URL is required outside dev");

  const nativeOrigins = (env.NATIVE_ORIGINS ?? "tauri://localhost,http://tauri.localhost").split(",").map((o) => o.trim()).filter(Boolean);
  for (const o of nativeOrigins) {
    // Only app origins: a web origin here would let that site's script read bearer tokens.
    if (!/^(tauri:\/\/localhost|https?:\/\/tauri\.localhost)$/.test(o)) throw new Error("NATIVE_ORIGINS may only list tauri://localhost and http(s)://tauri.localhost");
  }
  const port = Number(env.PORT?.trim() || 3000);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("PORT must be an integer from 0 to 65535");

  // Social sign-in: each provider is on only when all of its settings are present (the owner's console credentials).
  const list = (v: string | undefined) => (v ?? "").split(",").map((s) => s.trim()).filter(Boolean);
  const googleIds = list(env.GOOGLE_CLIENT_IDS);
  const googleSecret = googleIds.length ? secret(env, "GOOGLE_CLIENT_SECRET") : "";
  if (googleIds.length && !googleSecret) throw new Error("GOOGLE_CLIENT_SECRET is required with GOOGLE_CLIENT_IDS");
  for (const id of googleIds) if (!/^[0-9]+-[a-z0-9]+\.apps\.googleusercontent\.com$/.test(id)) throw new Error("GOOGLE_CLIENT_IDS must be Google OAuth client ids");
  const apple = {
    servicesId: env.APPLE_SERVICES_ID?.trim() ?? "",
    teamId: env.APPLE_TEAM_ID?.trim() ?? "",
    keyId: env.APPLE_KEY_ID?.trim() ?? "",
    privateKey: env.APPLE_SERVICES_ID?.trim() ? secret(env, "APPLE_PRIVATE_KEY") : "",
    bundleIds: list(env.APPLE_APP_BUNDLE_IDS),
  };
  const appleParts = [apple.servicesId, apple.teamId, apple.keyId, apple.privateKey].filter(Boolean).length;
  if (appleParts > 0 && appleParts < 4) throw new Error("Apple sign-in needs APPLE_SERVICES_ID, APPLE_TEAM_ID, APPLE_KEY_ID and APPLE_PRIVATE_KEY together");
  if (appleParts === 4 && (!/^[A-Z0-9]{10}$/.test(apple.teamId) || !/^[A-Z0-9]{10}$/.test(apple.keyId) || !apple.privateKey.includes("PRIVATE KEY"))) throw new Error("Apple sign-in settings are malformed");

  return {
    environment,
    port,
    host: env.HOST?.trim() || "0.0.0.0",
    publicOrigin,
    secret: authSecret,
    databaseUrl: databaseUrl || null,
    audience: env.AUTH_AUDIENCE?.trim() || "verba-gateway",
    nativeOrigins,
    email: { mode, mailToken, mailboxId, hourlyCap },
    google: googleIds.length ? { clientIds: googleIds, clientSecret: googleSecret } : null,
    apple: appleParts === 4 ? apple : null,
  };
}
