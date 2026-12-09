import { readFileSync } from "node:fs";

type Env = Record<string, string | undefined>;

export type EmailMode = "resend" | "capture";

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
  turnstile: { siteKey: string; secretKey: string };
  email: { mode: EmailMode; from: string; resendApiKey: string };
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

// Cloudflare's documented always-pass Turnstile test secret: allowed outside production only.
export const TURNSTILE_TEST_SECRET = "1x0000000000000000000000000000000AA";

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

  const siteKey = required(env.TURNSTILE_SITE_KEY?.trim() ?? "", "TURNSTILE_SITE_KEY");
  const secretKey = required(secret(env, "TURNSTILE_SECRET_KEY"), "TURNSTILE_SECRET_KEY");
  if (environment === "prod" && secretKey === TURNSTILE_TEST_SECRET) throw new Error("TURNSTILE_SECRET_KEY is Cloudflare's test key; prod needs the real widget");

  const mode = (env.EMAIL_MODE?.trim() || "resend") as EmailMode;
  if (mode !== "resend" && mode !== "capture") throw new Error("EMAIL_MODE must be resend or capture");
  if (mode === "capture" && environment === "prod") throw new Error("EMAIL_MODE=capture is for staging and tests only");
  const resendApiKey = mode === "resend" ? required(secret(env, "RESEND_API_KEY"), "RESEND_API_KEY") : "";
  const from = mode === "resend" ? required(env.EMAIL_FROM?.trim() ?? "", "EMAIL_FROM") : env.EMAIL_FROM?.trim() || "Verba <noreply@localhost>";

  const databaseUrl = secret(env, "AUTH_DATABASE_URL");
  if (!databaseUrl && environment !== "dev") throw new Error("AUTH_DATABASE_URL is required outside dev");

  const port = Number(env.PORT?.trim() || 3000);
  if (!Number.isInteger(port) || port < 0 || port > 65535) throw new Error("PORT must be an integer from 0 to 65535");

  return {
    environment,
    port,
    host: env.HOST?.trim() || "0.0.0.0",
    publicOrigin,
    secret: authSecret,
    databaseUrl: databaseUrl || null,
    audience: env.AUTH_AUDIENCE?.trim() || "verba-gateway",
    turnstile: { siteKey, secretKey },
    email: { mode, from, resendApiKey },
  };
}
