import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import type { Platform } from "../contract/api.ts";
import type { Config } from "./config.ts";
import { HttpError } from "./errors.ts";
import type { JwtVerifier } from "./jwt.ts";
import type { SessionCheck } from "./sessions.ts";

export interface TokenClaims {
  /** client_id */
  sub: string;
  plt: Platform;
  iat: number;
  exp: number;
  jti: string;
}

const HEADER = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" })).toString("base64url");
export const PLATFORMS: readonly Platform[] = ["web", "windows", "macos", "android", "ios"];

function sign(data: string, secret: Buffer): Buffer {
  return createHmac("sha256", secret).update(data).digest();
}

/** Compact HS256 JWT. Only the server can mint and verify these; clients treat them as opaque. */
export function signToken(
  subject: { sub: string; plt: Platform },
  secret: Buffer,
  ttlSeconds: number,
  now = Date.now(),
): { token: string; claims: TokenClaims } {
  const iat = Math.floor(now / 1000);
  const claims: TokenClaims = { ...subject, iat, exp: iat + ttlSeconds, jti: randomUUID() };
  const payload = Buffer.from(JSON.stringify(claims)).toString("base64url");
  const signature = sign(`${HEADER}.${payload}`, secret).toString("base64url");
  return { token: `${HEADER}.${payload}.${signature}`, claims };
}

export function verifyToken(token: string, secret: Buffer, now = Date.now()): TokenClaims {
  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== HEADER) throw new HttpError(401, "unauthorized", "Invalid session token.");
  const [header, payload, signature] = parts;
  const expected = sign(`${header}.${payload}`, secret);
  const given = Buffer.from(signature, "base64url");
  if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
    throw new HttpError(401, "unauthorized", "Invalid session token.");
  }
  let claims: Partial<TokenClaims>;
  try {
    claims = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as Partial<TokenClaims>;
  } catch {
    throw new HttpError(401, "unauthorized", "Invalid session token.");
  }
  if (typeof claims.sub !== "string" || typeof claims.exp !== "number" || !PLATFORMS.includes(claims.plt as Platform)) {
    throw new HttpError(401, "unauthorized", "Invalid session token.");
  }
  if (claims.exp * 1000 <= now) throw new HttpError(401, "token_expired", "Session expired. Request a new token.");
  return claims as TokenClaims;
}

export function bearerToken(header: string | undefined): string | null {
  const match = /^Bearer\s+([A-Za-z0-9._-]+)$/i.exec(header ?? "");
  return match ? match[1] : null;
}

/** Who a request is from, whichever token type authenticated it. `sub` keys rate limits and budgets. */
export interface Principal {
  /** Legacy: the client id. Account: "u:" + the account id, so the two namespaces can never collide. */
  sub: string;
  kind: "legacy" | "user";
  plt?: Platform;
  /** Account tokens: the auth service's login session, re-checked while a speech session stays open. */
  sid?: string;
}

export type Authenticate = (token: string) => Promise<Principal>;

/**
 * One entry point for every token: legacy HS256 sessions (only while LEGACY_SESSIONS is on, recognised by their fixed
 * header) and the auth service's Ed25519 JWTs (verified offline against its JWKS), whose login session must still be
 * active: checked on every request, after the verified-token cache, so a sign-out or revocation ends access within 30 s.
 */
export function createAuthenticator(
  config: Pick<Config, "tokenSecret" | "legacySessions">,
  verifier: JwtVerifier | null,
  checkSession: SessionCheck,
): Authenticate {
  return async (token) => {
    if (token.startsWith(`${HEADER}.`)) {
      if (!config.legacySessions) throw new HttpError(401, "unauthorized", "Anonymous sessions have ended. Sign in to continue.");
      const claims = verifyToken(token, config.tokenSecret);
      return { sub: claims.sub, kind: "legacy", plt: claims.plt };
    }
    if (!verifier) throw new HttpError(401, "unauthorized", "Invalid session token.");
    const { sub, sid } = await verifier.verify(token);
    await checkSession(sid);
    return { sub: `u:${sub}`, kind: "user", sid };
  };
}
