import { type CryptoKey, decodeProtectedHeader, errors, importJWK, type JWK, jwtVerify } from "jose";
import type { AuthConfig } from "./config.ts";
import { errorTag, HttpError } from "./errors.ts";
import type { Logger } from "./upstream.ts";

/** What a verified auth-service token says: the account and the login session it belongs to. */
export interface VerifiedJwt {
  sub: string;
  sid: string;
  exp: number;
}

export interface JwtVerifier {
  verify(token: string): Promise<VerifiedJwt>;
  close(): void;
}

const ALGORITHMS = ["EdDSA", "Ed25519"];
const FETCH_TIMEOUT_MS = 3_000;
const MAX_JWKS_BYTES = 64 * 1024;
const REFRESH_MS = 10 * 60_000;
const UNKNOWN_KID_COOLDOWN_MS = 30_000;
const MAX_TOKEN_AGE_S = 20 * 60; // tokens live 5 minutes; anything older was issued with a wrong clock or replayed
const MAX_SUBJECT_CHARS = 256;
const MAX_VERIFIED_TOKENS = 10_000; // ~5 min of tokens for thousands of users; each entry is a few hundred bytes

const invalid = () => new HttpError(401, "unauthorized", "Invalid session token.");

/** Only public Ed25519 signing keys with an id are usable; anything else (private parts, other curves) is ignored. */
async function publicKeys(body: unknown): Promise<Map<string, CryptoKey>> {
  const found = new Map<string, CryptoKey>();
  const list = (body as { keys?: unknown } | null)?.keys;
  if (!Array.isArray(list)) return found;
  for (const jwk of list as JWK[]) {
    if (!jwk || jwk.kty !== "OKP" || jwk.crv !== "Ed25519" || typeof jwk.kid !== "string" || typeof jwk.x !== "string") continue;
    if ("d" in jwk || (jwk.use !== undefined && jwk.use !== "sig")) continue;
    try {
      found.set(jwk.kid, (await importJWK({ kty: "OKP", crv: "Ed25519", x: jwk.x }, "EdDSA")) as CryptoKey);
    } catch {
      // a malformed key is skipped; the others still work
    }
  }
  return found;
}

/**
 * Verifies the auth service's JWTs offline. The public keys are fetched from its JWKS, refreshed in the background, and
 * the last good set is kept when a refresh fails, so signed-in users keep working through an auth-service outage. An
 * unknown key id triggers one refetch per cooldown (key rotation), never one per request.
 */
export function createJwtVerifier(auth: AuthConfig, fetchImpl: typeof fetch, log: Logger): JwtVerifier {
  let keys = new Map<string, CryptoKey>();
  let loaded = false;
  let inflight: Promise<void> | null = null;
  let lastTriggered = -Infinity;
  // Ed25519 verification costs ~1 ms in Node's WebCrypto, and a client reuses its token for its whole life. The exact
  // token string maps to its verified claims until min(exp, iat + maximum age): a tampered or different token never
  // matches. When a key leaves the JWKS (rotated out or compromised), every cached token it signed is dropped at once.
  // Credentials only (account and session ids), never request content. The cache only skips the signature work: any
  // per-request check (the P2 session-revocation lookup) must still run after it on every request.
  const verified = new Map<string, { result: VerifiedJwt; until: number; kid: string }>();

  async function load(): Promise<void> {
    const response = await fetchImpl(auth.jwksUrl, { signal: AbortSignal.timeout(FETCH_TIMEOUT_MS), redirect: "error", headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(`jwks status ${response.status}`);
    if (Number(response.headers.get("content-length") ?? 0) > MAX_JWKS_BYTES) throw new Error("jwks too large");
    const text = await response.text();
    if (text.length > MAX_JWKS_BYTES) throw new Error("jwks too large");
    const next = await publicKeys(JSON.parse(text));
    if (next.size === 0) throw new Error("jwks has no usable Ed25519 keys");
    const removed = new Set([...keys.keys()].filter((kid) => !next.has(kid)));
    if (removed.size > 0) for (const [token, entry] of verified) if (removed.has(entry.kid)) verified.delete(token);
    keys = next;
    loaded = true;
  }

  const refresh = (): Promise<void> => {
    inflight ??= load()
      .catch((error) => log("warn", "auth signing keys refresh failed", { error: errorTag(error), keys_loaded: loaded }))
      .finally(() => (inflight = null));
    return inflight;
  };

  void refresh();
  const timer = setInterval(() => void refresh(), REFRESH_MS);
  timer.unref();

  return {
    async verify(token) {
      const known = verified.get(token);
      if (known) {
        if (known.until > Date.now() && keys.has(known.kid)) return known.result;
        verified.delete(token);
      }
      let header: { alg?: string; kid?: string };
      try {
        header = decodeProtectedHeader(token);
      } catch {
        throw invalid();
      }
      if (!ALGORITHMS.includes(header.alg ?? "") || typeof header.kid !== "string") throw invalid();
      let key = keys.get(header.kid);
      // No cooldown while no key is loaded (start-up before the auth service has created its first key): the in-flight
      // fetch is shared, so this is at most one JWKS request at a time to the internal auth service.
      if (!key && (!loaded || Date.now() - lastTriggered >= UNKNOWN_KID_COOLDOWN_MS)) {
        lastTriggered = Date.now();
        await refresh();
        key = keys.get(header.kid);
      }
      if (!key) {
        if (!loaded) throw new HttpError(503, "auth_unavailable", "Sign-in is temporarily unavailable. Try again shortly.", 5);
        throw invalid();
      }
      let payload: Record<string, unknown>;
      try {
        ({ payload } = await jwtVerify(token, key, {
          algorithms: ALGORITHMS,
          issuer: auth.issuer,
          audience: auth.audience,
          requiredClaims: ["sub", "sid", "iat", "exp"],
          maxTokenAge: MAX_TOKEN_AGE_S,
          clockTolerance: 30,
        }));
      } catch (error) {
        // Only a passed `exp` means "refresh"; a token older than the maximum age (claim iat) is simply invalid.
        if (error instanceof errors.JWTExpired && error.claim === "exp") throw new HttpError(401, "token_expired", "Session expired. Request a new token.");
        throw invalid();
      }
      const { sub, sid, exp, iat } = payload;
      if (typeof sub !== "string" || !sub || sub.length > MAX_SUBJECT_CHARS || typeof sid !== "string" || !sid || typeof exp !== "number") throw invalid();
      const result = Object.freeze({ sub, sid, exp });
      if (verified.size >= MAX_VERIFIED_TOKENS) verified.delete(verified.keys().next().value as string); // oldest first
      verified.set(token, { result, until: Math.min(exp, Number(iat) + MAX_TOKEN_AGE_S) * 1000, kid: header.kid });
      return result;
    },
    close: () => clearInterval(timer),
  };
}
