/**
 * Desktop sign-in through the system browser (RFC 8252 loopback redirect + RFC 7636 PKCE). Google refuses embedded
 * webviews, so the Windows app opens /desktop-sign-in in the user's browser, where every web sign-in works (password,
 * Google, two-step). The signed-in page asks POST /desktop/handoff for a one-time code bound to the app's PKCE
 * challenge and sends the browser to the app's listener on 127.0.0.1 (Android, `target: "android"`: to the app's
 * verified App Link on this host, /app/android-callback, which Android delivers only to the app signed with the key
 * named in /.well-known/assetlinks.json; iOS, `target: "ios"`: to /app/ios-callback on this host, which the app's
 * ASWebAuthenticationSession takes before it loads, for the app named in /.well-known/apple-app-site-association);
 * the app trades code + verifier at
 * POST /desktop/exchange for a new session of its own (bearer, set-auth-token). The code lives 60 s, works once (also
 * when the verifier is wrong) and is useless without the verifier, which never leaves the app.
 */
import { createHash, timingSafeEqual } from "node:crypto";
import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, sensitiveSessionMiddleware } from "better-auth/api";
import { setSessionCookie } from "better-auth/cookies";
import { generateRandomString } from "better-auth/crypto";
import * as z from "zod";
import type { SecurityStore } from "./security.ts";

type LogFn = (level: "info" | "warn" | "error", message: string, fields?: Record<string, unknown>) => void;

const CODE_TTL_MS = 60_000;
const IDENTIFIER_PREFIX = "desktop-handoff-";
const CHALLENGE = /^[A-Za-z0-9_-]{43}$/; // base64url(SHA-256(verifier))
const VERIFIER = /^[A-Za-z0-9._~-]{43,128}$/;
const STATE = /^[A-Za-z0-9_-]{16,128}$/;
const CODE = /^[A-Za-z0-9_-]{43}$/;
const anyObject = z.record(z.string(), z.unknown());

const invalidRequest = () => new APIError("BAD_REQUEST", { code: "INVALID_REQUEST", message: "This sign-in link isn't valid. Start again from the Verba app." });
const invalidCode = () => new APIError("BAD_REQUEST", { code: "INVALID_CODE", message: "This sign-in has expired. Start again from the Verba app." });

const sha256 = (value: string) => createHash("sha256").update(value).digest("base64url");
// Only a hash of the code is stored: a database read gives no usable code.
const identifierOf = (code: string) => `${IDENTIFIER_PREFIX}${sha256(code)}`;

function sameDigest(verifier: string, challenge: unknown): boolean {
  const actual = Buffer.from(sha256(verifier));
  const expected = Buffer.from(typeof challenge === "string" ? challenge : "");
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

/**
 * The exchange sets a session cookie, so another site's page must not be able to drive it (login CSRF: signing the
 * victim's browser into the attacker's account). Better Auth checks the Origin of cookie-carrying requests only, and
 * this one carries none: a browser request must come from Verba's own origins; a request without Origin may not be a
 * cross-site browser request (Fetch Metadata). Native apps send no browser headers.
 */
function refuseForeignPage(headers: Headers | undefined, trustedOrigins: readonly string[]): void {
  const origin = headers?.get("origin");
  const site = headers?.get("sec-fetch-site");
  const foreign = origin ? !trustedOrigins.includes(origin) : site === "cross-site" || site === "same-site";
  if (foreign) throw new APIError("FORBIDDEN", { code: "INVALID_ORIGIN", message: "Invalid origin." });
}

/** The Android app's App Link (docs/AUTH.md §8): its intent filter claims exactly this path on the public host. */
export const ANDROID_CALLBACK_PATH = "/app/android-callback";
/** The iOS app's return (docs/AUTH.md §8): its ASWebAuthenticationSession https callback matches exactly this path. */
export const IOS_CALLBACK_PATH = "/app/ios-callback";
const MOBILE_CALLBACK_PATHS: Readonly<Record<string, string>> = { android: ANDROID_CALLBACK_PATH, ios: IOS_CALLBACK_PATH };

/** Where the browser takes the code: the loopback listener of `port`, or the mobile app's path; null for anything else. */
function callbackBase(body: Record<string, unknown>, publicOrigin: string): string | null {
  const { port, target } = body;
  if (target === undefined) {
    const portOk = typeof port === "number" && Number.isInteger(port) && port >= 1024 && port <= 65535;
    return portOk ? `http://127.0.0.1:${port}/callback` : null;
  }
  const path = typeof target === "string" && Object.hasOwn(MOBILE_CALLBACK_PATHS, target) ? MOBILE_CALLBACK_PATHS[target] : undefined;
  return path && port === undefined ? `${publicOrigin}${path}` : null;
}

export function desktopHandoff({ store, log, trustedOrigins, publicOrigin }: { store: SecurityStore; log: LogFn; trustedOrigins: readonly string[]; publicOrigin: string }): BetterAuthPlugin {
  return {
    id: "verba-desktop-handoff",
    endpoints: {
      desktopHandoff: createAuthEndpoint("/desktop/handoff", { method: "POST", use: [sensitiveSessionMiddleware], body: anyObject }, async (ctx) => {
        const { challenge, state } = ctx.body;
        const callback = callbackBase(ctx.body, publicOrigin);
        if (typeof challenge !== "string" || !CHALLENGE.test(challenge) || typeof state !== "string" || !STATE.test(state) || !callback) throw invalidRequest();
        const code = generateRandomString(43);
        const { user, session } = ctx.context.session;
        await ctx.context.internalAdapter.createVerificationValue({
          identifier: identifierOf(code),
          value: JSON.stringify({ userId: user.id, sessionId: session.id, challenge }),
          expiresAt: new Date(Date.now() + CODE_TTL_MS),
        });
        // Only the app's own loopback listener or its fixed mobile path: never another host or a caller-chosen path.
        return ctx.json({ redirect: `${callback}?code=${code}&state=${state}` });
      }),
      desktopExchange: createAuthEndpoint("/desktop/exchange", { method: "POST", body: anyObject }, async (ctx) => {
        const h = ctx.request?.headers ?? ctx.headers;
        refuseForeignPage(h, trustedOrigins);
        const { code, verifier } = ctx.body;
        if (typeof code !== "string" || !CODE.test(code) || typeof verifier !== "string" || !VERIFIER.test(verifier)) throw invalidCode();
        // Atomic single use: concurrent or later attempts get null; expired rows are deleted and give null too.
        const row = await ctx.context.internalAdapter.consumeVerificationValue(identifierOf(code));
        let grant: { userId?: unknown; sessionId?: unknown; challenge?: unknown } = {};
        try {
          grant = JSON.parse(row?.value ?? "{}");
        } catch {
          /* a malformed row is an invalid code */
        }
        if (typeof grant.userId !== "string" || !sameDigest(verifier, grant.challenge)) throw invalidCode();
        // The web session that approved the hand-off must still be signed in (not signed out, revoked or expired since).
        const now = Date.now();
        const approving = (await ctx.context.internalAdapter.listSessions(grant.userId)).find((s) => s.id === grant.sessionId && new Date(s.expiresAt).getTime() > now);
        const user = approving ? await ctx.context.internalAdapter.findUserById(grant.userId) : null;
        if (!user || !user.emailVerified) throw invalidCode();
        const session = await ctx.context.internalAdapter.createSession(user.id);
        if (!session) throw new APIError("INTERNAL_SERVER_ERROR", { code: "SESSION_NOT_CREATED", message: "Something went wrong. Try again." });
        await setSessionCookie(ctx, { session, user }); // the bearer plugin turns it into set-auth-token
        void store
          .recordEvent({ type: "desktop_handoff", userId: user.id, ip: h?.get("x-forwarded-for") ?? null, userAgent: h?.get("user-agent") ?? null })
          .catch((error: unknown) => log("warn", "auth event not recorded", { type: "desktop_handoff", error: (error as Error).name }));
        return ctx.json({ user: { id: user.id, email: user.email, name: user.name, image: user.image ?? null, emailVerified: user.emailVerified } });
      }),
    },
    rateLimit: [{ pathMatcher: (path) => path === "/desktop/handoff" || path === "/desktop/exchange", window: 60, max: 10 }],
  } satisfies BetterAuthPlugin;
}
