/**
 * Desktop sign-in through the system browser (RFC 8252 loopback redirect + RFC 7636 PKCE). Google refuses embedded
 * webviews, so the Windows app opens /desktop-sign-in in the user's browser, where every web sign-in works (password,
 * Google, two-step). The signed-in page asks POST /desktop/handoff for a one-time code bound to the app's PKCE
 * challenge and sends the browser to the app's listener on 127.0.0.1; the app trades code + verifier at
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

function sameDigest(verifier: string, challenge: unknown): boolean {
  const actual = Buffer.from(createHash("sha256").update(verifier).digest("base64url"));
  const expected = Buffer.from(typeof challenge === "string" ? challenge : "");
  return expected.length === actual.length && timingSafeEqual(expected, actual);
}

export function desktopHandoff({ store, log }: { store: SecurityStore; log: LogFn }): BetterAuthPlugin {
  return {
    id: "verba-desktop-handoff",
    endpoints: {
      desktopHandoff: createAuthEndpoint("/desktop/handoff", { method: "POST", use: [sensitiveSessionMiddleware], body: anyObject }, async (ctx) => {
        const { challenge, state, port } = ctx.body;
        const portOk = typeof port === "number" && Number.isInteger(port) && port >= 1024 && port <= 65535;
        if (typeof challenge !== "string" || !CHALLENGE.test(challenge) || typeof state !== "string" || !STATE.test(state) || !portOk) throw invalidRequest();
        const code = generateRandomString(43);
        await ctx.context.internalAdapter.createVerificationValue({
          identifier: `${IDENTIFIER_PREFIX}${code}`,
          value: JSON.stringify({ userId: ctx.context.session.user.id, challenge }),
          expiresAt: new Date(Date.now() + CODE_TTL_MS),
        });
        // Only the app's own loopback listener: never another host or a caller-chosen path.
        return ctx.json({ redirect: `http://127.0.0.1:${port}/callback?code=${code}&state=${state}` });
      }),
      desktopExchange: createAuthEndpoint("/desktop/exchange", { method: "POST", body: anyObject }, async (ctx) => {
        const { code, verifier } = ctx.body;
        if (typeof code !== "string" || !CODE.test(code) || typeof verifier !== "string" || !VERIFIER.test(verifier)) throw invalidCode();
        // Atomic single use: concurrent or later attempts get null; expired rows are deleted and give null too.
        const row = await ctx.context.internalAdapter.consumeVerificationValue(`${IDENTIFIER_PREFIX}${code}`);
        let grant: { userId?: unknown; challenge?: unknown } = {};
        try {
          grant = JSON.parse(row?.value ?? "{}");
        } catch {
          /* a malformed row is an invalid code */
        }
        if (typeof grant.userId !== "string" || !sameDigest(verifier, grant.challenge)) throw invalidCode();
        const user = await ctx.context.internalAdapter.findUserById(grant.userId);
        if (!user) throw invalidCode(); // the account was deleted in between
        const session = await ctx.context.internalAdapter.createSession(user.id);
        if (!session) throw new APIError("INTERNAL_SERVER_ERROR", { code: "SESSION_NOT_CREATED", message: "Something went wrong. Try again." });
        await setSessionCookie(ctx, { session, user }); // the bearer plugin turns it into set-auth-token
        const h = ctx.request?.headers ?? ctx.headers;
        void store
          .recordEvent({ type: "desktop_handoff", userId: user.id, ip: h?.get("x-forwarded-for") ?? null, userAgent: h?.get("user-agent") ?? null })
          .catch((error: unknown) => log("warn", "auth event not recorded", { type: "desktop_handoff", error: (error as Error).name }));
        return ctx.json({ user: { id: user.id, email: user.email, name: user.name, image: user.image ?? null, emailVerified: user.emailVerified } });
      }),
    },
    rateLimit: [{ pathMatcher: (path) => path === "/desktop/handoff" || path === "/desktop/exchange", window: 60, max: 10 }],
  } satisfies BetterAuthPlugin;
}
