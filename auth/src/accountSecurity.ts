/**
 * Verba's account-security layer on top of Better Auth (a plugin, so its rules run inside Better Auth's own pipeline,
 * with its origin/CSRF checks and rate limits):
 * - password policy (common passwords, the email's name part or the account name) on sign-up, reset and change;
 * - sign-in throttle, counted atomically before the password check (so a parallel burst cannot slip past):
 *   5 attempts per email per client network (/24 or /48) and 30 per email over all networks in 15 min -> 429; the
 *   same for addresses with no account (no enumeration); a success clears both. One network cannot lock the owner out;
 *   only a distributed attack on one account reaches the per-email cap (then it pauses for that account);
 * - password re-checks (change-password, delete-user): 5 attempts per account in 15 min;
 * - change-password always signs out every other device, and the owner gets a notice email;
 * - a device list without session tokens (GET /devices) and revocation by id (POST /devices/revoke) instead of Better
 *   Auth's token-based /list-sessions and /revoke-session, which hand every device's session token to page script;
 * - get-session answers without the session token, for the same reason;
 * - callback and redirect targets limited to Verba's own web origin (or relative paths);
 * - the security audit trail (security.ts), with failure events rate-limited so a flood cannot exhaust the database.
 * Works the same for cookie (web) and bearer (native) clients.
 */
import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, createAuthMiddleware, getSessionFromCtx, isAPIError, sensitiveSessionMiddleware } from "better-auth/api";
import { deleteSessionCookie, setRequestCookie } from "better-auth/cookies";
import { generateRandomString } from "better-auth/crypto";
import * as z from "zod";
import {
  type AuthEventType,
  PASSWORD_MESSAGES,
  type SecurityStore,
  THROTTLE_MAX_FAILURES,
  THROTTLE_MAX_PER_EMAIL,
  THROTTLE_MAX_REAUTH,
  THROTTLE_WINDOW_MS,
  ipPrefix,
  passwordProblem,
  throttleKey,
} from "./security.ts";

type LogFn = (level: "info" | "warn" | "error", message: string, fields?: Record<string, unknown>) => void;
interface HookCtx {
  path: string;
  body?: Record<string, unknown>;
  request?: Request;
  headers?: Headers;
  context: Record<string, any>;
  json: (body: unknown) => unknown;
}
type User = { id: string; email: string; name?: string | null };

const FAILURE_EVENTS_PER_MINUTE = 30;
const SESSION_PATHS = ["/sign-out", "/revoke-sessions", "/revoke-other-sessions", "/devices/revoke"];
const REDIRECT_FIELDS = ["callbackURL", "redirectTo", "errorCallbackURL", "newUserCallbackURL"];

const headersOf = (ctx: HookCtx): Headers | undefined => ctx.request?.headers ?? ctx.headers;
const clientOf = (ctx: HookCtx) => {
  const h = headersOf(ctx);
  return { ip: h?.get("x-forwarded-for") ?? null, userAgent: h?.get("user-agent") ?? null };
};

function refusePassword(password: unknown, email?: string | null, name?: string | null): void {
  if (typeof password !== "string") return; // Better Auth's own validation answers malformed bodies
  const problem = passwordProblem(password, email, name);
  if (problem) throw new APIError("BAD_REQUEST", { code: problem, message: PASSWORD_MESSAGES[problem] });
}

function tooMany(windowStart: number): never {
  const retry = Math.max(1, Math.ceil((windowStart + THROTTLE_WINDOW_MS - Date.now()) / 1000));
  throw new APIError("TOO_MANY_REQUESTS", { code: "TOO_MANY_ATTEMPTS", message: `Too many attempts. Try again in ${retry} seconds.` }, { "Retry-After": String(retry) });
}

export interface AccountSecurityOptions {
  store: SecurityStore;
  log: LogFn;
  publicOrigin: string;
  notifyPasswordChanged: (user: { email: string }) => void;
  /** Security notices for two-step verification changes. */
  notify?: (kind: "mfa-on" | "mfa-off" | "mfa-codes", user: { email: string }) => void;
  /** Which social providers are configured (GET /providers). */
  providers?: { google: boolean; apple: boolean };
}

const TWO_FACTOR_PENDING_S = 600;
const SOCIAL_PATHS = ["/callback/:id", "/sign-in/social", "/oauth2/callback/:providerId"];

/**
 * Better Auth's twoFactor plugin challenges password sign-ins only. A user who turned two-step verification on must
 * also be challenged after Google or Apple: the fresh session is dropped and the same pending-2FA state (signed
 * cookie + verification rows, 10 minutes) is created as for a password sign-in, so /two-factor/verify-* finish it.
 */
async function challengeInsteadOfSession(ctx: any, userId: string, sessionToken: string): Promise<void> {
  deleteSessionCookie(ctx, true);
  await ctx.context.internalAdapter.deleteSession(sessionToken);
  ctx.context.setNewSession(null);
  const cookie = ctx.context.createAuthCookie("two_factor", { maxAge: TWO_FACTOR_PENDING_S });
  const identifier = `2fa-${generateRandomString(20)}`;
  const expiresAt = new Date(Date.now() + TWO_FACTOR_PENDING_S * 1000);
  await ctx.context.internalAdapter.createVerificationValue({ value: userId, identifier, expiresAt });
  await ctx.context.internalAdapter.createVerificationValue({ value: "0", identifier: `2fa-attempts-${identifier}`, expiresAt });
  await ctx.setSignedCookie(cookie.name, identifier, ctx.context.secret, cookie.attributes);
}

export function accountSecurity({ store, log, publicOrigin, notifyPasswordChanged, notify, providers = { google: false, apple: false } }: AccountSecurityOptions): BetterAuthPlugin {
  // Per request: who made it and which throttle keys it reserved (read again in the after hooks).
  const actor = new WeakMap<object, User>();
  const reserved = new WeakMap<object, string[]>();
  let failureEvents = { minute: 0, count: 0 };

  const record = (ctx: HookCtx, type: AuthEventType, userId: string | null) => {
    if (type === "sign_in_failed" || type === "sign_in_throttled" || type === "mfa_challenge_failed") {
      const minute = Math.floor(Date.now() / 60_000);
      if (failureEvents.minute !== minute) failureEvents = { minute, count: 0 };
      if (++failureEvents.count > FAILURE_EVENTS_PER_MINUTE) return; // a flood is visible in the edge log; the table stays small
    }
    void store.recordEvent({ type, userId, ...clientOf(ctx) }).catch((error: unknown) => log("warn", "auth event not recorded", { type, error: (error as Error).name }));
  };

  /** The signed-in user, for cookie and bearer clients alike (the bearer plugin converts only after all before hooks). */
  const sessionUser = async (ctx: HookCtx): Promise<User | null> => {
    const h = headersOf(ctx);
    const auth = h?.get("authorization") ?? "";
    let probe = ctx;
    if (/^bearer /i.test(auth) && auth.slice(7).trim().includes(".")) {
      const headers = new Headers(h);
      let token = auth.slice(7).trim();
      try {
        token = decodeURIComponent(token);
      } catch {
        /* keep as is */
      }
      setRequestCookie(headers, ctx.context.authCookies.sessionToken.name, token);
      probe = { ...ctx, headers, request: undefined };
    }
    const session = await getSessionFromCtx(probe as never).catch(() => null);
    const user = (session?.user as User | undefined) ?? null;
    if (user && ctx.request) actor.set(ctx.request, user);
    return user;
  };
  const userAfter = (ctx: HookCtx): User | undefined => (ctx.context.session?.user as User | undefined) ?? (ctx.request ? actor.get(ctx.request) : undefined);
  const reserve = async (ctx: HookCtx, key: string, limit: number) => {
    const r = await store.reserveAttempt(key);
    if (ctx.request) reserved.set(ctx.request, [...(reserved.get(ctx.request) ?? []), key]);
    return { over: r.count > limit, first: r.count === limit + 1, windowStart: r.windowStart };
  };
  const clearReserved = async (ctx: HookCtx) => {
    for (const key of (ctx.request && reserved.get(ctx.request)) || []) await store.clearFailures(key);
  };
  // A redirect (e.g. the verification link sending the browser on) is an APIError with status FOUND: success.
  const failed = (ctx: HookCtx) => {
    const r = ctx.context.returned;
    if (isAPIError(r)) return r.status !== "FOUND";
    return r instanceof Error;
  };

  return {
    id: "verba-account-security",
    hooks: {
      before: [
        {
          // Emails link back to Verba's web app only: never to another site, nor to a native-app origin.
          matcher: (ctx) => REDIRECT_FIELDS.some((f) => typeof ((ctx.body ?? {}) as Record<string, unknown>)[f] === "string" || typeof ctx.query?.[f] === "string"),
          handler: createAuthMiddleware(async (ctx) => {
            for (const f of REDIRECT_FIELDS) {
              const v = ((ctx.body ?? {}) as Record<string, unknown>)[f] ?? ctx.query?.[f];
              if (typeof v !== "string") continue;
              const relative = v.startsWith("/") && !v.startsWith("//") && !v.includes("\\");
              let sameOrigin = false;
              try {
                sameOrigin = new URL(v).origin === publicOrigin;
              } catch {
                /* not absolute */
              }
              if (!relative && !sameOrigin) throw new APIError("FORBIDDEN", { code: "INVALID_CALLBACK_URL", message: "Invalid callback URL." });
            }
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/sign-up/email",
          handler: createAuthMiddleware(async (ctx) => {
            const b = (ctx.body ?? {}) as Record<string, unknown>;
            refusePassword(b.password, typeof b.email === "string" ? b.email : null, typeof b.name === "string" ? b.name : null);
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/reset-password",
          handler: createAuthMiddleware(async (ctx) => refusePassword((ctx.body as Record<string, unknown> | undefined)?.newPassword)),
        },
        {
          matcher: (ctx) => ctx.path === "/sign-in/email",
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            const email = (c.body as Record<string, unknown> | undefined)?.email;
            if (typeof email !== "string") return;
            const secret = c.context.secret as string;
            const network = ipPrefix(clientOf(c).ip) ?? "unknown";
            const perNetwork = await reserve(c, throttleKey(secret, "sign-in", email, network), THROTTLE_MAX_FAILURES);
            const perEmail = await reserve(c, throttleKey(secret, "sign-in-all", email), THROTTLE_MAX_PER_EMAIL);
            const hit = perNetwork.over ? perNetwork : perEmail.over ? perEmail : null;
            if (!hit) return;
            if (hit.first) record(c, "sign_in_throttled", null);
            tooMany(hit.windowStart);
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/change-password" || ctx.path === "/delete-user",
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            const user = await sessionUser(c);
            if (!user) return; // the endpoint answers 401
            const b = (c.body ?? {}) as Record<string, unknown>;
            if (c.path === "/change-password") refusePassword(b.newPassword, user.email, user.name);
            // Better Auth deletes a password account without the password when the session is fresh; Verba always
            // asks for it when the account has one (Google/Apple-only accounts rely on the fresh session).
            if (c.path === "/delete-user" && typeof b.password !== "string") {
              const accounts = await c.context.internalAdapter.findAccounts(user.id);
              if (accounts.some((a: { providerId: string }) => a.providerId === "credential")) {
                throw new APIError("BAD_REQUEST", { code: "PASSWORD_REQUIRED", message: "Enter your password to delete your account." });
              }
            }
            const r = await reserve(c, throttleKey(c.context.secret as string, "reauth", user.id), THROTTLE_MAX_REAUTH);
            if (r.over) tooMany(r.windowStart);
            if (c.path === "/change-password") return { context: { body: { ...b, revokeOtherSessions: true } } };
          }),
        },
        {
          matcher: (ctx) => SESSION_PATHS.includes(ctx.path ?? "") || (ctx.path ?? "").startsWith("/two-factor/"),
          handler: createAuthMiddleware(async (ctx) => {
            await sessionUser(ctx as unknown as HookCtx);
          }),
        },
      ],
      after: [
        {
          matcher: (ctx) => ctx.path === "/sign-in/email",
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            const returned = c.context.returned;
            if (isAPIError(returned)) {
              if (returned.status === "UNAUTHORIZED") record(c, "sign_in_failed", null);
              return; // the attempt stays counted
            }
            await clearReserved(c);
            record(c, "sign_in", (returned as { user?: { id?: string } } | undefined)?.user?.id ?? null);
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/sign-up/email",
          handler: createAuthMiddleware(async (ctx) => {
            if (!failed(ctx as unknown as HookCtx)) record(ctx as unknown as HookCtx, "sign_up", null);
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/verify-email",
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            if (!failed(c)) record(c, "email_verified", c.context.newSession?.user?.id ?? null);
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/change-password",
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            const user = userAfter(c);
            if (failed(c) || !user) return;
            await clearReserved(c);
            record(c, "password_changed", user.id);
            notifyPasswordChanged(user);
          }),
        },
        {
          matcher: (ctx) => SESSION_PATHS.includes(ctx.path ?? ""),
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            const user = userAfter(c);
            if (!failed(c) && user) record(c, c.path === "/sign-out" ? "sign_out" : "sessions_revoked", user.id);
          }),
        },
        {
          // Two-step verification: setup, sign-in challenge, management (events + security notices).
          matcher: (ctx) => (ctx.path ?? "").startsWith("/two-factor/"),
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx & { context: Record<string, any> };
            const before = c.request ? actor.get(c.request) as (User & { twoFactorEnabled?: boolean }) | undefined : undefined;
            const isVerify = c.path === "/two-factor/verify-totp" || c.path === "/two-factor/verify-backup-code";
            if (failed(c)) {
              if (isVerify && !before) record(c, "mfa_challenge_failed", null);
              return;
            }
            if (isVerify && !before) {
              record(c, "mfa_challenge_passed", c.context.newSession?.user?.id ?? null); // sign-in finished
              return;
            }
            if (!before) return;
            if (c.path === "/two-factor/verify-totp" && !before.twoFactorEnabled) {
              record(c, "mfa_enabled", before.id); // first verified code: the setup is complete
              notify?.("mfa-on", before);
            } else if (c.path === "/two-factor/disable") {
              record(c, "mfa_disabled", before.id);
              notify?.("mfa-off", before);
            } else if (c.path === "/two-factor/generate-backup-codes") {
              record(c, "mfa_backup_codes_regenerated", before.id);
              notify?.("mfa-codes", before);
            }
          }),
        },
        {
          // Google / Apple: same two-step challenge as a password sign-in when the account has it on.
          matcher: (ctx) => SOCIAL_PATHS.includes(ctx.path ?? ""),
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx & { context: Record<string, any> };
            const session = c.context.newSession as { user: { id: string; twoFactorEnabled?: boolean }; session: { token: string } } | null;
            if (!session) return;
            if (!session.user.twoFactorEnabled) {
              record(c, "social_sign_in", session.user.id);
              return;
            }
            await challengeInsteadOfSession(ctx, session.user.id, session.session.token);
            if (c.path === "/sign-in/social" && !isAPIError(c.context.returned)) {
              return ctx.json({ twoFactorRedirect: true, twoFactorMethods: ["totp"] }); // native ID-token sign-in
            }
            // Browser redirect flow: continue on the app's two-step screen, keeping only a relative next path.
            const location = isAPIError(c.context.returned) ? String((c.context.returned as any).headers?.get?.("location") ?? "") : "";
            let next = "/";
            try {
              const u = new URL(location, publicOrigin);
              if (u.origin === publicOrigin) next = `${u.pathname}${u.search}`;
            } catch {
              /* keep / */
            }
            throw (ctx as any).redirect(`${publicOrigin}/two-factor?next=${encodeURIComponent(next)}`);
          }),
        },
        {
          // The session token never reaches page script: the browser holds it in an HttpOnly cookie, native apps in
          // their keychain (bearer); nobody needs it echoed in JSON.
          matcher: (ctx) => ctx.path === "/get-session",
          handler: createAuthMiddleware(async (ctx) => {
            const returned = (ctx as unknown as HookCtx).context.returned as { session?: Record<string, unknown> } | null | undefined;
            if (!returned?.session || isAPIError(returned)) return;
            const { token: _token, ipAddress: _ip, ...session } = returned.session;
            return ctx.json({ ...returned, session });
          }),
        },
      ],
    },
    endpoints: {
      // Which sign-in methods the clients should offer (no secrets).
      listProviders: createAuthEndpoint("/providers", { method: "GET" }, async (ctx) => ctx.json(providers)),
      listDevices: createAuthEndpoint("/devices", { method: "GET", use: [sensitiveSessionMiddleware] }, async (ctx) => {
        const { session } = ctx.context.session;
        const now = Date.now();
        const sessions = await ctx.context.internalAdapter.listSessions(session.userId);
        const devices = sessions
          .filter((s) => new Date(s.expiresAt).getTime() > now)
          .map((s) => ({
            id: s.id,
            current: s.id === session.id,
            createdAt: new Date(s.createdAt).toISOString(),
            // Better Auth refreshes a session at most once a day (session.updateAge): accurate to the day.
            lastActiveAt: new Date(s.updatedAt).toISOString(),
            expiresAt: new Date(s.expiresAt).toISOString(),
            userAgent: s.userAgent ? String(s.userAgent).slice(0, 200) : null,
          }))
          .sort((a, b) => b.lastActiveAt.localeCompare(a.lastActiveAt));
        return ctx.json({ devices });
      }),
      revokeDevice: createAuthEndpoint(
        "/devices/revoke",
        { method: "POST", use: [sensitiveSessionMiddleware], body: z.object({ id: z.string().min(1).max(200) }) },
        async (ctx) => {
          const { session } = ctx.context.session;
          const target = (await ctx.context.internalAdapter.listSessions(session.userId)).find((s) => s.id === ctx.body.id);
          if (!target) throw new APIError("NOT_FOUND", { code: "DEVICE_NOT_FOUND", message: "That device is no longer signed in." });
          await ctx.context.internalAdapter.deleteSession(target.token);
          if (target.id === session.id) deleteSessionCookie(ctx);
          return ctx.json({ status: true });
        },
      ),
    },
    rateLimit: [{ pathMatcher: (path) => path === "/devices/revoke", window: 60, max: 30 }],
  } satisfies BetterAuthPlugin;
}
