/**
 * Verba's account-security layer on top of Better Auth (a plugin, so its rules run inside Better Auth's own pipeline,
 * with its origin/CSRF checks and rate limits):
 * - password policy (common passwords, the email's name part or the account name) on sign-up, reset and change;
 * - per-address sign-in throttle: 5 failures per email in 15 min -> 429 for that email, whoever asks and whether or not
 *   the account exists (no enumeration); a success clears it;
 * - change-password always signs out every other device;
 * - a device list without session tokens (GET /devices) and revocation by id (POST /devices/revoke) instead of Better
 *   Auth's token-based /list-sessions and /revoke-session, which hand every device's session token to page script;
 * - get-session answers without the session token, for the same reason (the cookie stays HttpOnly in practice);
 * - the security audit trail (security.ts).
 */
import type { BetterAuthPlugin } from "better-auth";
import { APIError, createAuthEndpoint, createAuthMiddleware, getSessionFromCtx, isAPIError, sensitiveSessionMiddleware } from "better-auth/api";
import { deleteSessionCookie } from "better-auth/cookies";
import * as z from "zod";
import {
  type AuthEventType,
  PASSWORD_MESSAGES,
  type SecurityStore,
  THROTTLE_MAX_FAILURES,
  THROTTLE_WINDOW_MS,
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

const clientOf = (ctx: HookCtx) => {
  const h = ctx.request?.headers ?? ctx.headers;
  return { ip: h?.get("x-forwarded-for") ?? null, userAgent: h?.get("user-agent") ?? null };
};

function refusePassword(password: unknown, email?: string | null, name?: string | null): void {
  if (typeof password !== "string") return; // Better Auth's own validation answers malformed bodies
  const problem = passwordProblem(password, email, name);
  if (problem) throw new APIError("BAD_REQUEST", { code: problem, message: PASSWORD_MESSAGES[problem] });
}

export function accountSecurity(store: SecurityStore, log: LogFn, notifyPasswordChanged: (user: { email: string }) => void): BetterAuthPlugin {
  // Who made a request, captured before the endpoint runs (after it, the session may already be gone).
  const actor = new WeakMap<object, { id: string; email: string; name?: string | null }>();
  const record = (ctx: HookCtx, type: AuthEventType, userId: string | null) => {
    void store.recordEvent({ type, userId, ...clientOf(ctx) }).catch((error: unknown) => log("warn", "auth event not recorded", { type, error: (error as Error).name }));
  };
  const remember = async (ctx: HookCtx) => {
    const session = await getSessionFromCtx(ctx as never).catch(() => null);
    if (session && ctx.request) actor.set(ctx.request, session.user);
    return session?.user ?? null;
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
          matcher: (ctx) => ctx.path === "/change-password",
          handler: createAuthMiddleware(async (ctx) => {
            const user = await remember(ctx as HookCtx);
            const b = (ctx.body ?? {}) as Record<string, unknown>;
            refusePassword(b.newPassword, user?.email, user?.name);
            return { context: { body: { ...b, revokeOtherSessions: true } } };
          }),
        },
        {
          matcher: (ctx) => ctx.path === "/sign-in/email",
          handler: createAuthMiddleware(async (ctx) => {
            const email = (ctx.body as Record<string, unknown> | undefined)?.email;
            if (typeof email !== "string") return;
            const state = await store.throttleState(throttleKey(email));
            if (!state || state.failures < THROTTLE_MAX_FAILURES) return;
            const retry = Math.ceil((state.windowStart + THROTTLE_WINDOW_MS - Date.now()) / 1000);
            if (retry <= 0) return;
            record(ctx as HookCtx, "sign_in_throttled", null);
            throw new APIError("TOO_MANY_REQUESTS", { code: "TOO_MANY_ATTEMPTS", message: `Too many attempts. Try again in ${retry} seconds.` }, { "Retry-After": String(retry) });
          }),
        },
        {
          matcher: (ctx) => ["/sign-out", "/revoke-sessions", "/revoke-other-sessions", "/devices/revoke"].includes(ctx.path ?? ""),
          handler: createAuthMiddleware(async (ctx) => {
            await remember(ctx as HookCtx);
          }),
        },
      ],
      after: [
        {
          matcher: (ctx) => ctx.path === "/sign-in/email",
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            const email = (c.body as Record<string, unknown> | undefined)?.email;
            if (typeof email !== "string") return;
            const returned = c.context.returned;
            if (isAPIError(returned)) {
              if (returned.status === "UNAUTHORIZED") {
                await store.recordFailure(throttleKey(email));
                record(c, "sign_in_failed", null);
              }
              return;
            }
            await store.clearFailures(throttleKey(email));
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
            const user = c.request ? actor.get(c.request) : undefined;
            if (failed(c) || !user) return;
            record(c, "password_changed", user.id);
            notifyPasswordChanged(user);
          }),
        },
        {
          matcher: (ctx) => ["/sign-out", "/revoke-sessions", "/revoke-other-sessions", "/devices/revoke"].includes(ctx.path ?? ""),
          handler: createAuthMiddleware(async (ctx) => {
            const c = ctx as unknown as HookCtx;
            const user = c.request ? actor.get(c.request) : undefined;
            if (!failed(c) && user) record(c, c.path === "/sign-out" ? "sign_out" : "sessions_revoked", user.id);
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
