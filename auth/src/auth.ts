import { betterAuth, type BetterAuthOptions } from "better-auth";
import { bearer } from "better-auth/plugins/bearer";
import { jwt } from "better-auth/plugins/jwt";
import { twoFactor } from "better-auth/plugins/two-factor";
import { providersOf, socialProviders } from "./identityProviders.ts";
import { accountSecurity } from "./accountSecurity.ts";
import { desktopHandoff } from "./desktopHandoff.ts";
import { createMemorySecurityStore, type SecurityStore } from "./security.ts";
import type { AuthServiceConfig } from "./config.ts";
import type { Mailer } from "./email.ts";
import { type AuthEmailKind, renderAuthEmail } from "./emailTemplates.ts";

export type LogFn = (level: "info" | "warn" | "error", message: string, fields?: Record<string, unknown>) => void;

export interface AuthDeps {
  /** A pg Pool (search_path auth) in production; a memory adapter in tests. */
  database: BetterAuthOptions["database"];
  mailer: Mailer;
  log: LogFn;
  /** Throttle, audit events and purge (migration 003); in memory when absent (tests). */
  security?: SecurityStore;
  /** Apple's client secret (an ES256 JWT made from the .p8 key at start-up); null without Apple sign-in. */
  appleSecret?: string | null;
  /** Tests only: Better Auth provider overrides (e.g. a fake ID-token check). */
  providerOverrides?: Record<string, Record<string, unknown>>;
}

export const BASE_PATH = "/v1/auth";
export const TOKEN_LIFETIME = "5m";
const DAY_S = 24 * 60 * 60;

/**
 * Rate limits per client address (the edge sets X-Forwarded-For to the one real client address). In memory: one auth
 * instance. Credential and email-sending endpoints are tight; token minting allows a busy web client.
 */
const RATE_RULES = {
  "/sign-in/email": { window: 60, max: 10 },
  "/sign-up/email": { window: 600, max: 5 },
  "/request-password-reset": { window: 600, max: 3 },
  "/send-verification-email": { window: 600, max: 3 },
  "/reset-password": { window: 600, max: 10 },
  "/delete-user": { window: 600, max: 5 },
  "/token": { window: 60, max: 60 },
  "/change-password": { window: 600, max: 10 },
  "/revoke-sessions": { window: 60, max: 10 },
  "/revoke-other-sessions": { window: 60, max: 10 },
  "/devices": { window: 60, max: 30 },
  "/two-factor/verify-totp": { window: 60, max: 10 },
  "/two-factor/verify-backup-code": { window: 60, max: 10 },
  "/two-factor/enable": { window: 600, max: 10 },
  "/two-factor/disable": { window: 600, max: 10 },
  "/two-factor/generate-backup-codes": { window: 600, max: 10 },
  "/sign-in/social": { window: 60, max: 20 },
};

/** Sends an account email without making the response wait (timing would reveal whether an address exists). */
function sendLater(deps: AuthDeps, origin: string, kind: AuthEmailKind, to: string, url: string): void {
  void deps.mailer.send({ to, ...renderAuthEmail(kind, url, origin) }).catch((error: unknown) => {
    // Never the address or the link: only which kind of email failed and the provider status.
    deps.log("error", "account email failed", { kind, error: error instanceof Error ? error.message.slice(0, 80) : "unknown" });
  });
}

export function createAuth(config: AuthServiceConfig, deps: AuthDeps) {
  const security = deps.security ?? createMemorySecurityStore();
  const notifyPasswordChanged = (user: { email: string }) =>
    sendLater(deps, config.publicOrigin, "password-changed", user.email, `${config.publicOrigin}/forgot-password`);
  const audit = (type: "password_reset" | "account_deleted", userId: string | null, request?: Request) =>
    void security
      .recordEvent({ type, userId, ip: request?.headers.get("x-forwarded-for") ?? null, userAgent: request?.headers.get("user-agent") ?? null })
      .catch(() => deps.log("warn", "auth event not recorded", { type }));
  const appleSecret = deps.appleSecret ?? null;
  const social = socialProviders(config, appleSecret) as Record<string, Record<string, unknown>>;
  for (const [id, extra] of Object.entries(deps.providerOverrides ?? {})) social[id] = { ...(social[id] ?? { clientId: "test", clientSecret: "test" }), ...extra };
  const notifyMfa = (kind: "mfa-on" | "mfa-off" | "mfa-codes", user: { email: string }) =>
    sendLater(deps, config.publicOrigin, kind, user.email, `${config.publicOrigin}/forgot-password`);
  return betterAuth({
    socialProviders: social,
    account: {
      // Google and Apple vouch for the address, so their sign-in joins the account with that email.
      // requireLocalEmailVerified off: an unverified local account (maybe a squatter) is joined, and databaseHooks
      // below first removes its password and sessions, so the inbox owner gets the account, not the squatter.
      accountLinking: { enabled: true, trustedProviders: ["google", "apple"], requireLocalEmailVerified: false },
    },
    databaseHooks: {
      account: {
        create: {
          // A social login joining an account whose email was never verified: that password was set by someone who
          // never proved the inbox (a squatter). Drop it and its sessions before the real owner's account is linked.
          before: async (account, ctx) => {
            if (account.providerId === "credential" || !ctx) return;
            const user = await ctx.context.internalAdapter.findUserById(account.userId);
            if (!user || user.emailVerified) return;
            for (const a of await ctx.context.internalAdapter.findAccounts(user.id)) if (a.providerId === "credential") await ctx.context.internalAdapter.deleteAccount(a.id);
            const tokens = (await ctx.context.internalAdapter.listSessions(user.id)).map((s) => s.token);
            if (tokens.length) await ctx.context.internalAdapter.deleteSessions(tokens);
            await ctx.context.internalAdapter.updateUser(user.id, { emailVerified: true });
            void security.recordEvent({ type: "social_linked", userId: user.id, ip: null, userAgent: null }).catch(() => {});
          },
        },
      },
    },
    appName: "Verba",
    baseURL: `${config.publicOrigin}${BASE_PATH}`,
    basePath: BASE_PATH,
    secret: config.secret,
    database: deps.database,
    // The web origin (cookies) and Verba's desktop app origins (bearer); mobile apps send no Origin.
    trustedOrigins: [config.publicOrigin, ...config.nativeOrigins],
    // Token-revealing routes replaced by /devices and /devices/revoke (accountSecurity.ts).
    disabledPaths: ["/list-sessions", "/revoke-session"],
    telemetry: { enabled: false },
    logger: {
      level: "warn",
      // Better Auth may pass objects (users, emails) as extra arguments: they are dropped, only the message is kept.
      log: (level, message) => deps.log(level === "debug" ? "info" : level, `auth: ${String(message).slice(0, 200)}`),
    },
    emailAndPassword: {
      enabled: true,
      requireEmailVerification: true,
      minPasswordLength: 10,
      maxPasswordLength: 128,
      revokeSessionsOnPasswordReset: true,
      resetPasswordTokenExpiresIn: 60 * 60,
      sendResetPassword: async ({ user, url }) =>
        sendLater(deps, config.publicOrigin, "reset", user.email, url),
      onPasswordReset: async ({ user }, request) => {
        audit("password_reset", user.id, request);
        notifyPasswordChanged(user);
      },
    },
    emailVerification: {
      sendOnSignUp: true,
      sendOnSignIn: true,
      autoSignInAfterVerification: true,
      expiresIn: 60 * 60,
      sendVerificationEmail: async ({ user, url }) =>
        sendLater(deps, config.publicOrigin, "verify", user.email, url),
    },
    user: {
      deleteUser: {
        enabled: true,
        // The account's audit events go with it; the deletion itself is kept without the id.
        afterDelete: async (user, request) => {
          await security.forgetUser(user.id).catch(() => deps.log("warn", "auth events of a deleted account not removed"));
          audit("account_deleted", null, request);
        },
      },
    },
    session: { expiresIn: 7 * DAY_S, updateAge: DAY_S, cookieCache: { enabled: false } },
    rateLimit: { enabled: true, storage: "memory", window: 60, max: 100, customRules: RATE_RULES },
    advanced: {
      useSecureCookies: true,
      // Explicit: Better Auth skips both checks when NODE_ENV=test; they must hold everywhere, tests included.
      disableOriginCheck: false,
      disableCSRFCheck: false,
      ipAddress: { ipAddressHeaders: ["x-forwarded-for"] },
      defaultCookieAttributes: { httpOnly: true, secure: true, sameSite: "lax", path: "/" },
    },
    plugins: [
      // Native apps: Authorization: Bearer <signed session token> instead of the cookie (server.ts keeps the
      // set-auth-token copy away from browser pages).
      accountSecurity({ store: security, log: deps.log, publicOrigin: config.publicOrigin, notifyPasswordChanged, notify: notifyMfa, providers: providersOf(config, appleSecret) }),
      // Two-step verification: TOTP authenticator app + 10 single-use backup codes (stored encrypted). Accounts
      // without a password (Google/Apple only) manage it from a fresh session.
      twoFactor({
        issuer: "Verba",
        allowPasswordless: true,
        trustDeviceMaxAge: 30 * DAY_S,
        twoFactorCookieMaxAge: 600,
        backupCodeOptions: { amount: 10, length: 10, storeBackupCodes: "encrypted" },
      }),
      // Windows and Android app sign-in through the system browser (one-time code + PKCE).
      desktopHandoff({ store: security, log: deps.log, trustedOrigins: [config.publicOrigin, ...config.nativeOrigins], publicOrigin: config.publicOrigin }),
      // Last, so its after hook sees the final cookies (no bearer copy of a session two-step sign-in replaced).
      bearer({ requireSignature: true }),
      jwt({
        jwks: { keyPairConfig: { alg: "EdDSA", crv: "Ed25519" } },
        jwt: {
          issuer: config.publicOrigin,
          audience: config.audience,
          expirationTime: TOKEN_LIFETIME,
          // The gateway needs the account (sub = user id) and the login session (sid) only: never the user object.
          definePayload: ({ session }) => ({ sid: session.id }),
        },
        disableSettingJwtHeader: true,
      }),
    ],
  });
}

export type Auth = ReturnType<typeof createAuth>;
