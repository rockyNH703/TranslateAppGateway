import { betterAuth, type BetterAuthOptions } from "better-auth";
import { captcha } from "better-auth/plugins/captcha";
import { jwt } from "better-auth/plugins/jwt";
import type { AuthServiceConfig } from "./config.ts";
import type { Mailer } from "./email.ts";

export type LogFn = (level: "info" | "warn" | "error", message: string, fields?: Record<string, unknown>) => void;

export interface AuthDeps {
  /** A pg Pool (search_path auth) in production; a memory adapter in tests. */
  database: BetterAuthOptions["database"];
  mailer: Mailer;
  log: LogFn;
  /** Tests point the Turnstile check at a local fake; production uses Cloudflare's siteverify. */
  siteVerifyURL?: string;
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
};

/** Sends an account email without making the response wait (timing would reveal whether an address exists). */
function sendLater(deps: AuthDeps, kind: string, to: string, subject: string, text: string): void {
  void deps.mailer.send({ to, subject, text }).catch((error: unknown) => {
    // Never the address or the link: only which kind of email failed and the provider status.
    deps.log("error", "account email failed", { kind, error: error instanceof Error ? error.message.slice(0, 80) : "unknown" });
  });
}

export function createAuth(config: AuthServiceConfig, deps: AuthDeps) {
  const host = new URL(config.publicOrigin).hostname;
  return betterAuth({
    appName: "Verba",
    baseURL: `${config.publicOrigin}${BASE_PATH}`,
    basePath: BASE_PATH,
    secret: config.secret,
    database: deps.database,
    trustedOrigins: [config.publicOrigin],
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
        sendLater(deps, "reset", user.email, "Reset your Verba password", `Someone asked to reset the password of your Verba account.\n\nSet a new password: ${url}\n\nThis link works for one hour. If it was not you, ignore this email.`),
    },
    emailVerification: {
      sendOnSignUp: true,
      sendOnSignIn: true,
      autoSignInAfterVerification: true,
      expiresIn: 60 * 60,
      sendVerificationEmail: async ({ user, url }) =>
        sendLater(deps, "verify", user.email, "Confirm your Verba account", `Welcome to Verba.\n\nConfirm your email address: ${url}\n\nThis link works for one hour. If you did not create an account, ignore this email.`),
    },
    user: { deleteUser: { enabled: true } },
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
      captcha({
        provider: "cloudflare-turnstile",
        secretKey: config.turnstile.secretKey,
        endpoints: ["/sign-up/email", "/sign-in/email", "/request-password-reset", "/send-verification-email"],
        ...(config.environment === "prod" ? { allowedHostnames: [host] } : {}),
        ...(deps.siteVerifyURL ? { siteVerifyURLOverride: deps.siteVerifyURL } : {}),
      }),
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
