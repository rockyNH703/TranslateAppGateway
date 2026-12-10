/**
 * Account-security state the auth service keeps beside Better Auth's own tables (migration 003, schema auth):
 * - per-address sign-in throttle: Better Auth limits per client address only, so one attacker on many addresses could
 *   guess one account's password without end; keyed by a hash of the normalised email, never the email itself;
 * - auth events: a security audit trail (sign-in, sign-out, password changes, revocations, deletion) with the address
 *   truncated to /24 (IPv4) or /48 (IPv6) and a short user agent; 90-day retention; a deleted account's events go too;
 * - purge: unverified accounts after 24 h, expired sessions and verification rows, old events and throttle rows.
 * Plus the password policy shared by sign-up, reset and change.
 */
import { createHmac } from "node:crypto";
import type { Pool } from "pg";

/** Per email and client network (/24 or /48): a guesser's budget, without letting one network lock the owner out. */
export const THROTTLE_MAX_FAILURES = 5;
/** Per email over all networks: stops a distributed guesser; reaching it is a deliberate attack on that account. */
export const THROTTLE_MAX_PER_EMAIL = 30;
/** Per signed-in account, for the password re-checks of change-password and delete-user. */
export const THROTTLE_MAX_REAUTH = 5;
export const THROTTLE_WINDOW_MS = 15 * 60_000;
export const EVENT_RETENTION_DAYS = 90;
export const UNVERIFIED_TTL_HOURS = 24;

export type AuthEventType =
  | "sign_up"
  | "sign_in"
  | "sign_in_failed"
  | "sign_in_throttled"
  | "sign_out"
  | "email_verified"
  | "password_changed"
  | "password_reset"
  | "sessions_revoked"
  | "account_deleted"
  | "mfa_enabled"
  | "mfa_disabled"
  | "mfa_backup_codes_regenerated"
  | "mfa_challenge_passed"
  | "mfa_challenge_failed"
  | "social_sign_in"
  | "social_linked"
  | "desktop_handoff";

export interface AuthEvent {
  userId: string | null;
  type: AuthEventType;
  ip: string | null;
  userAgent: string | null;
}

export interface SecurityStore {
  /** Atomically counts one attempt for this key; returns the attempts in the current window and its start. */
  reserveAttempt(key: string, now?: number): Promise<{ count: number; windowStart: number }>;
  clearFailures(key: string): Promise<void>;
  recordEvent(event: AuthEvent): Promise<void>;
  /** Removes a deleted account's events (its deletion is recorded without the id). */
  forgetUser(userId: string): Promise<void>;
  purge(): Promise<Record<string, number>>;
}

/** HMAC (server secret) of the parts: a stolen table cannot be checked against a list of emails. */
export const throttleKey = (secret: string, ...parts: string[]): string =>
  createHmac("sha256", secret).update(parts.map((p) => p.trim().toLowerCase()).join("\n")).digest("hex");

/** 203.0.113.7 -> 203.0.113.0/24; 2001:db8:1:2::5 -> 2001:db8:1::/48; anything else -> null. */
export function ipPrefix(ip: string | null | undefined): string | null {
  const value = (ip ?? "").split(",")[0].trim();
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.\d{1,3}$/.exec(value);
  if (v4) return `${v4[1]}.${v4[2]}.${v4[3]}.0/24`;
  if (value.includes(":") && /^[0-9a-fA-F:]+$/.test(value)) {
    const [head] = value.split("::");
    const groups = head.split(":").filter(Boolean).slice(0, 3);
    while (groups.length < 3) groups.push("0");
    return `${groups.join(":").toLowerCase()}::/48`;
  }
  return null;
}

const shortAgent = (ua: string | null | undefined): string | null => (ua ? ua.slice(0, 200) : null);

export function createPgSecurityStore(pool: Pool): SecurityStore {
  return {
    async reserveAttempt(key, now = Date.now()) {
      // One statement: count this attempt and read the count back, so a burst of parallel attempts cannot all pass
      // the check before any is counted. A window older than THROTTLE_WINDOW_MS starts over at 1.
      const { rows } = await pool.query<{ failures: number; window_start: Date }>(
        `INSERT INTO auth.login_throttle (key, window_start, failures) VALUES ($1, to_timestamp($2 / 1000.0), 1)
         ON CONFLICT (key) DO UPDATE SET
           failures = CASE WHEN auth.login_throttle.window_start < to_timestamp($2 / 1000.0) - make_interval(secs => $3 / 1000.0) THEN 1 ELSE auth.login_throttle.failures + 1 END,
           window_start = CASE WHEN auth.login_throttle.window_start < to_timestamp($2 / 1000.0) - make_interval(secs => $3 / 1000.0) THEN to_timestamp($2 / 1000.0) ELSE auth.login_throttle.window_start END
         RETURNING failures, window_start`,
        [key, now, THROTTLE_WINDOW_MS],
      );
      return { count: rows[0].failures, windowStart: rows[0].window_start.getTime() };
    },
    async clearFailures(key) {
      await pool.query("DELETE FROM auth.login_throttle WHERE key = $1", [key]);
    },
    async recordEvent(e) {
      await pool.query("INSERT INTO auth.auth_events (user_id, type, ip_prefix, user_agent) VALUES ($1, $2, $3, $4)", [e.userId, e.type, ipPrefix(e.ip), shortAgent(e.userAgent)]);
    },
    async forgetUser(userId) {
      await pool.query("DELETE FROM auth.auth_events WHERE user_id = $1", [userId]);
    },
    async purge() {
      // Each step on its own: one failing step does not stop the others (-1 = that step failed).
      const count = async (sql: string) => {
        try {
          return (await pool.query(sql)).rowCount ?? 0;
        } catch {
          return -1;
        }
      };
      return {
        unverifiedUsers: await count(`DELETE FROM auth."user" WHERE "emailVerified" = false AND "createdAt" < now() - interval '${UNVERIFIED_TTL_HOURS} hours'`),
        expiredSessions: await count(`DELETE FROM auth."session" WHERE "expiresAt" < now()`),
        expiredVerifications: await count(`DELETE FROM auth."verification" WHERE "expiresAt" < now()`),
        oldEvents: await count(`DELETE FROM auth.auth_events WHERE at < now() - interval '${EVENT_RETENTION_DAYS} days'`),
        oldThrottle: await count(`DELETE FROM auth.login_throttle WHERE window_start < now() - interval '1 day'`),
      };
    },
  };
}

/** Tests and dev: the same behaviour in memory. */
export function createMemorySecurityStore(): SecurityStore & { events: (AuthEvent & { ipPrefix: string | null })[] } {
  const throttle = new Map<string, { failures: number; windowStart: number }>();
  const events: (AuthEvent & { ipPrefix: string | null })[] = [];
  return {
    events,
    async reserveAttempt(key, now = Date.now()) {
      const s = throttle.get(key);
      const next = !s || s.windowStart < now - THROTTLE_WINDOW_MS ? { failures: 1, windowStart: now } : { ...s, failures: s.failures + 1 };
      throttle.set(key, next);
      return { count: next.failures, windowStart: next.windowStart };
    },
    async clearFailures(key) {
      throttle.delete(key);
    },
    async recordEvent(e) {
      events.push({ ...e, ip: null, userAgent: shortAgent(e.userAgent), ipPrefix: ipPrefix(e.ip) });
    },
    async forgetUser(userId) {
      for (let i = events.length - 1; i >= 0; i--) if (events[i].userId === userId) events.splice(i, 1);
    },
    async purge() {
      return {};
    },
  };
}

// The most common passwords of 10+ characters (the minimum length) from public breach corpora, lower-cased; checked
// case-insensitively after removing spaces. Length is the main rule (NIST SP 800-63B); this list stops the obvious.
const COMMON_PASSWORDS = new Set([
  "1234567890", "12345678910", "123456789a", "1234567890a", "0123456789", "0987654321", "1111111111", "0000000000",
  "1234512345", "1122334455", "1q2w3e4r5t", "1qaz2wsx3edc", "qwertyuiop", "qwertyuiop123", "qwerty1234", "qwerty12345",
  "qwerty123456", "asdfghjkl1", "asdfghjkl123", "zxcvbnm123", "password12", "password123", "password1234", "password12345",
  "password!123", "passw0rd123", "p@ssw0rd123", "p@ssword123", "iloveyou12", "iloveyou123", "princess123", "football123",
  "baseball123", "superman123", "batman1234", "starwars123", "monkey12345", "dragon12345", "sunshine123", "welcome123",
  "welcome1234", "letmein1234", "trustno1234", "abc1234567", "abcd123456", "abcdefghij", "abcdefg123", "aaaaaaaaaa",
  "computer123", "internet123", "michael123", "jennifer123", "charlie123", "liverpool1", "chocolate1", "q1w2e3r4t5",
  "q1w2e3r4t5y6", "zaq12wsxcde3", "1qazxsw23edc", "changeme123", "administrator", "adminadmin", "admin12345", "admin123456",
  "rootroot12", "master12345", "football1", "verba12345", "verbaverba", "translate1", "translate123", "translator1",
]);

export type PasswordProblem = "PASSWORD_TOO_COMMON" | "PASSWORD_CONTAINS_EMAIL";

/** Why this password is refused, or null. Length limits are Better Auth's (10–128). */
export function passwordProblem(password: string, email?: string | null, name?: string | null): PasswordProblem | null {
  const plain = password.toLowerCase().replace(/\s+/g, "");
  if (COMMON_PASSWORDS.has(plain) || /^(.)\1+$/.test(plain)) return "PASSWORD_TOO_COMMON";
  const local = (email ?? "").split("@")[0].toLowerCase().replace(/[^a-z0-9]/g, "");
  if (local.length >= 4 && plain.replace(/[^a-z0-9]/g, "").includes(local)) return "PASSWORD_CONTAINS_EMAIL";
  for (const part of (name ?? "").toLowerCase().split(/\s+/)) if (part.length >= 4 && plain.includes(part)) return "PASSWORD_CONTAINS_EMAIL";
  return null;
}

export const PASSWORD_MESSAGES: Record<PasswordProblem, string> = {
  PASSWORD_TOO_COMMON: "This password is too common. Choose a longer, less predictable one.",
  PASSWORD_CONTAINS_EMAIL: "Your password can't contain your email name or your name.",
};
