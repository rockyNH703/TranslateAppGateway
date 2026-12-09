import { errorTag, HttpError } from "./errors.ts";
import type { Store } from "./store.ts";
import type { Logger } from "./upstream.ts";

/** Resolves when the login session `sid` is active; rejects with 401 (ended) or 503 (cannot tell). `fresh` skips the cache. */
export type SessionCheck = (sid: string, fresh?: boolean) => Promise<void>;

const CACHE_MS = 30_000; // a sign-out or revocation takes effect within this long
const GRACE_MS = 60_000; // while the database is down, a session confirmed this recently stays allowed (revocation lag ≤ 60 s)
const MAX_SESSIONS = 10_000;

const ended = () => new HttpError(401, "unauthorized", "Session ended. Sign in again.");
const unavailable = () => new HttpError(503, "auth_unavailable", "Sign-in is temporarily unavailable. Try again shortly.", 5);

/**
 * Checks account tokens' login sessions against gw.active_sessions (the auth service's sessions, read through a view).
 * Each answer, positive or negative, is cached for 30 s; concurrent checks of one session share one query. Session ids
 * only, never request content. `store` is read on every lookup: a database can attach after startup.
 */
export function createSessionCheck(store: () => Store | null, log: Logger): SessionCheck {
  // sid -> last answer, valid until `until`; `confirmed` is when the database last said active (-Infinity: never/revoked).
  const known = new Map<string, { active: boolean; until: number; confirmed: number }>();
  const inflight = new Map<string, Promise<void>>();
  let healthy = true;

  function remember(sid: string, entry: { active: boolean; until: number; confirmed: number }): void {
    known.delete(sid); // re-inserted last, so eviction takes the least recently checked
    if (known.size >= MAX_SESSIONS) known.delete(known.keys().next().value as string);
    known.set(sid, entry);
  }

  async function lookup(sid: string): Promise<void> {
    const confirmed = known.get(sid)?.confirmed ?? -Infinity;
    let active: boolean;
    try {
      const current = store();
      if (!current) throw new Error("no database configured");
      active = await current.sessionActive(sid);
    } catch (error) {
      if (healthy) log("warn", "session check unavailable; only recently confirmed sessions are allowed", { error: errorTag(error) });
      healthy = false;
      const now = Date.now();
      if (now - confirmed >= GRACE_MS) throw unavailable();
      remember(sid, { active: true, until: Math.min(now + CACHE_MS, confirmed + GRACE_MS), confirmed });
      return;
    }
    if (!healthy) log("info", "session checks reachable again");
    healthy = true;
    const now = Date.now();
    remember(sid, { active, until: now + CACHE_MS, confirmed: active ? now : -Infinity });
    if (!active) throw ended();
  }

  return (sid, fresh = false) => {
    const entry = known.get(sid);
    if (!fresh && entry && entry.until > Date.now()) return entry.active ? Promise.resolve() : Promise.reject(ended());
    let pending = inflight.get(sid);
    if (!pending) {
      pending = lookup(sid).finally(() => inflight.delete(sid));
      inflight.set(sid, pending);
    }
    return pending;
  };
}
