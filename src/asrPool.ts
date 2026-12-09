import { errorTag } from "./errors.ts";
import type { Logger } from "./upstream.ts";

const FIRST_BACKOFF_MS = 1_000;
const MIN_IDLE_MS = 5_000; // never retire pooled sockets sooner than this, whatever the provider does
const IDLE_MARGIN_MS = 5_000; // retire this long before the provider's observed idle close
const MAX_BACKOFF_MS = 60_000;
const CONNECT_TIMEOUT_MS = 10_000;

interface Options {
  /** Sockets to keep open and past `session.created`. */
  size: number;
  /** A ready socket is replaced after this long unused, before the provider closes it as idle. */
  maxIdleMs: number;
  /** Provider places the gateway may hold in all: active client sessions plus pooled sockets. */
  maxSessions: number;
  activeSessions: () => number;
  open: () => WebSocket;
  log: Logger;
}

interface Entry {
  socket: WebSocket;
  ready: boolean;
  openedAt: number;
  timer?: ReturnType<typeof setTimeout>;
}

/**
 * Pre-opened provider sockets (TCP + TLS + upgrade + `session.created` done), so a new speech session skips ~4 round
 * trips. A socket is handed to exactly one session and never comes back; the session closes it.
 */
export function createAsrPool({ size, maxIdleMs, maxSessions, activeSessions, open, log }: Options) {
  const held = new Set<Entry>(); // connecting and ready: both hold a provider place
  let failures = 0;
  let idleMs = maxIdleMs; // lowered when the provider is seen closing idle sessions sooner
  let backoff: ReturnType<typeof setTimeout> | null = null;
  let closed = false;

  const detach = (entry: Entry) => {
    held.delete(entry);
    clearTimeout(entry.timer);
    entry.socket.onmessage = null;
    entry.socket.onclose = null;
    entry.socket.onerror = null;
  };

  const retire = (entry: Entry) => {
    detach(entry);
    entry.socket.onerror = () => {}; // closing a socket that is still connecting reports an error
    entry.socket.close(1000);
  };

  const failed = (entry: Entry | null, reason: string, fields: Record<string, unknown> = {}) => {
    if (entry) {
      if (!held.has(entry)) return;
      retire(entry);
    }
    if (closed || backoff) return; // one warning and one step per backoff window
    failures += 1;
    const retryMs = Math.min(FIRST_BACKOFF_MS * 2 ** (failures - 1), MAX_BACKOFF_MS);
    log("warn", "asr warm pool refill failed", { reason, retry_ms: retryMs, ...fields });
    backoff = setTimeout(() => {
      backoff = null;
      refill();
    }, retryMs);
    backoff.unref();
  };

  const openOne = () => {
    let socket: WebSocket;
    try {
      socket = open();
    } catch (error) {
      return failed(null, "connect_failed", { error: errorTag(error) });
    }
    const entry: Entry = { socket, ready: false, openedAt: Date.now() };
    held.add(entry);
    entry.timer = setTimeout(() => failed(entry, "connect_timeout"), CONNECT_TIMEOUT_MS);
    entry.timer.unref();
    // Without a listener a refused or failed handshake could surface as an unhandled error; onclose follows it.
    socket.onerror = () => {};
    socket.onmessage = (event) => {
      if (entry.ready) return;
      let type: unknown;
      try {
        type = (JSON.parse(String(event.data)) as { type?: unknown }).type;
      } catch {
        return;
      }
      if (type !== "session.created") return;
      entry.ready = true;
      clearTimeout(entry.timer);
      entry.timer = setTimeout(() => {
        retire(entry);
        failures = 0; // it stayed healthy for its whole idle age
        refill();
      }, idleMs);
      entry.timer.unref();
    };
    socket.onclose = (event) => {
      const age = Date.now() - entry.openedAt;
      if (entry.ready && held.has(entry) && age >= MIN_IDLE_MS + IDLE_MARGIN_MS) {
        // The provider closes idle sessions sooner than we assumed: not a failure. Retire pooled sockets earlier from now
        // on (never below MIN_IDLE_MS) and replace this one at once, so the pool stays warm instead of backing off.
        retire(entry);
        const learned = Math.max(MIN_IDLE_MS, age - IDLE_MARGIN_MS);
        if (learned < idleMs) {
          idleMs = learned;
          log("info", "asr warm pool idle age lowered", { code: event.code, age_ms: age, idle_ms: idleMs });
        }
        return refill();
      }
      // Closed before session.created, or right after it: a real failure, so back off.
      failed(entry, entry.ready ? "closed_while_pooled" : "closed_before_ready", { code: event.code, age_ms: age });
    };
  };

  /** Trims the pool to the session cap, then (unless backing off) tops it up. Safe to call at any time. */
  function refill(): void {
    if (closed) return;
    // Pooled sockets hold provider places too: active + pooled never exceeds the cap; a waiting user beats a pooled socket.
    for (const entry of [...held].sort((a, b) => Number(a.ready) - Number(b.ready))) {
      if (activeSessions() + held.size <= maxSessions) break;
      retire(entry);
    }
    while (!backoff && held.size < size && activeSessions() + held.size < maxSessions) openOne();
  }

  return {
    /** A ready socket for one session, or null (the caller then opens a fresh one). Call refill() after counting the session. */
    take(): WebSocket | null {
      for (const entry of held) {
        if (!entry.ready || entry.socket.readyState !== WebSocket.OPEN) continue;
        detach(entry);
        failures = 0;
        return entry.socket;
      }
      return null;
    },
    refill,
    close(): void {
      closed = true;
      if (backoff) clearTimeout(backoff);
      backoff = null;
      for (const entry of [...held]) retire(entry);
    },
  };
}
