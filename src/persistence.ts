import type { Budget, KeyedBudget } from "./rateLimit.ts";
import type { BudgetRow, EventRow, Store } from "./store.ts";
import type { Logger } from "./upstream.ts";

const FLUSH_MS = 5_000;
const HOUR_MS = 3_600_000;
const EVENT_RETENTION_MS = 30 * 24 * HOUR_MS;
const MAX_PENDING_EVENTS = 10_000; // bounds memory while the database is unreachable
const MAX_RETRY_ROWS = 50_000; // the same for budget rows (per-client keys are caller-chosen)
const MAX_EVENT_KEYS_PER_HOUR = 2_000; // bounds rows: further distinct addresses in an hour count as "overflow" (I9-4)
const READY_CACHE_MS = 2_000; // /readyz is public through the edge; never one database round trip per probe (I9-3)

export interface PersistedBudgets {
  /** Whole-gateway budgets by name. */
  global: Record<string, Budget>;
  /** Per-address budgets by name. */
  perIp: Record<string, KeyedBudget>;
}

export interface Persistence {
  /** Loads persisted windows into the budgets. Never throws. */
  restore(): Promise<void>;
  /** Uses a store that became reachable after startup (I9-2): restores, then starts flushing. */
  attach(store: Store): Promise<void>;
  /** Counts one security event (aggregated per hour, kind and address fingerprint). */
  record(kind: string, ipFingerprint: string): void;
  /** True when persistence works (or is not configured); false when a configured database is unreachable. */
  ready(): Promise<boolean>;
  /** Writes pending rows now (deploys and tests); never throws. */
  flush(): Promise<void>;
  /** Final flush, then closes the store. Safe to call twice. */
  close(): Promise<void>;
}

/**
 * Keeps budgets across restarts and stores security-event counts. The request path never waits on the database:
 * counters live in memory and are flushed every few seconds; while the database is down they keep working in memory.
 */
export function createPersistence(
  initialStore: Store | null,
  budgets: PersistedBudgets,
  log: Logger,
  options: { required?: boolean; now?: () => number } = {},
): Persistence {
  const now = options.now ?? (() => Date.now());
  let store = initialStore;
  const pendingEvents = new Map<string, EventRow>();
  const retryBudgets = new Map<string, BudgetRow>(); // rows a failed flush could not write; newest wins
  let hourKeys = { hour: -1, keys: new Set<string>() };
  let healthy = true;
  let dropped = 0;
  let lastPurge = 0;
  let flushing: Promise<void> | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;
  let readyCache = { at: -Infinity, value: false };
  let closing: Promise<void> | null = null;

  function addEvent(event: EventRow): void {
    const key = `${event.hour}\n${event.kind}\n${event.ip}`;
    const existing = pendingEvents.get(key);
    if (existing) {
      existing.count += event.count;
    } else if (pendingEvents.size < MAX_PENDING_EVENTS) {
      pendingEvents.set(key, { ...event });
    } else if (dropped++ === 0) {
      log("warn", "security event buffer full; new event kinds are only in the logs until the next flush");
    }
  }

  async function write(): Promise<void> {
    if (!store) return;
    for (const [name, budget] of Object.entries(budgets.global)) retryBudgets.set(`${name}\n`, { name, key: "", ...budget.state() });
    for (const [name, keyed] of Object.entries(budgets.perIp)) {
      for (const row of keyed.takeDirty()) {
        if (retryBudgets.size >= MAX_RETRY_ROWS) break; // database down for long: later rows stay in memory only
        retryBudgets.set(`${name}\n${row.key}`, { name, ...row });
      }
    }
    const events = [...pendingEvents.values()];
    pendingEvents.clear();
    try {
      await store.saveBudgets([...retryBudgets.values()]);
      retryBudgets.clear();
      await store.addEvents(events);
      if (!healthy) log("info", "database reachable again");
      healthy = true;
    } catch (error) {
      for (const event of events) addEvent(event);
      if (healthy) log("warn", "database unavailable; budgets kept in memory", { error: (error as Error).message });
      healthy = false;
      return;
    }
    // Retention is housekeeping: its failure must not re-queue events that were already written (I9-6).
    if (now() - lastPurge > HOUR_MS) {
      try {
        await store.purge(now() - EVENT_RETENTION_MS);
        lastPurge = now();
      } catch (error) {
        log("warn", "security event retention purge failed", { error: (error as Error).message });
      }
    }
  }

  const flush = (): Promise<void> => {
    flushing ??= write().finally(() => (flushing = null));
    return flushing;
  };

  function startTimer(): void {
    if (timer || !store) return;
    timer = setInterval(() => void flush(), FLUSH_MS);
    timer.unref();
  }

  async function restore(): Promise<void> {
    if (!store) return;
    try {
      for (const row of await store.loadBudgets()) {
        if (row.key === "") budgets.global[row.name]?.restore(row.windowStart, row.used, now());
        else budgets.perIp[row.name]?.restore(row.key, row.windowStart, row.used, now());
      }
    } catch (error) {
      log("warn", "could not restore budgets; starting with full budgets", { error: (error as Error).message });
    }
  }

  startTimer();

  return {
    restore,
    async attach(lateStore) {
      if (store || closing) return;
      store = lateStore;
      await restore();
      startTimer();
      log("info", "database connected after startup; budgets restored");
    },
    record(kind, ipFingerprint) {
      if (!store && !options.required) return;
      const hour = Math.floor(now() / HOUR_MS) * HOUR_MS;
      if (hourKeys.hour !== hour) hourKeys = { hour, keys: new Set() };
      const id = `${kind}\n${ipFingerprint}`;
      if (!hourKeys.keys.has(id)) {
        if (hourKeys.keys.size >= MAX_EVENT_KEYS_PER_HOUR) return addEvent({ hour, kind, ip: "overflow", count: 1 });
        hourKeys.keys.add(id);
      }
      addEvent({ hour, kind, ip: ipFingerprint, count: 1 });
    },
    async ready() {
      if (!store) return !options.required;
      if (now() - readyCache.at < READY_CACHE_MS) return readyCache.value;
      let value = true;
      try {
        await store.ping();
      } catch {
        value = false;
      }
      readyCache = { at: now(), value };
      return value;
    },
    flush,
    close() {
      closing ??= (async () => {
        if (timer) clearInterval(timer);
        await flush(); // may only join a flush that started before the counters' last change
        await flush(); // so flush once more to write everything up to now (I9-7)
        await store?.close().catch(() => undefined);
      })();
      return closing;
    },
  };
}
