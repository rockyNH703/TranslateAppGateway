import type { Budget, KeyedBudget } from "./rateLimit.ts";
import type { BudgetRow, EventRow, Store } from "./store.ts";
import type { Logger } from "./upstream.ts";

const FLUSH_MS = 5_000;
const HOUR_MS = 3_600_000;
const EVENT_RETENTION_MS = 30 * 24 * HOUR_MS;
const MAX_PENDING_EVENTS = 10_000; // bounds memory while the database is unreachable

export interface PersistedBudgets {
  /** Whole-gateway budgets by name. */
  global: Record<string, Budget>;
  /** Per-address budgets by name. */
  perIp: Record<string, KeyedBudget>;
}

export interface Persistence {
  /** Loads persisted windows into the budgets. Never throws. */
  restore(): Promise<void>;
  /** Counts one security event (aggregated per hour, kind and address fingerprint). */
  record(kind: string, ipFingerprint: string): void;
  /** True when persistence works (or is not configured); false when a configured database is unreachable. */
  ready(): Promise<boolean>;
  /** Writes pending rows now (deploys and tests); never throws. */
  flush(): Promise<void>;
  /** Final flush, then closes the store. */
  close(): Promise<void>;
}

/**
 * Keeps budgets across restarts and stores security-event counts. The request path never waits on the database:
 * counters live in memory and are flushed every few seconds; while the database is down they keep working in memory.
 */
export function createPersistence(
  store: Store | null,
  budgets: PersistedBudgets,
  log: Logger,
  options: { required?: boolean; now?: () => number } = {},
): Persistence {
  const now = options.now ?? (() => Date.now());
  const pendingEvents = new Map<string, EventRow>();
  const retryBudgets = new Map<string, BudgetRow>(); // rows a failed flush could not write; newest wins
  let healthy = true;
  let dropped = 0;
  let lastPurge = 0;
  let flushing: Promise<void> | null = null;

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
      for (const row of keyed.takeDirty()) retryBudgets.set(`${name}\n${row.key}`, { name, ...row });
    }
    const events = [...pendingEvents.values()];
    pendingEvents.clear();
    try {
      await store.saveBudgets([...retryBudgets.values()]);
      retryBudgets.clear();
      await store.addEvents(events);
      if (now() - lastPurge > HOUR_MS) {
        await store.purge(now() - EVENT_RETENTION_MS);
        lastPurge = now();
      }
      if (!healthy) log("info", "database reachable again");
      healthy = true;
    } catch (error) {
      for (const event of events) addEvent(event);
      if (healthy) log("warn", "database unavailable; budgets kept in memory", { error: (error as Error).message });
      healthy = false;
    }
  }

  const flush = (): Promise<void> => {
    flushing ??= write().finally(() => (flushing = null));
    return flushing;
  };

  const timer = store ? setInterval(() => void flush(), FLUSH_MS) : null;
  timer?.unref();

  return {
    async restore() {
      if (!store) return;
      try {
        for (const row of await store.loadBudgets()) {
          if (row.key === "") budgets.global[row.name]?.restore(row.windowStart, row.used, now());
          else budgets.perIp[row.name]?.restore(row.key, row.windowStart, row.used, now());
        }
      } catch (error) {
        log("warn", "could not restore budgets; starting with full budgets", { error: (error as Error).message });
      }
    },
    record(kind, ipFingerprint) {
      if (!store) return;
      addEvent({ hour: Math.floor(now() / HOUR_MS) * HOUR_MS, kind, ip: ipFingerprint, count: 1 });
    },
    async ready() {
      if (!store) return !options.required;
      try {
        await store.ping();
        return true;
      } catch {
        return false;
      }
    },
    flush,
    async close() {
      if (timer) clearInterval(timer);
      await flush();
      await store?.close().catch(() => undefined);
    },
  };
}
