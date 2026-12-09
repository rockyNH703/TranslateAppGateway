import type { Budget, KeyedBudget, SettleResult } from "./rateLimit.ts";
import type { BudgetDeltaRow, EventRow, Store } from "./store.ts";
import { errorTag } from "./errors.ts";
import type { Logger } from "./upstream.ts";

const FLUSH_MS = 5_000;
const HOUR_MS = 3_600_000;
const EVENT_RETENTION_MS = 30 * 24 * HOUR_MS;
const MAX_PENDING_EVENTS = 10_000; // bounds memory while the database is unreachable
const MAX_EVENT_KEYS_PER_HOUR = 2_000; // bounds rows: further distinct addresses in an hour count as "overflow" (I9-4)
const READY_CACHE_MS = 2_000; // /readyz is public through the edge; never one database round trip per probe (I9-3)

export interface PersistedBudgets {
  /** Whole-gateway budgets by name. */
  global: Record<string, Budget>;
  /** Keyed budgets (per address, per user) by name. */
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
    // Each budget hands over only what this process spent since its last write; the database adds it to the window and
    // returns the shared total, so several instances add up instead of overwriting each other.
    const taken: Array<BudgetDeltaRow & { settle: (result: SettleResult) => void }> = [];
    for (const [name, budget] of Object.entries(budgets.global)) {
      const delta = budget.takeDelta(now(), true); // also a zero delta, to read the other instances' spend
      if (delta) taken.push({ name, key: "", ...delta, settle: (result) => budget.settle(delta.windowStart, result, now()) });
    }
    for (const [name, keyed] of Object.entries(budgets.perIp)) {
      for (const delta of keyed.takeDeltas(now())) {
        taken.push({ name, ...delta, settle: (result) => keyed.settle(delta.key, delta.windowStart, result, now()) });
      }
    }
    const events = [...pendingEvents.values()];
    pendingEvents.clear();
    let settled = false;
    try {
      const totals = new Map((await store.addBudgets(taken.map(({ settle: _, ...row }) => row))).map((r) => [`${r.name}
${r.key}`, r]));
      for (const row of taken) {
        const total = totals.get(`${row.name}
${row.key}`);
        row.settle(total && total.windowStart === row.windowStart ? { total: total.used } : "drop");
      }
      settled = true;
      await store.addEvents(events);
      if (!healthy) log("info", "database reachable again");
      healthy = true;
    } catch (error) {
      if (!settled) for (const row of taken) row.settle("retry"); // written again with the next flush
      for (const event of events) addEvent(event);
      if (healthy) log("warn", "database unavailable; budgets kept in memory", { error: errorTag(error) });
      healthy = false;
      return;
    }
    // Retention is housekeeping: its failure must not re-queue events that were already written (I9-6).
    if (now() - lastPurge > HOUR_MS) {
      try {
        await store.purge(now() - EVENT_RETENTION_MS);
        lastPurge = now();
      } catch (error) {
        log("warn", "security event retention purge failed", { error: errorTag(error) });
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
      log("warn", "could not restore budgets; starting with full budgets", { error: errorTag(error) });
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
