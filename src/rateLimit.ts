/**
 * In-memory token bucket. One instance per limit. Correct for a single gateway process; when scaling out, move
 * the buckets to a shared store (e.g. Redis) behind the same `take` signature.
 */
export class RateLimiter {
  readonly capacity: number;
  readonly perMinute: number;
  #buckets = new Map<string, { tokens: number; updated: number }>();

  constructor(perMinute: number, burst = perMinute) {
    this.perMinute = perMinute;
    this.capacity = burst;
  }

  /** Takes one token. Returns 0 when allowed, otherwise the seconds to wait. */
  take(key: string, now = Date.now()): number {
    const refillPerMs = this.perMinute / 60_000;
    const bucket = this.#buckets.get(key) ?? { tokens: this.capacity, updated: now };
    bucket.tokens = Math.min(this.capacity, bucket.tokens + (now - bucket.updated) * refillPerMs);
    bucket.updated = now;
    if (bucket.tokens >= 1) {
      bucket.tokens -= 1;
      this.#buckets.set(key, bucket);
      return 0;
    }
    this.#buckets.set(key, bucket);
    return Math.max(1, Math.ceil((1 - bucket.tokens) / refillPerMs / 1000));
  }

  /** Drops buckets that have refilled completely (called periodically to bound memory). */
  sweep(now = Date.now()): void {
    const fullAfterMs = (this.capacity / this.perMinute) * 60_000;
    for (const [key, bucket] of this.#buckets) if (now - bucket.updated > fullAfterMs) this.#buckets.delete(key);
  }
}

export const HOUR_MS = 3_600_000;

/** Start of the fixed window containing `now`. Aligned to the clock, so every gateway instance shares the same windows. */
export const alignedStart = (now: number, windowMs = HOUR_MS): number => Math.floor(now / windowMs) * windowMs;

/** What a flush writes for one budget: spend added in this process since the last successful write. */
export interface BudgetDelta {
  windowStart: number;
  delta: number;
}

/** Outcome of writing a delta: the database's total for the window, try again later, or give up (the window moved on). */
export type SettleResult = { total: number } | "retry" | "drop";

/**
 * Spend ceiling per fixed, clock-aligned window (e.g. provider characters per hour), so a flood of fresh sessions cannot
 * run up an unbounded provider bill. Checks and spends happen synchronously in one event-loop turn, so concurrent requests
 * in this process cannot overspend. Persistence is additive: each process writes only what it spent since its last write
 * (`takeDelta`) and adopts the database's total for the window (`settle`), so several instances add up instead of
 * overwriting each other. Across instances the ceiling is eventually consistent (at most one flush interval of
 * overshoot); a shared store (Valkey) makes it exact when that is needed.
 */
export class Budget {
  readonly limit: number;
  readonly windowMs: number;
  #windowStart: number;
  #used = 0; // everything known to be spent in this window (database total plus this process's unwritten spend)
  #pending = 0; // spent here, not yet taken by a flush
  #inflight = 0; // taken by a flush whose write has not settled yet

  constructor(limit: number, windowMs = HOUR_MS, now = Date.now()) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.#windowStart = alignedStart(now, windowMs);
  }

  #roll(now: number): void {
    const start = alignedStart(now, this.windowMs);
    if (start === this.#windowStart) return;
    this.#windowStart = start;
    this.#used = 0;
    this.#pending = 0;
    this.#inflight = 0;
  }

  /** Seconds until `amount` fits (0 when it fits now). Changes nothing: lets a caller check several budgets first. */
  wait(amount: number, now = Date.now()): number {
    this.#roll(now);
    if (this.#used + amount <= this.limit) return 0;
    return Math.max(1, Math.ceil((this.#windowStart + this.windowMs - now) / 1000));
  }

  /** Reserves `amount`. Returns 0 when allowed, otherwise the seconds until the window resets. */
  spend(amount: number, now = Date.now()): number {
    const wait = this.wait(amount, now);
    if (wait > 0) return wait;
    this.#used += amount;
    this.#pending += amount;
    return 0;
  }

  /**
   * Gives back a reservation the provider never served (same window only). Spend already written to the database stays
   * counted there and comes back with the next settle (over-counting is the safe direction for a spend ceiling).
   */
  refund(amount: number, windowStart: number, now = Date.now()): void {
    this.#roll(now);
    if (windowStart !== this.#windowStart || amount <= 0) return;
    this.#used = Math.max(0, this.#used - amount);
    this.#pending -= Math.min(amount, this.#pending);
  }

  /** Hands the unwritten spend to a flush. `always` also returns a zero delta (to read other instances' totals). */
  takeDelta(now = Date.now(), always = false): BudgetDelta | null {
    this.#roll(now);
    if (this.#pending === 0 && !always) return null;
    const delta = { windowStart: this.#windowStart, delta: this.#pending };
    this.#inflight += this.#pending;
    this.#pending = 0;
    return delta;
  }

  /** Applies the outcome of writing a delta taken for `windowStart`. Outcomes for an older window are ignored. */
  settle(windowStart: number, result: SettleResult, now = Date.now()): void {
    this.#roll(now);
    if (windowStart !== this.#windowStart) return;
    if (result === "retry") this.#pending += this.#inflight;
    else if (result !== "drop" && Number.isFinite(result.total) && result.total >= 0) this.#used = result.total + this.#pending;
    this.#inflight = 0;
  }

  /** Adopts a persisted total for the current window (restart, or a database that came back); other windows are ignored. */
  restore(windowStart: number, used: number, now = Date.now()): void {
    this.#roll(now);
    if (windowStart !== this.#windowStart || !Number.isFinite(used) || used < 0) return;
    this.#used = used + this.#pending + this.#inflight;
  }

  /** True once the window has ended (the budget is full again). */
  expired(now = Date.now()): boolean {
    return alignedStart(now, this.windowMs) !== this.#windowStart;
  }

  /** The current window (tests and diagnostics). */
  state(): { windowStart: number; used: number } {
    return { windowStart: this.#windowStart, used: this.#used };
  }
}

/** A Budget per key, e.g. provider characters per IP per hour. shortcut: in-memory per process, like RateLimiter. */
const MAX_DIRTY_KEYS = 50_000;

export class KeyedBudget {
  readonly limit: number;
  readonly windowMs: number;
  #budgets = new Map<string, Budget>();
  #dirty = new Set<string>();

  constructor(limit: number, windowMs = HOUR_MS) {
    this.limit = limit;
    this.windowMs = windowMs;
  }

  #get(key: string, now: number): Budget {
    let budget = this.#budgets.get(key);
    if (!budget) {
      budget = new Budget(this.limit, this.windowMs, now);
      this.#budgets.set(key, budget);
    }
    return budget;
  }

  #markDirty(key: string): void {
    // Bounded: without a reachable store nothing drains it, and keys come from callers.
    if (this.#dirty.size < MAX_DIRTY_KEYS) this.#dirty.add(key);
  }

  /** Seconds until `amount` fits for `key` (0 when it fits now). Changes nothing and creates no entry. */
  wait(key: string, amount: number, now = Date.now()): number {
    const budget = this.#budgets.get(key);
    if (budget) return budget.wait(amount, now);
    if (amount <= this.limit) return 0;
    return Math.max(1, Math.ceil((alignedStart(now, this.windowMs) + this.windowMs - now) / 1000));
  }

  /** Reserves `amount` for `key`. Returns 0 when allowed, otherwise the seconds until that key's window resets. */
  spend(key: string, amount: number, now = Date.now()): number {
    this.#markDirty(key);
    return this.#get(key, now).spend(amount, now);
  }

  refund(key: string, amount: number, windowStart: number, now = Date.now()): void {
    this.#budgets.get(key)?.refund(amount, windowStart, now);
  }

  /** Unwritten spend per key since the last call (only these need writing). */
  takeDeltas(now = Date.now()): Array<BudgetDelta & { key: string }> {
    const rows = [...this.#dirty].flatMap((key) => {
      const delta = this.#budgets.get(key)?.takeDelta(now);
      return delta ? [{ key, ...delta }] : [];
    });
    this.#dirty.clear();
    return rows;
  }

  settle(key: string, windowStart: number, result: SettleResult, now = Date.now()): void {
    const budget = this.#budgets.get(key);
    if (!budget) return;
    budget.settle(windowStart, result, now);
    if (result === "retry") this.#markDirty(key);
  }

  /** Adopts a persisted total for `key` (ignored unless it is for the current window). */
  restore(key: string, windowStart: number, used: number, now = Date.now()): void {
    if (windowStart !== alignedStart(now, this.windowMs)) return;
    this.#get(key, now).restore(windowStart, used, now);
  }

  /** Drops keys whose window has ended (called periodically to bound memory). */
  sweep(now = Date.now()): void {
    for (const [key, budget] of this.#budgets) if (budget.expired(now)) this.#budgets.delete(key);
  }
}
