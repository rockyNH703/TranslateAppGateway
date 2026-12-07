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

/**
 * Spend ceiling per fixed window for the whole process (e.g. provider characters per hour), so a flood of fresh
 * sessions cannot run up an unbounded provider bill. shortcut: in-memory per process; share it (Redis) when scaling out.
 */
export class Budget {
  readonly limit: number;
  readonly windowMs: number;
  #used = 0;
  #windowStart: number;

  constructor(limit: number, windowMs = 3_600_000, now = Date.now()) {
    this.limit = limit;
    this.windowMs = windowMs;
    this.#windowStart = now;
  }

  /** Reserves `amount`. Returns 0 when allowed, otherwise the seconds until the window resets. */
  spend(amount: number, now = Date.now()): number {
    if (now - this.#windowStart >= this.windowMs) {
      this.#windowStart = now;
      this.#used = 0;
    }
    if (this.#used + amount > this.limit) return Math.max(1, Math.ceil((this.#windowStart + this.windowMs - now) / 1000));
    this.#used += amount;
    return 0;
  }

  /** True once the current window has ended (the budget is full again). */
  expired(now = Date.now()): boolean {
    return now - this.#windowStart >= this.windowMs;
  }
}

/** A Budget per key, e.g. provider characters per IP per hour. shortcut: in-memory per process, like RateLimiter. */
export class KeyedBudget {
  readonly limit: number;
  readonly windowMs: number;
  #budgets = new Map<string, Budget>();

  constructor(limit: number, windowMs = 3_600_000) {
    this.limit = limit;
    this.windowMs = windowMs;
  }

  /** Reserves `amount` for `key`. Returns 0 when allowed, otherwise the seconds until that key's window resets. */
  spend(key: string, amount: number, now = Date.now()): number {
    let budget = this.#budgets.get(key);
    if (!budget) {
      budget = new Budget(this.limit, this.windowMs, now);
      this.#budgets.set(key, budget);
    }
    return budget.spend(amount, now);
  }

  /** Drops keys whose window has ended (called periodically to bound memory). */
  sweep(now = Date.now()): void {
    for (const [key, budget] of this.#budgets) if (budget.expired(now)) this.#budgets.delete(key);
  }
}
