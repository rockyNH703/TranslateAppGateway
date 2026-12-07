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
