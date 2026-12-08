import { createHash } from "node:crypto";

/** A fixed-length cache key: identical inputs give identical keys, and the key never contains the text itself. */
export const cacheKey = (parts: unknown[]): string => createHash("sha256").update(JSON.stringify(parts)).digest("hex");

interface Entry<V> {
  value: V;
  bytes: number;
  expires: number;
}

/**
 * Bounded in-memory LRU with a TTL, capped by entry count and by (approximate) bytes, whichever is reached first. A Map
 * iterates in insertion order and a read re-inserts, so the first key is always the least recently used.
 * Nothing is written to disk or logged. shortcut: per process; share it (Redis) when the gateway scales out.
 */
export class LruCache<V> {
  readonly maxEntries: number;
  readonly maxBytes: number;
  readonly ttlMs: number;
  #entries = new Map<string, Entry<V>>();
  #bytes = 0;

  constructor(maxEntries: number, maxBytes: number, ttlMs: number) {
    this.maxEntries = maxEntries;
    this.maxBytes = maxBytes;
    this.ttlMs = ttlMs;
  }

  get size(): number {
    return this.#entries.size;
  }

  get bytes(): number {
    return this.#bytes;
  }

  get(key: string, now = Date.now()): V | undefined {
    const entry = this.#entries.get(key);
    if (!entry) return undefined;
    this.#entries.delete(key);
    if (entry.expires <= now) {
      this.#bytes -= entry.bytes;
      return undefined;
    }
    this.#entries.set(key, entry); // most recently used
    return entry.value;
  }

  /** Stores `value` (charged `bytes`), then evicts least recently used entries until both caps hold again. */
  set(key: string, value: V, bytes: number, now = Date.now()): void {
    this.delete(key);
    if (bytes > this.maxBytes) return;
    this.#entries.set(key, { value, bytes, expires: now + this.ttlMs });
    this.#bytes += bytes;
    for (const [oldest, entry] of this.#entries) {
      if (this.#entries.size <= this.maxEntries && this.#bytes <= this.maxBytes) break;
      this.#entries.delete(oldest);
      this.#bytes -= entry.bytes;
    }
  }

  delete(key: string): void {
    const entry = this.#entries.get(key);
    if (!entry) return;
    this.#entries.delete(key);
    this.#bytes -= entry.bytes;
  }

  /** Drops expired entries (called periodically), so nothing outlives its TTL in memory. */
  sweep(now = Date.now()): void {
    for (const [key, entry] of this.#entries) if (entry.expires <= now) this.delete(key);
  }
}

interface Flight<T> {
  promise: Promise<T>;
  controller: AbortController;
  waiters: number;
}

/**
 * Concurrent identical calls share one run. Each caller brings its own abort signal; the shared run is aborted only when
 * every caller has gone, so one caller leaving never cancels the call the others are waiting for.
 */
export class SingleFlight<T> {
  #flights = new Map<string, Flight<T>>();

  has(key: string): boolean {
    return this.#flights.has(key);
  }

  run(key: string, signal: AbortSignal, start: (signal: AbortSignal) => Promise<T>): Promise<T> {
    let flight = this.#flights.get(key);
    if (!flight) {
      const controller = new AbortController();
      const created: Flight<T> = { promise: start(controller.signal), controller, waiters: 0 };
      const done = () => {
        if (this.#flights.get(key) === created) this.#flights.delete(key);
      };
      created.promise.then(done, done); // handles the rejection here too: each caller still sees it through `promise`
      this.#flights.set(key, created);
      flight = created;
    }
    const current = flight;
    current.waiters += 1;
    const leave = () => {
      current.waiters -= 1;
      if (current.waiters > 0) return;
      if (this.#flights.get(key) === current) this.#flights.delete(key); // a later caller starts afresh
      current.controller.abort();
    };
    signal.addEventListener("abort", leave, { once: true });
    const forget = () => signal.removeEventListener("abort", leave);
    current.promise.then(forget, forget);
    return current.promise;
  }
}
