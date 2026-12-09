import { createHash } from "node:crypto";

/** A fixed-length key for in-flight requests: identical inputs give identical keys, never containing the text itself. */
export const cacheKey = (parts: unknown[]): string => createHash("sha256").update(JSON.stringify(parts)).digest("hex");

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
