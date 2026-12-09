import pg from "pg";
import { errorTag } from "./errors.ts";
import type { Logger } from "./upstream.ts";

/** One persisted spend window: a global budget (key "") or one fingerprinted key's share, with its total. */
export interface BudgetRow {
  name: string;
  key: string;
  windowStart: number;
  used: number;
}

/** Spend one instance adds to a window since its last write. */
export interface BudgetDeltaRow {
  name: string;
  key: string;
  windowStart: number;
  delta: number;
}

/** Security events, aggregated per hour, kind and keyed address fingerprint (never one row per request). */
export interface EventRow {
  hour: number;
  kind: string;
  ip: string;
  count: number;
}

/** What the gateway persists: counts only, never request content. The request path never waits on it. */
export interface Store {
  loadBudgets(): Promise<BudgetRow[]>;
  /**
   * Adds each delta to its window (a newer window replaces an older one; an older delta never overwrites a newer
   * window) and returns the stored row for every key, so each instance adopts the shared total.
   */
  addBudgets(rows: BudgetDeltaRow[]): Promise<BudgetRow[]>;
  addEvents(rows: EventRow[]): Promise<void>;
  /** Deletes event counts older than `before` (epoch ms) and budget windows older than a day. */
  purge(before: number): Promise<void>;
  /** True when the auth service's login session `sid` exists and has not expired (view gw.active_sessions). */
  sessionActive(sid: string): Promise<boolean>;
  ping(): Promise<void>;
  close(): Promise<void>;
}

/** The schema version this gateway needs; deploy.sh applies deploy/vm/migrations as the database owner. */
export const SCHEMA_VERSION = 2; // 002: gw.active_sessions (session revocation)

/** Postgres store as the least-privilege role gw_rw: small pool, short timeouts, no DDL (the schema must already exist). */
export async function createPgStore(connectionString: string, log: Logger): Promise<Store> {
  const pool = new pg.Pool({
    connectionString,
    max: 5,
    connectionTimeoutMillis: 2_000,
    idleTimeoutMillis: 30_000,
    statement_timeout: 2_000,
    // Client-side bound too: a silently stalled TCP connection would otherwise never settle (I9-1).
    query_timeout: 3_000,
    application_name: "translateapp-gateway",
  });
  // Without a listener, an idle client's error (database restart, network blip) would crash the process.
  pool.on("error", (error) => log("warn", "database connection error", { error: errorTag(error) }));

  try {
    const { rows } = await pool.query<{ version: number | null }>("SELECT max(version) AS version FROM gw.schema_migrations");
    if ((rows[0]?.version ?? 0) < SCHEMA_VERSION) throw new Error(`schema is older than version ${SCHEMA_VERSION}`);
  } catch (error) {
    await pool.end().catch(() => undefined);
    throw new Error(`database schema missing or outdated (deploy.sh applies the migrations): ${(error as Error).message}`);
  }

  return {
    async loadBudgets() {
      const { rows } = await pool.query<{ name: string; key: string; window_start: Date; used: string }>(
        "SELECT name, key, window_start, used FROM gw.budget_windows WHERE window_start > now() - interval '1 day'",
      );
      return rows.map((r) => ({ name: r.name, key: r.key, windowStart: r.window_start.getTime(), used: Number(r.used) }));
    },
    async addBudgets(rows) {
      if (rows.length === 0) return [];
      const { rows: totals } = await pool.query<{ name: string; key: string; window_start: Date; used: string }>(
        `INSERT INTO gw.budget_windows AS b (name, key, window_start, used)
         SELECT * FROM unnest($1::text[], $2::text[], $3::timestamptz[], $4::bigint[])
         ON CONFLICT (name, key) DO UPDATE SET
           used = CASE WHEN b.window_start = EXCLUDED.window_start THEN b.used + EXCLUDED.used
                       WHEN b.window_start < EXCLUDED.window_start THEN EXCLUDED.used
                       ELSE b.used END,
           window_start = GREATEST(b.window_start, EXCLUDED.window_start)
         RETURNING name, key, window_start, used`,
        [rows.map((r) => r.name), rows.map((r) => r.key), rows.map((r) => new Date(r.windowStart)), rows.map((r) => r.delta)],
      );
      return totals.map((r) => ({ name: r.name, key: r.key, windowStart: r.window_start.getTime(), used: Number(r.used) }));
    },
    async addEvents(rows) {
      if (rows.length === 0) return;
      await pool.query(
        `INSERT INTO gw.security_events (hour, kind, ip_fp, count)
         SELECT * FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::integer[])
         ON CONFLICT (hour, kind, ip_fp) DO UPDATE SET count = gw.security_events.count + EXCLUDED.count`,
        [rows.map((r) => new Date(r.hour)), rows.map((r) => r.kind), rows.map((r) => r.ip), rows.map((r) => r.count)],
      );
    },
    async purge(before) {
      await pool.query("DELETE FROM gw.security_events WHERE hour < $1", [new Date(before)]);
      await pool.query("DELETE FROM gw.budget_windows WHERE window_start < now() - interval '1 day'");
    },
    async sessionActive(sid) {
      const { rowCount } = await pool.query("SELECT 1 FROM gw.active_sessions WHERE id = $1 AND expires_at > now()", [sid]);
      return (rowCount ?? 0) > 0;
    },
    async ping() {
      await pool.query("SELECT 1");
    },
    close: () => pool.end(),
  };
}
