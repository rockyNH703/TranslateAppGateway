import pg from "pg";
import type { Logger } from "./upstream.ts";

/** One persisted spend window: a global budget (key "") or one address's share. */
export interface BudgetRow {
  name: string;
  key: string;
  windowStart: number;
  used: number;
}

/** Security events, aggregated per hour, kind and keyed address fingerprint (never one row per request). */
export interface EventRow {
  hour: number;
  kind: string;
  ip: string;
  count: number;
}

/** What the gateway persists. Everything here may be lost without harm: the request path never waits on it. */
export interface Store {
  loadBudgets(): Promise<BudgetRow[]>;
  saveBudgets(rows: BudgetRow[]): Promise<void>;
  addEvents(rows: EventRow[]): Promise<void>;
  /** Deletes event counts older than `before` (epoch ms) and budget windows older than a day. */
  purge(before: number): Promise<void>;
  ping(): Promise<void>;
  close(): Promise<void>;
}

const MIGRATION = `
CREATE TABLE IF NOT EXISTS budget_windows (
  name text NOT NULL,
  key text NOT NULL,
  window_start timestamptz NOT NULL,
  used bigint NOT NULL CHECK (used >= 0),
  PRIMARY KEY (name, key)
);
CREATE TABLE IF NOT EXISTS security_events (
  hour timestamptz NOT NULL,
  kind text NOT NULL,
  ip_fp text NOT NULL,
  count integer NOT NULL CHECK (count > 0),
  PRIMARY KEY (hour, kind, ip_fp)
);`;

/** Postgres store: small pool, short timeouts, idempotent migration under an advisory lock. */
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
  pool.on("error", (error) => log("warn", "database connection error", { error: error.message }));

  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock(hashtext('translateapp-migrations'))");
    await client.query(MIGRATION);
    await client.query("COMMIT");
  } catch (error) {
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  } finally {
    client.release();
  }

  return {
    async loadBudgets() {
      const { rows } = await pool.query<{ name: string; key: string; window_start: Date; used: string }>(
        "SELECT name, key, window_start, used FROM budget_windows WHERE window_start > now() - interval '1 day'",
      );
      return rows.map((r) => ({ name: r.name, key: r.key, windowStart: r.window_start.getTime(), used: Number(r.used) }));
    },
    async saveBudgets(rows) {
      if (rows.length === 0) return;
      await pool.query(
        `INSERT INTO budget_windows (name, key, window_start, used)
         SELECT * FROM unnest($1::text[], $2::text[], $3::timestamptz[], $4::bigint[])
         ON CONFLICT (name, key) DO UPDATE SET window_start = EXCLUDED.window_start, used = EXCLUDED.used`,
        [rows.map((r) => r.name), rows.map((r) => r.key), rows.map((r) => new Date(r.windowStart)), rows.map((r) => r.used)],
      );
    },
    async addEvents(rows) {
      if (rows.length === 0) return;
      await pool.query(
        `INSERT INTO security_events (hour, kind, ip_fp, count)
         SELECT * FROM unnest($1::timestamptz[], $2::text[], $3::text[], $4::integer[])
         ON CONFLICT (hour, kind, ip_fp) DO UPDATE SET count = security_events.count + EXCLUDED.count`,
        [rows.map((r) => new Date(r.hour)), rows.map((r) => r.kind), rows.map((r) => r.ip), rows.map((r) => r.count)],
      );
    },
    async purge(before) {
      await pool.query("DELETE FROM security_events WHERE hour < $1", [new Date(before)]);
      await pool.query("DELETE FROM budget_windows WHERE window_start < now() - interval '1 day'");
    },
    async ping() {
      await pool.query("SELECT 1");
    },
    close: () => pool.end(),
  };
}
