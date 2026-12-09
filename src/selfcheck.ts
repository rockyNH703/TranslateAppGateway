// Real-database self-check for deploys and staging drills: `node src/selfcheck.ts` inside the gateway container.
// Uses the server's own configuration; exercises shared budget windows, event upsert, purge, least privilege (the
// gateway's login is gw_rw and cannot run DDL) and the session-revocation view (gw_rw reads gw.active_sessions, never
// the auth service's own tables). Prints one JSON line and exits non-zero on failure. Never prints
// configuration values.
import { randomUUID } from "node:crypto";
import pg from "pg";
import { loadConfig } from "./config.ts";
import { createPgStore, type Store } from "./store.ts";

const HOUR_MS = 3_600_000;
const INSUFFICIENT_PRIVILEGE = "42501";

function result(status: "ok" | "skipped" | "failed", detail: string): never {
  console.log(JSON.stringify({ selfcheck: status, detail }));
  process.exit(status === "failed" ? 1 : 0);
}

/** Two instances add to the same clock-hour window; a delta for an older window changes nothing. */
async function checkBudgets(store: Store, key: string, windowStart: number): Promise<void> {
  const name = "selfcheck";
  const stored = async (start: number, delta: number) =>
    (await store.addBudgets([{ name, key, windowStart: start, delta }])).find((r) => r.name === name && r.key === key);
  await stored(windowStart, 1);
  const shared = await stored(windowStart, 2);
  if (shared?.used !== 3 || shared.windowStart !== windowStart) throw new Error("budget deltas were not added up");
  const kept = await stored(windowStart - HOUR_MS, 5);
  if (kept?.used !== 3 || kept.windowStart !== windowStart) throw new Error("an older budget window changed the total");
  const loaded = (await store.loadBudgets()).find((r) => r.name === name && r.key === key);
  if (loaded?.used !== 3) throw new Error("budget total did not read back");
}

async function checkEvents(store: Store, db: pg.Client, ip: string, hour: number): Promise<void> {
  await store.addEvents([{ hour, kind: "selfcheck", ip, count: 1 }]);
  await store.addEvents([{ hour, kind: "selfcheck", ip, count: 1 }]);
  const { rows } = await db.query<{ count: number }>(
    "SELECT count FROM gw.security_events WHERE hour = $1 AND kind = 'selfcheck' AND ip_fp = $2",
    [new Date(hour), ip],
  );
  if (rows[0]?.count !== 2) throw new Error("event counts were not added up");
}

/** The gateway's own login must be gw_rw and must not be able to create tables anywhere. */
async function checkLeastPrivilege(db: pg.Client): Promise<void> {
  const { rows } = await db.query<{ login: string }>("SELECT current_user AS login");
  if (rows[0]?.login !== "gw_rw") throw new Error("the gateway does not connect as gw_rw");
  for (const table of ["gw.selfcheck_probe", "public.selfcheck_probe"]) {
    const code = await db.query(`CREATE TABLE ${table} (x int)`).then(
      () => "created",
      (error: unknown) => (error as { code?: string }).code,
    );
    if (code === INSUFFICIENT_PRIVILEGE) continue;
    if (code === "created") await db.query(`DROP TABLE ${table}`).catch(() => undefined);
    throw new Error(`CREATE TABLE ${table}: expected ${INSUFFICIENT_PRIVILEGE}, got ${code ?? "no code"}`);
  }
}

/**
 * gw_rw reads login sessions only through the view gw.active_sessions (migration 002) and is refused the auth schema.
 * On an older database without the view, the check is skipped with a note (the gateway then answers 503 to account tokens).
 */
async function checkSessionView(store: Store, db: pg.Client): Promise<string> {
  const { rows } = await db.query<{ view: string | null }>("SELECT to_regclass('gw.active_sessions')::text AS view");
  if (!rows[0]?.view) return "session view absent (older schema): revocation check skipped";
  await db.query("SELECT id, user_id, expires_at FROM gw.active_sessions LIMIT 1");
  if (await store.sessionActive(`selfcheck-${randomUUID()}`)) throw new Error("an unknown session id was reported active");
  const code = await db.query("SELECT 1 FROM auth.session LIMIT 1").then(
    () => "allowed",
    (error: unknown) => (error as { code?: string }).code,
  );
  if (code !== INSUFFICIENT_PRIVILEGE) throw new Error(`SELECT auth.session: expected ${INSUFFICIENT_PRIVILEGE}, got ${code ?? "no code"}`);
  return "session view readable, auth.session refused";
}

async function run(databaseUrl: string): Promise<string> {
  const now = Date.now();
  const hour = Math.floor(now / HOUR_MS) * HOUR_MS;
  const key = `selfcheck-${randomUUID()}`; // unique per run: concurrent or crashed runs never mix totals
  const store = await createPgStore(databaseUrl, () => {});
  const db = new pg.Client({
    connectionString: databaseUrl,
    application_name: "translateapp-selfcheck",
    connectionTimeoutMillis: 2_000,
    statement_timeout: 2_000,
    query_timeout: 3_000,
  });
  try {
    await db.connect();
    await checkLeastPrivilege(db);
    await checkBudgets(store, key, hour);
    await checkEvents(store, db, key, hour);
    await store.purge(now - 30 * 24 * HOUR_MS);
    await store.ping();
    return await checkSessionView(store, db);
  } finally {
    await db.query("DELETE FROM gw.budget_windows WHERE name = 'selfcheck' AND key = $1", [key]).catch(() => undefined);
    await db.query("DELETE FROM gw.security_events WHERE kind = 'selfcheck' AND ip_fp = $1", [key]).catch(() => undefined);
    await db.end().catch(() => undefined);
    await store.close();
  }
}

const config = loadConfig();
if (!config.databaseUrl) result("skipped", "no database configured");

try {
  const sessions = await run(config.databaseUrl);
  result("ok", `gw_rw without DDL, shared budget windows, event upsert, purge; ${sessions}`);
} catch (error) {
  result("failed", (error as Error).message);
}
