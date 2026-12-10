// Runs inside the auth container after a deploy (deploy.sh): proves the service's database login is the least-privilege
// role auth_rw, that it cannot run DDL or read the gateway's data, and that the schema matches this release.
// Prints one JSON line per check; exit 1 on the first failure. Never prints connection strings or row data.
import { getMigrations } from "better-auth/db/migration";
import { Pool } from "pg";
import { loadAuthConfig } from "./config.ts";
import { createAuth } from "./auth.ts";
import { createCaptureMailer } from "./email.ts";
import { createPgSecurityStore } from "./security.ts";

const config = loadAuthConfig();
const pool = new Pool({ connectionString: config.databaseUrl ?? undefined, max: 1, options: "-c search_path=auth" });
const report = (check: string, ok: boolean, extra: Record<string, unknown> = {}) => {
  process.stdout.write(`${JSON.stringify({ check, ok, ...extra })}\n`);
  if (!ok) {
    void pool.end();
    process.exit(1);
  }
};

async function refused(sql: string): Promise<string | null> {
  try {
    await pool.query(sql);
    return null;
  } catch (error) {
    return (error as { code?: string }).code ?? "error";
  }
}

const { rows } = await pool.query<{ user: string; superuser: boolean }>("SELECT current_user AS user, (SELECT rolsuper FROM pg_roles WHERE rolname = current_user) AS superuser");
report("runs as auth_rw", rows[0]?.user === "auth_rw" && rows[0]?.superuser === false, { user: rows[0]?.user });
report("cannot create tables in auth", (await refused("CREATE TABLE auth.selfcheck_probe (i int)")) === "42501");
report("cannot create tables in public", (await refused("CREATE TABLE public.selfcheck_probe (i int)")) === "42501");
report("cannot read gateway budgets", (await refused("SELECT 1 FROM gw.budget_windows LIMIT 1")) === "42501");
report("can read its own tables", (await refused('SELECT 1 FROM auth."user" LIMIT 1')) === null);
report("can use its security tables (migration 003)", (await refused("SELECT 1 FROM auth.login_throttle LIMIT 1")) === null && (await refused("SELECT 1 FROM auth.auth_events LIMIT 1")) === null);
const purged = await createPgSecurityStore(pool).purge().then((r) => r, () => null);
report("purge runs as auth_rw", purged !== null, purged ?? {});
report("can use the two-factor table (migration 004)", (await refused('SELECT 1 FROM auth."twoFactor" LIMIT 1')) === null);

const auth = createAuth(config, { database: pool, mailer: createCaptureMailer(), log: () => {} });
const { toBeCreated, toBeAdded } = await getMigrations(auth.options);
report("schema matches this release", toBeCreated.length === 0 && toBeAdded.length === 0);
await pool.end();
process.stdout.write(`${JSON.stringify({ selfcheck: "auth ok" })}\n`);
