// Real-database self-check for deploys and staging drills: `node src/selfcheck.ts` inside the gateway container.
// Uses the server's own configuration; exercises the migration, budget upsert/read-back, event upsert and purge.
// Prints one JSON line and exits non-zero on failure. Never prints configuration values.
import { loadConfig } from "./config.ts";
import { createPgStore } from "./store.ts";

const result = (status: "ok" | "skipped" | "failed", detail: string) => {
  console.log(JSON.stringify({ selfcheck: status, detail }));
  process.exit(status === "failed" ? 1 : 0);
};

const config = loadConfig();
if (!config.databaseUrl) result("skipped", "no database configured");

try {
  const store = await createPgStore(config.databaseUrl as string, () => {});
  const name = "selfcheck";
  const now = Date.now();
  await store.saveBudgets([{ name, key: "", windowStart: now, used: 1 }]);
  await store.saveBudgets([{ name, key: "", windowStart: now, used: 2 }]);
  const row = (await store.loadBudgets()).find((r) => r.name === name);
  if (row?.used !== 2 || row.windowStart !== now) throw new Error("budget upsert did not read back");
  const hour = Math.floor(now / 3_600_000) * 3_600_000;
  await store.addEvents([{ hour, kind: "selfcheck", ip: "selfcheck", count: 1 }]);
  await store.addEvents([{ hour, kind: "selfcheck", ip: "selfcheck", count: 1 }]);
  await store.purge(now - 30 * 24 * 3_600_000);
  await store.ping();
  await store.close();
  result("ok", "migration, budget upsert/read-back, event upsert, purge");
} catch (error) {
  result("failed", (error as Error).message);
}
