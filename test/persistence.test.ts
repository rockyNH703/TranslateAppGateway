import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.ts";
import { loadConfig } from "../src/config.ts";
import { createPersistence } from "../src/persistence.ts";
import { Budget, KeyedBudget } from "../src/rateLimit.ts";
import { type BudgetRow, createPgStore, type EventRow, type Store } from "../src/store.ts";

const HOUR = 3_600_000;

function fakeStore(rows: BudgetRow[] = []) {
  const saved: BudgetRow[][] = [];
  const events: EventRow[][] = [];
  let down = false;
  const store: Store = {
    loadBudgets: async () => rows,
    saveBudgets: async (r) => {
      if (down) throw new Error("connection refused");
      saved.push(r);
    },
    addEvents: async (e) => {
      if (down) throw new Error("connection refused");
      events.push(e.map((x) => ({ ...x })));
    },
    purge: async () => undefined,
    ping: async () => {
      if (down) throw new Error("connection refused");
    },
    close: async () => undefined,
  };
  return { store, saved, events, setDown: (value: boolean) => (down = value) };
}

describe("budget state", () => {
  it("resumes a persisted window that has not ended and ignores stale, future or bad rows", () => {
    const budget = new Budget(100, HOUR, 0);
    budget.restore(1_000, 90, 2_000);
    expect(budget.spend(20, 3_000)).toBeGreaterThan(0); // 90 already spent
    const fresh = new Budget(100, HOUR, 0);
    fresh.restore(0, 90, HOUR + 1); // window ended
    fresh.restore(5_000, 90, 1_000); // in the future
    fresh.restore(0, -5, 1_000); // bad
    expect(fresh.state().used).toBe(0);
  });

  it("reports only the per-address budgets spent since the last flush", () => {
    const perIp = new KeyedBudget(100, HOUR);
    perIp.spend("a", 10, 0);
    perIp.spend("b", 5, 0);
    expect(perIp.takeDirty().map((r) => [r.key, r.used])).toEqual([["a", 10], ["b", 5]]);
    expect(perIp.takeDirty()).toEqual([]);
    perIp.restore("c", 0, 99, 1);
    expect(perIp.spend("c", 2, 2)).toBeGreaterThan(0);
  });
});

describe("persistence", () => {
  const setup = (rows: BudgetRow[] = [], now = () => 10_000) => {
    const fake = fakeStore(rows);
    const logs: string[] = [];
    const budgets = { global: { translate: new Budget(100, HOUR, 0) }, perIp: { translate_ip: new KeyedBudget(50, HOUR) } };
    const persistence = createPersistence(fake.store, budgets, (_level, message) => logs.push(message), { now });
    return { ...fake, logs, budgets, persistence };
  };

  it("restores budgets so a restart does not refill them", async () => {
    const t = setup([
      { name: "translate", key: "", windowStart: 1_000, used: 95 },
      { name: "translate_ip", key: "fp1", windowStart: 1_000, used: 50 },
      { name: "unknown", key: "", windowStart: 1_000, used: 1 },
    ]);
    await t.persistence.restore();
    expect(t.budgets.global.translate.spend(10, 10_000)).toBeGreaterThan(0);
    expect(t.budgets.perIp.translate_ip.spend("fp1", 1, 10_000)).toBeGreaterThan(0);
    await t.persistence.close();
  });

  it("writes budgets and aggregated security-event counts, one row per hour, kind and address", async () => {
    const t = setup();
    t.budgets.perIp.translate_ip.spend("fp1", 7, 10_000);
    t.persistence.record("http_429", "fp1");
    t.persistence.record("http_429", "fp1");
    t.persistence.record("http_401", "fp2");
    await t.persistence.flush();
    expect(t.saved[0]).toEqual(
      expect.arrayContaining([
        { name: "translate", key: "", windowStart: 0, used: 0 },
        { name: "translate_ip", key: "fp1", windowStart: 10_000, used: 7 },
      ]),
    );
    expect(t.events[0]).toEqual(
      expect.arrayContaining([
        { hour: 0, kind: "http_429", ip: "fp1", count: 2 },
        { hour: 0, kind: "http_401", ip: "fp2", count: 1 },
      ]),
    );
    await t.persistence.close();
  });

  it("keeps serving and keeps the rows while the database is down, logs the outage once, and catches up", async () => {
    const t = setup();
    t.setDown(true);
    t.budgets.perIp.translate_ip.spend("fp1", 3, 10_000);
    t.persistence.record("http_429", "fp1");
    await t.persistence.flush();
    t.persistence.record("http_429", "fp1");
    await t.persistence.flush();
    expect(await t.persistence.ready()).toBe(false);
    expect(t.logs.filter((m) => m.startsWith("database unavailable"))).toHaveLength(1);
    t.setDown(false);
    await t.persistence.flush();
    expect(t.saved.at(-1)).toEqual(expect.arrayContaining([{ name: "translate_ip", key: "fp1", windowStart: 10_000, used: 3 }]));
    expect(t.events.at(-1)).toEqual([{ hour: 0, kind: "http_429", ip: "fp1", count: 2 }]);
    expect(t.logs).toContain("database reachable again");
    await t.persistence.close();
  });

  it("attaches a database that comes up after startup, restores without lowering spend, then flushes (I9-2)", async () => {
    const fake = fakeStore([{ name: "translate", key: "", windowStart: 1_000, used: 40 }]);
    const budgets = { global: { translate: new Budget(100, HOUR, 0) }, perIp: {} };
    const persistence = createPersistence(null, budgets, () => {}, { required: true, now: () => 10_000 });
    budgets.global.translate.spend(60, 10_000); // spent while the database was down
    expect(await persistence.ready()).toBe(false);
    await persistence.attach(fake.store);
    expect(budgets.global.translate.state().used).toBe(60); // the smaller persisted value never wins
    await persistence.flush();
    expect(fake.saved.at(-1)).toEqual([{ name: "translate", key: "", windowStart: 0, used: 60 }]);
    await persistence.close();
  });

  it("caches readiness so probes cannot hammer the database (I9-3)", async () => {
    let pings = 0;
    const fake = fakeStore();
    fake.store.ping = async () => void pings++;
    let clock = 0;
    const persistence = createPersistence(fake.store, { global: {}, perIp: {} }, () => {}, { now: () => clock });
    for (let i = 0; i < 50; i++) await persistence.ready();
    clock = 2_500;
    await persistence.ready();
    expect(pings).toBe(2);
    await persistence.close();
  });

  it("caps distinct addresses per hour into an overflow row (I9-4)", async () => {
    const t = setup();
    for (let i = 0; i < 2_100; i++) t.persistence.record("http_429", `fp${i}`);
    await t.persistence.flush();
    const rows = t.events[0];
    expect(rows).toHaveLength(2_001);
    expect(rows.find((r) => r.ip === "overflow")?.count).toBe(100);
    await t.persistence.close();
  });

  it("does not count events twice when only the retention purge fails, and closes once (I9-6, I9-8)", async () => {
    const t = setup();
    let closes = 0;
    t.store.purge = async () => {
      throw new Error("purge failed");
    };
    t.store.close = async () => void closes++;
    t.persistence.record("http_401", "fp");
    await t.persistence.flush();
    await t.persistence.flush();
    expect(t.events.flat().reduce((n, r) => n + r.count, 0)).toBe(1);
    await Promise.all([t.persistence.close(), t.persistence.close()]);
    expect(closes).toBe(1);
  });

  it("is a no-op without a store, and not ready when a configured database was unreachable", async () => {
    const budgets = { global: {}, perIp: {} };
    expect(await createPersistence(null, budgets, () => {}).ready()).toBe(true);
    expect(await createPersistence(null, budgets, () => {}, { required: true }).ready()).toBe(false);
  });
});

describe("readiness and secrets from files", () => {
  const dir = mkdtempSync(join(tmpdir(), "gw-"));
  const file = (name: string, value: string) => {
    const path = join(dir, name);
    writeFileSync(path, `${value}\n`);
    return path;
  };
  const env = {
    OLLALINK_API_KEY_FILE: file("key", "k"),
    GATEWAY_TOKEN_SECRET_FILE: file("secret", "x".repeat(40)),
    DATABASE_URL_FILE: file("db", "postgres://translateapp:pw@postgres:5432/translateapp"),
  };

  it("reads the token secret and database URL from *_FILE", () => {
    const config = loadConfig(env);
    expect(config.tokenSecret.toString()).toBe("x".repeat(40));
    expect(config.databaseUrl).toBe("postgres://translateapp:pw@postgres:5432/translateapp");
    expect(() => loadConfig({ ...env, GATEWAY_TOKEN_SECRET_FILE: file("short", "abc") })).toThrow(/GATEWAY_TOKEN_SECRET/);
    // A configured but empty secret file fails closed instead of silently turning persistence off (I9-5).
    expect(() => loadConfig({ ...env, DATABASE_URL_FILE: file("empty", "") })).toThrow(/DATABASE_URL_FILE points to an empty file/);
  });

  it("answers /readyz 200 in memory mode and 503 when the configured database is unreachable", async () => {
    const config = loadConfig({ ...env, DATABASE_URL_FILE: undefined });
    for (const [storeRequired, status] of [[false, 200], [true, 503]] as const) {
      const app = createApp(config, { log: () => {}, storeRequired });
      await new Promise<void>((resolve) => app.server.listen(0, "127.0.0.1", resolve));
      const { port } = app.server.address() as { port: number };
      expect((await fetch(`http://127.0.0.1:${port}/readyz`)).status).toBe(status);
      await app.close();
    }
  });
});

// Real Postgres: runs in VM staging (TEST_DATABASE_URL points at the staging database), skipped elsewhere.
describe.skipIf(!process.env.TEST_DATABASE_URL)("postgres store (integration)", () => {
  it("migrates idempotently, upserts budgets, accumulates event counts and purges", async () => {
    const url = process.env.TEST_DATABASE_URL as string;
    const store = await createPgStore(url, () => {});
    await createPgStore(url, () => {}).then((s) => s.close()); // second migration is a no-op
    const now = Date.now();
    await store.saveBudgets([{ name: "itest", key: "", windowStart: now, used: 5 }]);
    await store.saveBudgets([{ name: "itest", key: "", windowStart: now, used: 9 }]);
    expect((await store.loadBudgets()).find((r) => r.name === "itest")?.used).toBe(9);
    const hour = Math.floor(now / HOUR) * HOUR;
    await store.addEvents([{ hour, kind: "itest", ip: "fp", count: 2 }]);
    await store.addEvents([{ hour, kind: "itest", ip: "fp", count: 3 }]);
    await store.purge(now + HOUR); // removes this hour's rows again
    await store.ping();
    await store.close();
  });
});
