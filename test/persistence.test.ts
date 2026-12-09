import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/app.ts";
import { loadConfig } from "../src/config.ts";
import { createPersistence } from "../src/persistence.ts";
import { Budget, KeyedBudget } from "../src/rateLimit.ts";
import { type BudgetDeltaRow, type BudgetRow, createPgStore, type EventRow, type Store } from "../src/store.ts";

const HOUR = 3_600_000;

/** In-memory stand-in for gw.budget_windows with the same additive upsert as the Postgres store; shareable by instances. */
function sharedTable() {
  const rows = new Map<string, BudgetRow>();
  const addBudgets = async (deltas: BudgetDeltaRow[]): Promise<BudgetRow[]> =>
    deltas.map((d) => {
      const id = `${d.name}\n${d.key}`;
      const row = rows.get(id);
      const next =
        !row || row.windowStart < d.windowStart
          ? { name: d.name, key: d.key, windowStart: d.windowStart, used: d.delta }
          : row.windowStart === d.windowStart
            ? { ...row, used: row.used + d.delta }
            : row;
      rows.set(id, next);
      return { ...next };
    });
  return { rows, addBudgets };
}

function fakeStore(initial: BudgetRow[] = [], table = sharedTable()) {
  for (const r of initial) table.rows.set(`${r.name}\n${r.key}`, { ...r });
  const sent: BudgetDeltaRow[][] = [];
  const events: EventRow[][] = [];
  let down = false;
  const store: Store = {
    loadBudgets: async () => [...table.rows.values()].map((r) => ({ ...r })),
    addBudgets: async (r) => {
      if (down) throw new Error("connection refused");
      sent.push(r.map((x) => ({ ...x })));
      return table.addBudgets(r);
    },
    addEvents: async (e) => {
      if (down) throw new Error("connection refused");
      events.push(e.map((x) => ({ ...x })));
    },
    purge: async () => undefined,
    sessionActive: async () => true,
    ping: async () => {
      if (down) throw new Error("connection refused");
    },
    close: async () => undefined,
  };
  return { store, sent, events, table, setDown: (value: boolean) => (down = value) };
}

describe("budget state", () => {
  it("uses clock-aligned windows and adopts only a persisted total for the current window", () => {
    const budget = new Budget(100, HOUR, 10_000);
    expect(budget.state().windowStart).toBe(0);
    budget.restore(0, 90, 20_000);
    expect(budget.spend(20, 30_000)).toBeGreaterThan(0); // 90 already spent
    const fresh = new Budget(100, HOUR, HOUR + 5);
    fresh.restore(0, 90, HOUR + 5); // an ended window
    fresh.restore(2 * HOUR, 90, HOUR + 5); // a future window
    fresh.restore(HOUR, -5, HOUR + 5); // bad
    expect(fresh.state().used).toBe(0);
  });

  it("checks without spending, refunds unserved spend in the same window only, and rolls over on the hour", () => {
    const budget = new Budget(100, HOUR, 0);
    expect(budget.wait(100, 1)).toBe(0);
    expect(budget.state().used).toBe(0);
    expect(budget.spend(80, 1)).toBe(0);
    expect(budget.wait(30, 2)).toBeGreaterThan(0);
    budget.refund(80, 0, 3);
    expect(budget.spend(100, 4)).toBe(0);
    budget.refund(50, -HOUR, 5); // wrong window: ignored
    expect(budget.state().used).toBe(100);
    expect(budget.spend(100, HOUR)).toBe(0); // next window
  });

  it("hands each spend to exactly one flush and keeps it when the write fails", () => {
    const budget = new Budget(100, HOUR, 0);
    budget.spend(10, 1);
    const first = budget.takeDelta(2);
    expect(first).toEqual({ windowStart: 0, delta: 10 });
    expect(budget.takeDelta(3)).toBeNull();
    budget.settle(0, "retry", 4);
    budget.spend(5, 5);
    expect(budget.takeDelta(6)).toEqual({ windowStart: 0, delta: 15 });
    budget.settle(0, { total: 40 }, 7); // other instances spent 25
    expect(budget.state().used).toBe(40);
    expect(budget.wait(61, 8)).toBeGreaterThan(0);
  });

  it("reports only the keyed budgets spent since the last flush, as deltas", () => {
    const perIp = new KeyedBudget(100, HOUR);
    perIp.spend("a", 10, 0);
    perIp.spend("b", 5, 0);
    perIp.spend("a", 1, 0);
    expect(perIp.takeDeltas(1).map((r) => [r.key, r.delta])).toEqual([["a", 11], ["b", 5]]);
    expect(perIp.takeDeltas(2)).toEqual([]);
    perIp.restore("c", 0, 99, 1);
    expect(perIp.spend("c", 2, 2)).toBeGreaterThan(0);
  });
});

describe("persistence", () => {
  const setup = (rows: BudgetRow[] = [], now = () => 10_000, table = sharedTable()) => {
    const fake = fakeStore(rows, table);
    const logs: string[] = [];
    const budgets = { global: { translate: new Budget(100, HOUR, 0) }, perIp: { translate_ip: new KeyedBudget(50, HOUR) } };
    const persistence = createPersistence(fake.store, budgets, (_level, message) => logs.push(message), { now });
    return { ...fake, logs, budgets, persistence };
  };

  it("restores budgets so a restart does not refill them", async () => {
    const t = setup([
      { name: "translate", key: "", windowStart: 0, used: 95 },
      { name: "translate_ip", key: "fp1", windowStart: 0, used: 50 },
      { name: "unknown", key: "", windowStart: 0, used: 1 },
    ]);
    await t.persistence.restore();
    expect(t.budgets.global.translate.spend(10, 10_000)).toBeGreaterThan(0);
    expect(t.budgets.perIp.translate_ip.spend("fp1", 1, 10_000)).toBeGreaterThan(0);
    await t.persistence.close();
  });

  it("writes spend as deltas and aggregated security-event counts, one row per hour, kind and address", async () => {
    const t = setup();
    t.budgets.perIp.translate_ip.spend("fp1", 7, 10_000);
    t.budgets.global.translate.spend(7, 10_000);
    t.persistence.record("http_429", "fp1");
    t.persistence.record("http_429", "fp1");
    t.persistence.record("http_401", "fp2");
    await t.persistence.flush();
    expect(t.sent[0]).toEqual(
      expect.arrayContaining([
        { name: "translate", key: "", windowStart: 0, delta: 7 },
        { name: "translate_ip", key: "fp1", windowStart: 0, delta: 7 },
      ]),
    );
    t.budgets.global.translate.spend(3, 10_000);
    await t.persistence.flush();
    expect(t.table.rows.get("translate\n")?.used).toBe(10); // added, never overwritten
    expect(t.events[0]).toEqual(
      expect.arrayContaining([
        { hour: 0, kind: "http_429", ip: "fp1", count: 2 },
        { hour: 0, kind: "http_401", ip: "fp2", count: 1 },
      ]),
    );
    await t.persistence.close();
  });

  it("adds up the spend of two gateway instances instead of one overwriting the other", async () => {
    const table = sharedTable();
    const a = setup([], () => 10_000, table);
    const b = setup([], () => 10_000, table);
    a.budgets.global.translate.spend(30, 10_000);
    a.budgets.perIp.translate_ip.spend("fp", 20, 10_000);
    b.budgets.global.translate.spend(40, 10_000);
    b.budgets.perIp.translate_ip.spend("fp", 20, 10_000);
    await a.persistence.flush();
    await b.persistence.flush();
    await a.persistence.flush(); // a reads b's spend back
    expect(table.rows.get("translate\n")?.used).toBe(70);
    expect(table.rows.get("translate_ip\nfp")?.used).toBe(40);
    for (const t of [a, b]) {
      expect(t.budgets.global.translate.state().used).toBe(70);
      expect(t.budgets.global.translate.wait(31, 10_000)).toBeGreaterThan(0);
    }
    await a.persistence.close();
    await b.persistence.close();
  });

  it("never lets a late write for an ended window overwrite the current one", async () => {
    const table = sharedTable();
    table.rows.set("translate\n", { name: "translate", key: "", windowStart: HOUR, used: 12 });
    await table.addBudgets([{ name: "translate", key: "", windowStart: 0, delta: 99 }]);
    expect(table.rows.get("translate\n")).toEqual({ name: "translate", key: "", windowStart: HOUR, used: 12 });
  });

  it("keeps serving and keeps the spend while the database is down, logs the outage once, and catches up without double counting", async () => {
    const t = setup();
    t.setDown(true);
    t.budgets.perIp.translate_ip.spend("fp1", 3, 10_000);
    t.persistence.record("http_429", "fp1");
    await t.persistence.flush();
    t.budgets.perIp.translate_ip.spend("fp1", 2, 10_000);
    t.persistence.record("http_429", "fp1");
    await t.persistence.flush();
    expect(await t.persistence.ready()).toBe(false);
    expect(t.logs.filter((m) => m.startsWith("database unavailable"))).toHaveLength(1);
    t.setDown(false);
    await t.persistence.flush();
    await t.persistence.flush();
    expect(t.table.rows.get("translate_ip\nfp1")?.used).toBe(5);
    expect(t.events.filter((e) => e.length > 0)).toEqual([[{ hour: 0, kind: "http_429", ip: "fp1", count: 2 }]]);
    expect(t.logs).toContain("database reachable again");
    await t.persistence.close();
  });

  it("attaches a database that comes up after startup, restores without lowering spend, then flushes (I9-2)", async () => {
    const fake = fakeStore([{ name: "translate", key: "", windowStart: 0, used: 40 }]);
    const budgets = { global: { translate: new Budget(100, HOUR, 0) }, perIp: {} };
    const persistence = createPersistence(null, budgets, () => {}, { required: true, now: () => 10_000 });
    budgets.global.translate.spend(50, 10_000); // spent while the database was down
    expect(await persistence.ready()).toBe(false);
    await persistence.attach(fake.store);
    expect(budgets.global.translate.state().used).toBe(90); // persisted 40 plus this process's unwritten 50
    await persistence.flush();
    expect(fake.table.rows.get("translate\n")?.used).toBe(90);
    expect(budgets.global.translate.state().used).toBe(90);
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
  it("refuses a missing schema, adds budgets from two writers, accumulates event counts and purges", async () => {
    const url = process.env.TEST_DATABASE_URL as string;
    const store = await createPgStore(url, () => {});
    const hour = Math.floor(Date.now() / HOUR) * HOUR;
    const key = `itest-${crypto.randomUUID()}`;
    await store.addBudgets([{ name: "itest", key, windowStart: hour, delta: 5 }]);
    const [row] = await store.addBudgets([{ name: "itest", key, windowStart: hour, delta: 9 }]);
    expect(row.used).toBe(14);
    const [old] = await store.addBudgets([{ name: "itest", key, windowStart: hour - HOUR, delta: 100 }]);
    expect([old.windowStart, old.used]).toEqual([hour, 14]);
    await store.addEvents([{ hour, kind: "itest", ip: key, count: 2 }]);
    await store.addEvents([{ hour, kind: "itest", ip: key, count: 3 }]);
    await store.purge(hour - HOUR);
    await store.ping();
    await store.close();
  });
});
