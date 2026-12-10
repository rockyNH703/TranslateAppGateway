import { createServer } from "node:http";
import { getMigrations } from "better-auth/db/migration";
import { Pool } from "pg";
import type { LogFn } from "./auth.ts";
import { loadAuthConfig } from "./config.ts";
import { createCaptureMailer, createOllaStackMailer, withHourlyCap, type Mailer } from "./email.ts";
import { APPLE_SECRET_DAYS, appleClientSecret } from "./identityProviders.ts";
import { createPgSecurityStore } from "./security.ts";
import { createAuthApp } from "./server.ts";

/** One JSON line per event on stdout. Callers pass no emails, passwords, tokens or links (see auth.ts, server.ts). */
export const jsonLog: LogFn = (level, message, fields = {}) => {
  process.stdout.write(`${JSON.stringify({ time: new Date().toISOString(), level, service: "auth", message, ...fields })}\n`);
};

let config;
try {
  config = loadAuthConfig();
} catch (error) {
  jsonLog("error", "invalid configuration", { error: (error as Error).message }); // config messages never quote values
  process.exit(1);
}

for (const event of ["uncaughtException", "unhandledRejection"] as const) {
  process.on(event, (error) => {
    jsonLog("error", "fatal", { event, error: error instanceof Error ? error.name : "unknown" });
    process.exit(1);
  });
}

if (!config.databaseUrl) {
  jsonLog("error", "AUTH_DATABASE_URL is required to run the service");
  process.exit(1);
}
// Role auth_rw: search_path auth (set on the role and here), at most 5 connections (the role's limit).
// statement_timeout: no slow query (audit write, throttle) may hold one of the 4 connections for long.
const pool = new Pool({ connectionString: config.databaseUrl, max: 4, options: "-c search_path=auth -c statement_timeout=5000", connectionTimeoutMillis: 5_000, idleTimeoutMillis: 30_000 });
pool.on("error", (error) => jsonLog("warn", "database connection error", { error: error.name }));

const capture = config.email.mode === "capture" ? createCaptureMailer() : null;
const mailer: Mailer = withHourlyCap(capture ?? createOllaStackMailer(config.email.mailToken, config.email.mailboxId), config.email.hourlyCap);
const security = createPgSecurityStore(pool);
// Apple's client secret is made from the .p8 key at start-up and lasts APPLE_SECRET_DAYS; the service restarts
// (and makes a new one) well before it expires.
let appleSecret: string | null = null;
if (config.apple) {
  try {
    appleSecret = await appleClientSecret(config.apple);
  } catch (error) {
    jsonLog("error", "Apple sign-in key unusable; Apple sign-in is off", { error: error instanceof Error ? error.name : "unknown" });
  }
}
const RESTART_AFTER_MS = (APPLE_SECRET_DAYS - 10) * 86_400_000;
setInterval(() => {
  if (appleSecret && process.uptime() * 1000 > RESTART_AFTER_MS) {
    jsonLog("info", "restarting to renew the Apple client secret");
    process.exit(0); // compose restarts the container
  }
}, 3_600_000).unref();
const app = createAuthApp(config, {
  database: pool,
  mailer,
  log: jsonLog,
  security,
  appleSecret,
  ready: async () => (await pool.query("SELECT 1")).rowCount === 1,
});

// The service runs no DDL (deploy.sh applies migrations as the owner). It refuses to start on a schema that does not
// match its configuration, instead of failing on the first sign-up.
try {
  const { toBeCreated, toBeAdded } = await getMigrations(app.auth.options);
  if (toBeCreated.length || toBeAdded.length) {
    jsonLog("error", "database schema does not match this release (apply deploy/vm/migrations)", { missing_tables: toBeCreated.map((t) => t.table), missing_columns: toBeAdded.map((t) => t.table) });
    process.exit(1);
  }
} catch (error) {
  jsonLog("error", "database schema check failed", { error: error instanceof Error ? error.name : "unknown" });
  process.exit(1);
}

app.server.listen(config.port, config.host, () => jsonLog("info", "auth listening", { port: config.port, environment: config.environment, email: config.email.mode }));

// Hourly: unverified accounts after 24 h, expired sessions and verification rows, events past 90 days, old throttle
// rows. Counts only in the log.
const PURGE_MS = 60 * 60_000;
const purge = () =>
  void security.purge().then(
    (removed) => jsonLog("info", "auth purge", removed),
    (error: unknown) => jsonLog("warn", "auth purge failed", { error: error instanceof Error ? error.name : "unknown" }),
  );
const purgeTimer = setInterval(purge, PURGE_MS);
purgeTimer.unref();
setTimeout(purge, 60_000).unref();

// Staging only (config refuses capture mode in prod): the captured emails, on loopback inside the container, for
// `docker exec <auth> wget -qO- http://127.0.0.1:3001/outbox`. Never published by compose or the edge.
const outbox = capture
  ? createServer((req, res) => {
      res.writeHead(req.url === "/outbox" ? 200 : 404, { "Content-Type": "application/json" });
      res.end(req.url === "/outbox" ? JSON.stringify(capture.outbox) : "{}");
    }).listen(3001, "127.0.0.1")
  : null;

const shutdown = (signal: string) => {
  jsonLog("info", "shutting down", { signal });
  const force = setTimeout(() => process.exit(1), 10_000);
  force.unref();
  clearInterval(purgeTimer);
  outbox?.close();
  app.server.close(() => void pool.end().then(() => process.exit(0)));
};
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
