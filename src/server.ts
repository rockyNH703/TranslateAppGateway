import { createApp, jsonLogger } from "./app.ts";
import { loadConfig } from "./config.ts";
import { errorTag } from "./errors.ts";
import { createPgStore, type Store } from "./store.ts";

let config;
try {
  config = loadConfig();
} catch (error) {
  // Configuration messages never include secret values.
  jsonLogger("error", "invalid configuration", { error: (error as Error).message }); // config messages never quote values
  process.exit(1);
}

// Last resort: record why the process died (no secrets in messages), then exit so the supervisor restarts it.
for (const event of ["uncaughtException", "unhandledRejection"] as const) {
  process.on(event, (error) => {
    jsonLogger("error", "fatal", { event, error: errorTag(error) }); // never the message: it can quote request content
    process.exit(1);
  });
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Connects to Postgres (a few tries while it starts); on failure the gateway still serves, in memory, and /readyz says 503. */
async function connectStore(url: string, attempts: number): Promise<Store | null> {
  for (let attempt = 1; attempt <= attempts; attempt++) {
    try {
      return await createPgStore(url, jsonLogger);
    } catch (error) {
      if (attempt === attempts) {
        jsonLogger("error", "database unreachable; serving with in-memory budgets", { error: (error as Error).message }); // startup only: no request is being served
        return null;
      }
      await sleep(2_000);
    }
  }
  return null;
}

const store = config.databaseUrl ? await connectStore(config.databaseUrl, 5) : null;
const app = createApp(config, { store, storeRequired: Boolean(config.databaseUrl) });
await app.init();
if (config.databaseUrl && !store) {
  // Keep trying in the background so persistence comes back without a restart (I9-2).
  const url = config.databaseUrl;
  void (async () => {
    for (;;) {
      await sleep(30_000);
      const late = await connectStore(url, 1);
      if (late) return app.attachStore(late);
    }
  })();
}
app.server.listen(config.port, config.host, () => {
  app.warmSpeech();
  jsonLogger("info", "gateway listening", { host: config.host, port: config.port, persistence: store ? "postgres" : "memory", origins: [...config.allowedOrigins] });
});

const shutdown = (signal: string) => {
  jsonLogger("info", "shutting down", { signal });
  const force = setTimeout(() => process.exit(1), 10_000);
  force.unref();
  void app.close().then(() => process.exit(0));
};
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
