import { createApp, jsonLogger } from "./app.ts";
import { loadConfig } from "./config.ts";

let config;
try {
  config = loadConfig();
} catch (error) {
  // Configuration messages never include secret values.
  jsonLogger("error", "invalid configuration", { error: (error as Error).message });
  process.exit(1);
}

const app = createApp(config);
app.server.listen(config.port, config.host, () => {
  jsonLogger("info", "gateway listening", { host: config.host, port: config.port, origins: [...config.allowedOrigins] });
});

const shutdown = (signal: string) => {
  jsonLogger("info", "shutting down", { signal });
  const force = setTimeout(() => process.exit(1), 10_000);
  force.unref();
  void app.close().then(() => process.exit(0));
};
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
