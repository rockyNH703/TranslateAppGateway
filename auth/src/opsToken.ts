// Operator tool for the contract and load tests (Turnstile blocks scripted browser sign-in by design):
//   printf '{"email":"...","password":"..."}' | docker exec -i <project>-auth node src/opsToken.ts
// Signs in with the real credentials of a verified account through Better Auth's server API, inside the container
// (reachable by root on the VM only), and prints that session's 5-minute gateway token. No credentials in argv or logs.
import type { Auth } from "./auth.ts";

/** A gateway token for the account, or an Error; the same checks as a browser sign-in except the Turnstile widget. */
export async function issueToken(auth: Auth, email: string, password: string): Promise<string> {
  const signIn = await auth.api.signInEmail({ body: { email, password }, returnHeaders: true });
  const cookie = signIn.headers.getSetCookie().map((c) => c.split(";")[0]).join("; ");
  if (!cookie) throw new Error("sign-in gave no session");
  const { token } = await auth.api.getToken({ headers: new Headers({ cookie }) });
  return token;
}

async function main() {
  const [{ Pool }, { loadAuthConfig }, { createAuth }, { createCaptureMailer }] = await Promise.all([import("pg"), import("./config.ts"), import("./auth.ts"), import("./email.ts")]);
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) chunks.push(chunk as Buffer);
  const { email, password } = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { email?: string; password?: string };
  if (typeof email !== "string" || typeof password !== "string") throw new Error("stdin must be {\"email\":...,\"password\":...}");
  const config = loadAuthConfig();
  // Skips Turnstile and the per-address limits, so in prod it needs an explicit, per-run opt-in.
  if (config.environment === "prod" && process.env.OPS_TOKEN_CONFIRM !== "prod") throw new Error("prod: set OPS_TOKEN_CONFIRM=prod (docker exec -e) to mint a token");
  const pool = new Pool({ connectionString: config.databaseUrl ?? undefined, max: 1, options: "-c search_path=auth" });
  try {
    const auth = createAuth(config, { database: pool, mailer: createCaptureMailer(), log: () => {} });
    process.stdout.write(`${await issueToken(auth, email, password)}\n`);
  } finally {
    await pool.end();
  }
}

if (import.meta.main) {
  main().catch((error: unknown) => {
    process.stderr.write(`opsToken: ${error instanceof Error ? error.message.slice(0, 120) : "failed"}\n`);
    process.exit(1);
  });
}
