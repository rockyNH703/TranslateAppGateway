# TranslateApp infrastructure (authoritative reference)

Owner of this file: the gateway repo (web/desktop session); first draft by the mobile session on branch `infra/vm`.
Live coordination status: `F:\TranslateAppAndroidIOS\.claude-coordination\INFRASTRUCTURE_STATUS.md` (keep both in step).
**No secret values are ever written here.** Status 2026-12-07: kit ready, nothing deployed yet (staging approved, production
needs the owner's go).

## 1. Overall architecture
```
Web / Windows / macOS / Android / iOS
          │  HTTPS + WSS  https://translate.namahos.com
          ▼
Cloudflare edge ── TranslateApp tunnel (translateapp-cloudflared.service, token-based)
          │  http://127.0.0.1:4800 (loopback only)
          ▼
translateapp-edge  (nginx: web app at /, API at /v1/, speech WS at /v1/asr/realtime, security headers)
          │  frontend network
          ▼
translateapp-gateway (Node 24; holds the OllaLink key) ──► https://ai.ollalink.com, gpu-tts, gpu-asr (wss)
          │  backend network (internal, no route out)
          ▼
translateapp-postgres (dedicated; spend budgets + aggregated security events)
```

## 2. VM and isolation boundaries
- VM `aitutor-ncert-production-325-94`, 10.1.50.94 (private), Ubuntu 24.04.5, 4 vCPU, 3.9 GB RAM, 48 GB disk; shared with
  PadhAI/AI Tutor (aichat), the NCERT knowledge service and NetSec AI.
- TranslateApp owns only resources named `translateapp*` (see 3–5). It never reads, modifies, stops or restarts:
  `/opt/aichat`, `/etc/aichat`, `aichat-*`, `ncert-kb*`, `/opt/netsecai`, `/etc/netsecai`, `netsecai-*`,
  `cloudflared.service`, `netsecai-cloudflared.service`, containers `compose-postgres-1` and
  `netsecai-postgres-postgres-1`, ports 3000/4100/4200/4300/4400/5432/55432/20241/20242, `ayur.namahos.com`.
- Every script sources `deploy/vm/lib.sh`, whose guards refuse any name/path outside TranslateApp, hold
  `/opt/translateapp/.deploy.lock`, and compare the other applications' container start times, unit restart counts and
  listeners before/after every change (any difference aborts with an alert).

## 3. Directory structure (on the VM)
| Path | Contents |
|---|---|
| `/opt/translateapp/releases/<release>/{gateway,web,kit,edge.conf}` | one release (3 kept); release id `r<UTC>-<gateway sha>-<web sha>-<kit sha>` |
| `/opt/translateapp/.env` | active release (`RELEASE`, `EDGE_PORT`, `PUBLIC_HOST`, paths); `.env.previous` for rollback |
| `/opt/translateapp/bin/` | scripts of the live release (used by the timers) |
| `/etc/translateapp/` (0700 root) | `deploy.conf` (PUBLIC_HOST), `gateway.env` (optional limit tuning), `alert.env` (optional), `cloudflared.env` (tunnel token, 0600) |
| `/etc/translateapp/secrets/` | `ollalink_api_key`, `gateway_token_secret`, `gateway_database_url` (gw_rw), `database_url` (owner; older releases only) (0400 uid 1000), `db_password` (0400 uid 999), `gw_db_password` (0400 root) |
| `/var/backups/translateapp/` (0700) | nightly `pg_dump -Fc`, 7 days |
| Staging | same layout under `translateapp-staging` |

## 4. Containers and services
| Name | What | Limits |
|---|---|---|
| `translateapp-edge` | nginx-unprivileged (digest-pinned) | 48 MB, 0.25 CPU, 64 pids |
| `translateapp-gateway` | `translateapp-gateway:<release>`, built on the VM | 256 MB, 1 CPU, 128 pids |
| `translateapp-auth` | `translateapp-auth:<release>` (Better Auth 1.7.30, `auth/`), built on the VM; networks frontend + backend | 160 MB, 0.5 CPU, 64 pids |
| `translateapp-postgres` | `pgvector/pgvector@sha256:ccc6e8…` (already on the VM, `pull_policy: never`), user 999 | 192 MB, 0.5 CPU, 128 pids |
| `translateapp-cloudflared.service` | own tunnel, DynamicUser | 96 MB, 25% CPU |
| `translateapp-backup.timer` | 04:30 UTC | — |
| `translateapp-healthcheck.timer` | every minute | — |
All containers: read-only root, `cap_drop: ALL`, `no-new-privileges`, `memswap_limit = mem_limit`, `oom_score_adj 500`
(killed before the other apps), json-file logs 10 MB × 3, label `app=translateapp`. Compose project `translateapp`.

## 5. Port allocation
| Port | Bind | Use |
|---|---|---|
| 4800 | 127.0.0.1 | prod edge (the only TranslateApp host port) |
| 4801 | 127.0.0.1 | staging edge |
| 20251 | 127.0.0.1 | TranslateApp quick-tunnel metrics (`tunnel-sync.sh` reads the name here) |
| 20252 | 127.0.0.1 | TranslateApp named-tunnel metrics (both tunnels can run during a hostname move) |
Gateway (8787) and Postgres (5432) listen only inside Docker networks.

## 6. Domain, DNS, TLS and tunnel
**Current mode (owner decision D-021, 2026-12-07): Cloudflare quick tunnel.** `translateapp-quicktunnel.service` runs`cloudflared tunnel --url http://127.0.0.1:4800 --metrics 127.0.0.1:20251` (no account, no DNS, no token). The publicname is a random `*.trycloudflare.com` that changes on every tunnel restart (reboot, crash); `tunnel-sync.sh` (run bythe unit after start) reads it from `127.0.0.1:20251/quicktunnel`, stores it in `/etc/translateapp/deploy.conf` and`/opt/translateapp/PUBLIC_URL`, re-renders the edge and recreates edge + gateway so `server_name` and`ALLOWED_ORIGINS` follow. The web app calls its gateway same-origin, so it keeps working after a name change; desktop andmobile builds cannot be pointed at a changing name. Cloudflare positions quick tunnels for testing: no uptime guarantee,a concurrency limit, and no Server-Sent Events (clients use JSON translate; WebSockets work). The named-tunnel setupbelow stays the recommended production setup; `install-units.sh` switches to it when a token exists.
- Target hostname (owner, 2026-12-09): `login.ollatranslate.com` on the zone `ollatranslate.com` (apex and `www` are the
  marketing site on Cloudflare Pages and are never touched). Served by a **new** remotely-managed named tunnel
  `translateapp` (ingress `login.ollatranslate.com` → `http://127.0.0.1:4800`, catch-all 404) and a proxied CNAME
  `login` → `<tunnel id>.cfargotunnel.com`; creating the tunnel needs an API token with Account › Cloudflare Tunnel ›
  Edit (Zone DNS Edit alone gets 403). Only the tunnel token is placed in `/etc/translateapp/cloudflared.env` (0600).
  Move: `deploy.conf` gets `PUBLIC_HOST=login.ollatranslate.com` and `LEGACY_HOSTS=<old quick-tunnel name>` (backup
  `deploy.conf.pre-hostname`), deploy, then `install-units.sh prod` from the release kit starts the named tunnel and
  leaves the quick tunnel running for the old name (metrics 20252 vs 20251, no `Conflicts=`). Rollback: restore
  `deploy.conf.pre-hostname`, `systemctl disable --now translateapp-cloudflared`, move `cloudflared.env` aside, deploy.
  TLS terminates at Cloudflare (HTTPS + WSS); the tunnel is outbound-only, so no inbound port or certificate on the VM.
  Never `cloudflared service install` (would rewrite the existing unit).
- Cloudflare settings to confirm: WebSockets on (default), no caching on `/v1/*`, SSL "Full".

## 7. API gateway
Contract v1 (`contract/api.ts`): `POST /v1/session`, `GET /v1/languages`, `POST /v1/translate` (JSON or SSE),
`GET /v1/tts/voices`, `POST /v1/tts`, `WS /v1/asr/realtime`; `GET /healthz` (liveness), `GET /readyz` (DB). Anonymous
15-minute HS256 session tokens; per-IP (/64 for IPv6) and per-client limits; hourly global, per-IP and per-client spend
budgets persisted in Postgres (rows `translate`, `tts`, `translate_ip`, `tts_ip`, `translate_client`, `tts_client`);
origin allowlist for browsers and the speech WebSocket.
Latency (2026-12-08): a client's identical translate/TTS requests are served from a bounded in-memory LRU (24 h; translations
5000 entries / 8 MB, audio 32 MB, clips < 1 MB only; per process, lost on restart, never on disk or in logs). Hits pass
auth and per-minute limits but call no provider and spend no budget; concurrent identical translations share one
provider call (single-flight) per client. The language catalog is loaded at startup and refreshed every 5 min (TTL 10 min).
`Server-Timing: gw;dur=…, provider;dur=…` on translate (JSON + SSE), TTS and languages. The cache key includes the client id:
a cache shared across users would let anyone confirm, by response time, that someone else translated an exact text.
Speech warm pool (2026-12-08): the provider is ~155 ms RTT from Frankfurt and a fresh speech socket costs TCP + TLS +
upgrade + `session.created` (production `ready_ms` 640–800 ms). The gateway keeps `ASR_WARM_POOL` (default 1, 0 = off,
max 4) provider sockets open past `session.created`; a new session takes one, so only the language `session.update`
round trip remains (none without a language). Each socket serves one session and is closed with it, never reused. A pooled
socket is replaced when taken, when it closes or errors, and after `ASR_WARM_POOL_MAX_IDLE_SECONDS` (default 45) unused;
failed refills back off 1 s, 2 s, 4 s … 60 s, with one `asr warm pool refill failed` warning per step. If no pooled socket is
ready the session opens a fresh one as before. Trade-off: each pooled socket holds one of the provider's 48 shared places
while idle (no audio, so no billing): active + pooled never exceeds `MAX_ASR_SESSIONS`, and at the cap a waiting user
replaces a pooled socket. The pool starts filling with the first speech session after a start (so that one is cold),
then stays warm; graceful shutdown closes it.
Idle rule (audit 2026-12-09): a session closes with `idle_timeout` after `ASR_IDLE_SECONDS` (20) without audio, and also
when an idle window carries less than 8,000 B/s (a quarter of 16 kHz PCM16). Clients stream the microphone continuously,
silence included, so this only ends sockets that hold a provider place with token frames.
Gateway heap capped with `NODE_OPTIONS=--max-old-space-size=128` (container limit 256 MB; the 32 MB audio cache and buffers live outside the heap).

## 8. Database
Dedicated Postgres in `translateapp-postgres`, database and owner role `translateapp` (superuser), volume
`translateapp_pgdata`, network `backend` (internal). Stores hourly spend budgets and aggregated security events (hour,
kind, IP fingerprint): bounded size. Per-address and per-client budget rows are keyed by the same keyed fingerprint (HMAC,
12 hex), never the raw address or client id (audit 2026-12-09; rows older than a day are purged).
Least privilege (P1, 2026-12-09): tables live in schema `gw` (`gw.budget_windows`, `gw.security_events`,
`gw.schema_migrations`). The gateway connects as `gw_rw` (secret `gateway_database_url`): SELECT/INSERT/UPDATE/DELETE on
those tables only, no DDL, no temp tables, no other schema, connection limit 10; it runs no DDL and refuses a schema older
than it needs. `deploy.sh` applies `deploy/vm/migrations/*.sql` (idempotent, one transaction each, lock_timeout 10 s) as the
owner inside the container after the pre-deploy backup and before the new gateway starts, then sets `gw_rw` LOGIN and its
password from `gw_db_password` over stdin; a failed migration rolls back. `deploy.sh` and `secrets-init.sh` create the two
`gw_rw` secrets when missing (never overwritten). Rollback: an older release still mounts the owner `database_url` (never
delete it) and recreates empty tables in `public` at start-up, so budgets restart from zero (the `gw` rows stay; a
later forward deploy uses them again). After such a rollback and a second forward deploy, the empty `public.budget_windows` /
`public.security_events` the old release created stay behind (migration 001 moves tables only when `gw.*` is missing):
harmless, unused, may be dropped by hand. Address and client fingerprints use a key derived (HKDF,
`verba/log-fingerprint/v1`) from `gateway_token_secret`: rotating that secret resets every per-user and per-address
budget window and changes log fingerprints (give the log key its own secret before rotating it). `shared_buffers 32MB`, `max_connections 20`, `max_wal_size 64MB`. Only the gateway connects. If the DB is down the
gateway keeps serving with in-memory budgets and `/readyz` returns 503 (deploys refuse to switch to an unready release).

Accounts (P2, 2026-12-09): schema `auth` (Better Auth tables `user`, `session`, `account`, `verification`, `jwks`;
migration 002) used by the account service as `auth_rw` (DML on those five tables only, no DDL, connection limit 5,
secrets `auth_db_password` root-only, `auth_database_url` uid 1000). The gateway reads only the view
`gw.active_sessions (id, user_id, expires_at)` (no tokens, addresses or user data) to revoke tokens of ended sessions;
`gw_rw` has no right on schema `auth`, `auth_rw` none on `gw`. Stored: name, email, password hash (scrypt), sessions
(with address and user agent), verification tokens, signing keys (private keys AES-GCM encrypted with
`better_auth_secret`). Never translation or speech content. Backups now hold account data (7-day retention; deleted
accounts disappear from backups after 7 days).

## 9. Environment variables (names only)
Gateway (set by compose): `HOST`, `PORT`, `TRUST_PROXY_HOPS=1`, `ALLOWED_ORIGINS`, `OLLALINK_API_KEY_FILE`,
`GATEWAY_TOKEN_SECRET_FILE`, `DATABASE_URL_FILE`. Optional tuning in `/etc/translateapp/gateway.env`: the limit and budget
names in `.env.example` (`SESSIONS_PER_IP_PER_MINUTE`, `REQUESTS_PER_*`, `TTS_*`, `ASR_*`, `TRANSLATE_CHARS_PER_HOUR`,
`TTS_CHARS_PER_HOUR`, `*_PER_IP_PER_HOUR`, `TRANSLATE_CHARS_PER_CLIENT_PER_HOUR` (25000), `TTS_CHARS_PER_CLIENT_PER_HOUR`
(8000), `TOKEN_TTL_SECONDS`, upstream URLs). Postgres: `POSTGRES_DB`, `POSTGRES_USER`,
`POSTGRES_PASSWORD_FILE`. Tunnel: `TUNNEL_TOKEN`. Alerts: `ALERT_WEBHOOK_URL`. Clients: web `VITE_API_MODE=live`,
`VITE_API_BASE_URL`; mobile `EXPO_PUBLIC_API_BASE_URL` (EAS env); desktop CSP origins in `tauri.conf.json`.

Accounts (P2): auth service `AUTH_ENVIRONMENT`, `PUBLIC_ORIGIN`, `BETTER_AUTH_SECRET_FILE`, `AUTH_DATABASE_URL_FILE`,
`EMAIL_MODE` (`ollastack`; staging `capture`), `OLLASTACK_MAILBOX_ID`, `OLLASTACK_MAIL_TOKEN_FILE`, optional
`EMAIL_HOURLY_CAP` (200); gateway `LEGACY_SESSIONS=false`, `AUTH_JWKS_URL`, `AUTH_ISSUER`, `AUTH_AUDIENCE`,
`ASR_SESSION_RECHECK_MS`. `deploy.conf` keys read by `write_env`: `PUBLIC_HOST`, optional `PUBLIC_ORIGIN` (prod must be
`https://PUBLIC_HOST`), `EMAIL_MODE`, `OLLASTACK_MAILBOX_ID` (required with `ollastack`).
Account email (owner decision 2026-12-10): the owner's OllaStack Agent Mail API (`POST
https://login.ollastack.com/api/mailboxes/<id>/send`), no third-party email provider, no captcha. The scoped
`mail.agent` token is installed like the OllaLink key (0400, uid 1000) as `ollastack_mail_token`; `deploy.sh` refuses to
deploy without it. Abuse controls without a captcha: per-IP limits in the auth service (sign-up 5, verification resend
and reset requests 3 per 10 min) and at the edge (60/min), mandatory email verification, and a global cap of
`EMAIL_HOURLY_CAP` account emails per hour. Staging uses captured email:
`docker exec translateapp-staging-auth wget -qO- http://127.0.0.1:3001/outbox`.
Contract/load-test token (a verified account's real password over stdin, never argv):
`printf '{"email":"…","password":"…"}' | docker exec -i <project>-auth node src/opsToken.ts` → `CONTRACT_TOKEN`.

## 10. OllaLink connectivity
Only the gateway holds the partner key (file secret, 0400 uid 1000) and sends it as `X-NH-GPU-Key` over HTTPS/WSS
(redirects refused, 30 s / 90 s timeouts). Clients never see it; the web build is rejected if it names the provider.
Verified from the VM: outbound HTTPS to ai.ollalink.com works.
Measured 2026-12-08: the VM is in Frankfurt (GTHost); every OllaLink host (ai, gpu-tts, gpu-asr → 124.123.88.250) is
~155 ms RTT away (TCP 155 ms, TLS done 315 ms). Translation time grows with length (3 chars 247 ms, 35 chars 467 ms,
75 chars 761 ms on a warm connection), so ~155 ms of every call is distance. The provider keeps idle HTTP connections
≥ 65 s; provider calls use an undici Agent with a 30 s keep-alive (Node's fetch default of 4 s made any call after a
pause pay a new handshake: ~340 → 670-820 ms). The speech socket handshake is 4 round trips (~640-800 ms `ready_ms`
cold), hence the warm pool (§7). The largest remaining latency lever is hosting the gateway near the provider (owner
decision: ~300 ms off each translation through the tunnel, most of the speech start-up).

## 11. Firewall and network
Host firewall is off today (ufw inactive); everything except SSH binds loopback, and TranslateApp adds no public listener
(tunnel is outbound). Changing the host firewall is an owner decision (it affects the other apps). Docker networks:
`translateapp_frontend` (edge, gateway; outbound allowed for the gateway), `translateapp_backend` (internal).

## 12. Deployment procedure
1. Owner approval. 2. On the VM once: `deploy/vm/secrets-init.sh prod`, install the OllaLink key (see script header),
`/etc/translateapp/deploy.conf` with `PUBLIC_HOST=translate.namahos.com`, `deploy/vm/preflight.sh prod` must pass.
3. From the workstation: `deploy/vm/push.sh prod` (packs committed code, builds the web
app, uploads, runs `deploy.sh`: lock → backup window / disk (≥ 5.5e9 B) / memory / port checks → snapshot → build image
(nice) → DB backup → switch `.env` → Postgres up → migrations + `gw_rw` login → `up -d` → wait for `/healthz` + `/readyz` → auto-rollback on failure → prune old
TranslateApp releases → compare snapshot). After health, `node src/selfcheck.ts` runs inside the gateway against the real
database (shared budget windows, events, purge; login is `gw_rw` and CREATE TABLE fails with 42501); a failure rolls
back too. 4. First time: `deploy/vm/install-units.sh prod` (timers, tunnel).
npm shortcuts in the gateway repo: `npm run deploy:translate` (= push.sh prod; the web build is same-origin, so no hostname is needed),
`deploy:translate:staging`, `preflight:translate`, `status:translate`, `rollback:translate`, `backup:translate`,
`restore:translate -- <dump>`, `backups:pull:translate`, `validate:deploy` (the VM ones run `/opt/translateapp/bin/*.sh`
over SSH, which exists after the first deploy; before that run the scripts from the release dir).
Staging: same with `staging` (project `translateapp-staging`, port 4801, `/v1` reachable without Cloudflare).
Staging has no tunnel or tunnel-sync: write `PUBLIC_HOST=staging.invalid` (any valid name) into
`/etc/translateapp-staging/deploy.conf` by hand; the drill sends that Host header.
**Staging drill** (owner approval, one session under the lock): set `TRANSLATE_CHARS_PER_HOUR=40` in
`/etc/translateapp-staging/gateway.env`, upload two releases with `push.sh staging`, then on the VM
`deploy/vm/drill.sh staging <A> <B>` (A = the production release, B = the new one; each is deployed with its own kit,
A then B, and the checks run against B): (a) DB selfcheck, `gw_rw` cannot create tables in `gw`/`public`, the gateway's
connections are all `gw_rw`, (b) DB down → API 200 + `/readyz` 503 → recovers, (c) spend
survives a gateway restart (503), (d) 413 / unknown Host / CF header, (e) backup + restore check, (f) rollback
to A (serves on the migrated database) → forward to B, (g) other apps unchanged. Tear down afterwards with an explicit `-p translateapp-staging`.

## 13. Rollback
`deploy/vm/rollback.sh prod` restores `.env.previous` (previous image and web files are kept) and re-verifies health.
`deploy.sh` does this automatically when a new release is unhealthy.

## 14. Backup and recovery
Nightly `translateapp-backup.timer` → `backup.sh prod` (`pg_dump -Fc`, verified with `pg_restore --list`, 7 days,
disk-floor guarded); also before every deploy. Restore test: `restore.sh prod <dump>` restores into a throwaway
network-less container (`--no-privileges`: it has no `gw_rw` role) and prints table row counts. Real restore: `restore.sh prod <dump> --apply` (backs up first).
Secrets are not in the dumps; keep an offline copy of `/etc/translateapp/secrets` (owner). Off-VM copies: run
`npm run backups:pull:translate` (pull-backups.sh) on the workstation: newest dumps to `F:/translateapp-backups/<project>`,
SHA-256 verified.

## 15. Monitoring and logging
`translateapp-healthcheck.timer` every minute: edge `/healthz` + `/readyz`, container health, disk floor → journal
(`journalctl -t translateapp`) and `ALERT_WEBHOOK_URL`. Container logs: `docker logs translateapp-<svc>` (JSON; the edge log
has no query strings or WebSocket token). Each edge line has `request_id`, sent to the gateway as `X-Request-Id` on `/v1/`
and `/v1/asr/realtime` (a client-sent id is replaced). Request bodies (≤ 64 KB) stay in nginx memory, never in temp files. Gateway logs keyed IP fingerprints, "budget exhausted", provider 401/403. Each gateway `request` line has `ms` (gateway
total) and, for provider routes, `upstream_ms` (provider: whole answer for JSON, time to first byte for SSE/audio) and
`cache` (`hit`/`shared`/`miss`): gateway processing = `ms - upstream_ms`; cache hit rate = hits / (hits + misses). The
edge log's `upstream_ms` is the gateway's total as nginx saw it. `asr session end` carries `ready_ms` (WebSocket open to
`ready`) and `warm` (true = the provider socket came from the warm pool, §7); compare `ready_ms` for `warm` true vs
false. Repeated `asr warm pool refill failed` warnings (`reason`, `code`, `age_ms`, `retry_ms`) mean the provider is
refusing or dropping pooled sockets; `closed_while_pooled` with a steady `age_ms` below 45 000 means its idle timeout is
shorter, so lower `ASR_WARM_POOL_MAX_IDLE_SECONDS` below it. Browsers see the same split in `Server-Timing` (`gw`, `provider`).
`provider busy` / `provider could not translate` warnings count provider-side failures (2-5 % of translate calls on
2026-12-08; clients retry once). External check: the web repo's `prod-smoke` GitHub workflow runs every 15 min against the
`VERBA_URL` repository variable (headers, assets, health, private readiness, auth boundary, session, languages, one cached
translation); a failed scheduled run emails the owner. Update `VERBA_URL` when the quick-tunnel address changes.

## 16. Security controls
Key only on the gateway (file secret); anonymous short-lived tokens; rate limits and spend budgets; origin allowlist;
request size limits (edge 64 KB, gateway schema validation); WS auth-first with frame/size/time limits; edge drops
unknown Host headers, rebuilds X-Forwarded-For from CF-Connecting-IP and refuses `/v1` without it; CSP, HSTS, nosniff,
no-referrer, Permissions-Policy (each sent once: the edge hides the gateway's own `X-Content-Type-Options` and
`Referrer-Policy` with `proxy_hide_header`; all `add_header` lines stay at server level, because a location-level
`add_header` would silently drop them); `index.html` (`/` and the SPA fallback) is sent with `Cache-Control: no-cache`
so a deploy never leaves browsers on a stale index, `/assets/` keep `expires 1y`; hardened containers (see 4); CI: tests, npm audit, gitleaks, Trivy; kit validation
`deploy/vm/validate.sh`. Findings ledger: `.claude-coordination/SECURITY_FINDINGS.md`.

## 17. Troubleshooting
| Symptom | Look at |
|---|---|
| 502/timeouts | `deploy/vm/status.sh prod`, `docker logs translateapp-gateway --tail 100` |
| `/readyz` 503 | `docker logs translateapp-postgres`, disk, `docker inspect translateapp-postgres` |
| Site down publicly but local OK | `systemctl status translateapp-cloudflared`, Cloudflare dashboard tunnel health |
| Deploy refused | the message names the guard (disk, memory, window, port, lock) |
| 429/503 to users | budgets/limits in gateway logs; tune in `gateway.env` (B-9) |

## 18. Health-check commands
`curl -s -H 'Host: translate.namahos.com' http://127.0.0.1:4800/healthz` · `.../readyz` · `deploy/vm/status.sh prod` ·
`deploy/vm/preflight.sh prod` · `systemctl list-timers 'translateapp-*'` · public: `curl -sI https://translate.namahos.com/healthz`.

## 19. Resources and capacity (measured 2026-12-07 09:26 UTC; disk re-read 6.83e9 B free at ~11:50 UTC)
RAM 1.9 GB available of 3.9 GB, swap 205 MB used; disk 6.4 GB free (87% used); load 0.14. TranslateApp expected ~250 MB
RAM (hard caps ~600 MB) and < 1 GB disk. Deploys refuse below 5.5e9 bytes free (NetSec needs 5e9).
**Gateway load test (2026-12-08, `npm run loadtest`, workstation: Windows, Node 24, mock provider with translate 400 ms /
TTS 30 KB in 600 ms / ASR ready at once; not the VM).** Translate misses: 1/10/50/100/200 virtual users gave 2.3/23/113/
221/407 req/s with 0 errors and 0 429s; the gateway's own time (`gw - provider`) stayed at p50 0.6-1.7 ms, p99 <= 6.4 ms;
client latency minus provider time p50 9-23 ms, p99 25-216 ms (loopback plus queueing, growing with load); one gateway
core was ~98% busy at ~400 req/s (~2.4 ms CPU per session+translate, request log included). Cache hits: ~1,100 req/s at
100 users, one core saturated. TTS (50 users): 77 req/s, 0 errors. ASR: 20 and 40 real-time sockets, every frame reached
the provider, 0 errors, frame-to-partial p95 19-27 ms, `ready` p50 55 ms (1 socket, cold) to 106 ms (40 connecting at
once). Memory: live heap peaked at 147 MB (76 MB with `--max-old-space-size=160`, same throughput), but Windows RSS
reached 256-315 MB, above the 256 MB container cap; RSS under Linux/cgroup limits is unmeasured, so verify on staging
(or set `NODE_OPTIONS=--max-old-space-size=160`) before expecting 200 concurrent users on one gateway. The real limits
in production are the provider (~430 ms per translate) and the 1-CPU / 256 MB gateway container.

## 20. Known limitations and open decisions
Single gateway instance (limits in memory per process); no off-VM backups yet (B-17); alert destination (B-16); host
firewall off (B-18); anonymous sessions without attestation (B-10); spend caps on defaults until the OllaLink plan is
known (B-9); gateway repo: github.com/rockyNH703/TranslateAppGateway (CI green); the VM disk is close to full for all apps.
**Verification status (2026-12-07):** gateway 60 unit/security tests and kit static checks (validate.sh, bash -n) pass
locally; the real-Postgres SQL path, compose start-up, image build and every drill have NOT run yet (no Docker or
Postgres on the workstation; the staging drill needs owner approval). Nothing is deployed.

## 21. Production configuration per platform (checked 2026-12-07)
| Platform | How it finds the gateway | Works with the quick tunnel (changing name)? | Verified |
|---|---|---|---|
| Web | `VITE_API_BASE_URL=same-origin` (push.sh): calls the host that serves it; edge CSP `connect-src 'self' wss://<host>` | **yes** | build + local stand-in drill 15/15; not deployed |
| Windows (Tauri) | build-time `VITE_API_BASE_URL=https://<stable host>`; Tauri CSP `connect-src` must list `https://` and `wss://` of that host; origin `http://tauri.localhost` is in ALLOWED_ORIGINS | no: the URL is baked into the app | `verba.exe` built and driven end to end against a local gateway (session + translate 200, "Buenos días…" shown) |
| macOS (Tauri) | same as Windows; origin `tauri://localhost` | no | not built (needs a Mac) |
| Android (Expo) | EAS `EXPO_PUBLIC_API_BASE_URL=https://<stable host>`; RN sends the host's own origin (in ALLOWED_ORIGINS) | no | APK built (debug key, allowBackup=false, no key inside); not run on a device; EAS env needs the owner's Expo login |
| iOS (Expo) | same as Android | no | blocked: Apple Developer + Expo accounts |

Consequence: the quick tunnel (D-021) serves the **web app only**. Windows, macOS, Android and iOS need a stable hostname
(named tunnel on the owner's zone, e.g. `translate.namahos.com`, or any domain) before their production builds can be
made; the Tauri CSP in CB1 (`src-tauri/tauri.conf.json`) currently lists `translate.namahos.com` and must match it.

## 22. Production status (2026-12-10)

**2026-12-11: Windows 0.3.2, desktop update channel LIVE** (release r20261211T052827Z-ab5be41-e36a249-ab5be41).
- Edge serves `/opt/translateapp/desktop` read-only at `/desktop/` (`latest.json` no-cache). Publish:
  `deploy/vm/push-desktop.sh prod <web repo>/release/windows/channel`; undo: `push-desktop.sh prod --rollback`.
  Update signing key: `%USERPROFILE%\.verba\updater` on the build PC (back it up; without it no app can be updated).
- Migration 004 no longer narrows `auth_events_type_check` after 005 (deploy r20261211T052224Z failed on it and
  auto-rolled back; production was never down).
- Verified: real updates 0.3.0 -> 0.3.1 -> 0.3.2, refusals 6/6, rollback 2/2, edge 41/41, desktop hand-off 28/28.
**Windows app (hosted-frontend shell) LIVE** (2026-12-10 13:22 UTC): release
`r20261210T132255Z-0c63d0f-18075f0-0c63d0f` (migration 005: audit type `desktop_handoff`). Owner direction: one hosted
web app, thin native shells (web repo `docs/CLIENTS.md`). Server side: `POST /v1/auth/desktop/handoff|exchange`
(browser sign-in hand-off, `docs/AUTH.md` §8; hardened after an independent security review: origin / Fetch-Metadata
wall against login CSRF, code bound to the approving web session, only a SHA-256 of the code stored), webview expose
list merged (trust-device, Retry-After), edge CSP + CORS for the shell. Verified in production (final runs): edge 41/41,
API 48/48, Chromium 18/18, Firefox 10/10, parity 33/33, two-step API 23/23 and browser 8/8, desktop hand-off 28/28,
server/DB 29/29, and the **installed Windows app 32/32** (Verba 0.2.0 NSIS, WebView2 remote debugging). First runs had
explained misses only (per-IP sign-in / delete limits tripped by back-to-back suites, a check written before Google went
live, a slow mailbox read in the test harness); 4 leftover test accounts removed. A web deploy reached the installed app
without reinstalling (index-CM87hW-J.js → index-BS5p34S5.js). Staging: same release, all groups green.
**Google sign-in LIVE** (2026-12-10): owner created the Google OAuth clients (web, Android, iOS, desktop; one project,
consent screen published, no logo so no verification needed); web client secret installed, all four client ids in
`GOOGLE_CLIENT_IDS`; wiring checked 9/9 in production; the owner signed in with Google on the live site (2 Google
accounts, 2 live sessions). Apple sign-in stays off (owner decision). The redirect URI is the quick-tunnel name: update
the Google console if it changes.
**Central auth complete for web, native-ready** (2026-12-10 09:33 UTC): release `r20261210T093342Z-9e43669-0263703-9e43669`
(migration 004). Live and verified in production, 210/210 checks: two-step verification (API 23/23, real browser 8/8),
devices / change password / per-network throttle / native bearer / token hygiene (33/33), the earlier groups (48 + 18 + 41
+ 10) and server checks 29/29; backup taken and pulled off the VM first; no test account left. Google and Apple sign-in
are deployed but off until the owner installs console credentials (docs/AUTH.md §6). Contracts: docs/AUTH.md.
**P2 accounts LIVE** (owner-approved, 2026-12-10 06:21 UTC): release `r20261210T061900Z-78bc3c4-ea04839-78bc3c4`
(edge, gateway, auth, postgres), same quick-tunnel URL, `LEGACY_SESSIONS=false` (POST /v1/session 410), no captcha,
account email through the OllaStack mailbox `auth@agent.ollastack.com` (owner chose to reuse the unused myos-auth
mailbox: the account's 3-mailbox limit was reached). Backup taken and pulled off the VM before the deploy. Verified in
production: 145 checks (headers/CSP, auth boundary and forged tokens, sign-up → real email → verify in Chromium and
Firefox, translate, TTS, live speech over WSS, sign-out in every tab, revocation ≤ 31 s incl. an open speech socket
(4401), password reset revoking sessions, phone layout, deletion, brute-force 429, DB roles, content canary absent
from logs/DB/tmp/fresh backup, rollback target kept, other apps unchanged): 144 passed, 1 explained (a 429 caused by
the run itself waiting out the sign-up limit). Secret audit: no secret value in git history (both repos, all refs,
stash), container env, configs, served web files, logs or journal. Known: the very first token after a brand-new
signing key got one 503 `auth_unavailable` (the gateway had loaded an empty JWKS at start-up and the unknown-kid
refetch was in cooldown); the client retried. Only a fresh database can repeat it; fix: refetch without cooldown while
no key is loaded.
Earlier (2026-12-08) **Web app LIVE** (owner-approved): release `r20261208T044651Z-ac92c9f-60a2bae-ac92c9f` on 10.1.50.94, compose project
`translateapp` (edge, gateway, postgres; all healthy; ~5/34/34 MB of 48/256/192 MB caps), quick tunnel
`translateapp-quicktunnel.service`. Current public address: `cat /opt/translateapp/PUBLIC_URL` on the VM (it changes when
the tunnel restarts; tunnel-sync follows it). Verified through Cloudflare: 11/11 live API checks (translate, SSE, TTS,
WSS live speech) and a real-browser live-speech run (first words 4.5 s); headers (CSP, HSTS, X-Frame-Options,
Permissions-Policy) present; `/readyz` not public; first backup taken and pulled off the VM (sha256 ok); NetSec AI and
PadhAI unchanged at every step (their units never restarted).
Incident during the first start (fixed, b4a71a0): the tunnel unit lacked `--config /dev/null`, so cloudflared loaded
PadhAI's `/etc/cloudflared/config.yml` (read only; catch-all 404). PadhAI was unaffected; validate.sh now enforces it.

