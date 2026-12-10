# TranslateApp security operations: monitoring, alerts, firewall, key rotation, attestation

Companion to `INFRASTRUCTURE.md`. Everything here is prepared, **not applied**: each step that changes the VM or an
account needs the owner's approval. Never paste secret values into tickets, chats or this file.

## 1. Monitoring and alerts

| Layer | What watches it | Where it reports | Owner action |
|---|---|---|---|
| Edge, gateway, Postgres, disk floor | `translateapp-healthcheck.timer` (every minute, `deploy/vm/healthcheck.sh`) | journal (`journalctl -t translateapp`) and `ALERT_WEBHOOK_URL` | choose a webhook (below) |
| Public reachability (Cloudflare + tunnel + edge) | free external uptime monitor on `https://translate.namahos.com/healthz` every 1-5 min | its email/app | create the monitor (e.g. UptimeRobot free) |
| Tunnel health | Cloudflare notification "Tunnel health alert" for tunnel `translateapp` | owner email | enable in Cloudflare: Notifications > Add > Tunnel Health |
| Spend / abuse | gateway logs `budget exhausted`, warn-level `request` lines with status 401/403/413/429, `asr upgrade rejected`; `security_events` table (hourly counts, 30 days) | `docker logs translateapp-gateway`, SQL below | weekly look, or forward logs later |
| Backups | `translateapp-backup.timer` 04:30 UTC; `status.sh` lists the newest dumps | journal; healthcheck flags disk | run `npm run backups:pull:translate` weekly (off-VM copy) |

**Alert webhook** (`/etc/translateapp/alert.env`, mode 0600, `ALERT_WEBHOOK_URL=...`). The healthcheck posts
`{"text": "..."}`, which Slack incoming webhooks, Mattermost and Google Chat accept as is. Discord needs `content`
instead of `text`, Telegram needs the Bot API; pick one and the payload line in `healthcheck.sh` is adjusted once.

Useful read-only queries (inside the Postgres container: `docker exec -it translateapp-postgres psql -U translateapp`):
```sql
-- rejections per hour and kind, last 24 h
SELECT hour, kind, sum(count) FROM gw.security_events WHERE hour > now() - interval '1 day' GROUP BY 1, 2 ORDER BY 1 DESC, 3 DESC;
-- busiest address fingerprints (keyed hash, not an IP) in the last day
SELECT ip_fp, sum(count) FROM gw.security_events WHERE hour > now() - interval '1 day' GROUP BY 1 ORDER BY 2 DESC LIMIT 20;
-- current spend windows
SELECT name, key, window_start, used FROM gw.budget_windows WHERE key = '' ORDER BY name;
```

## 2. Host firewall (VM) — plan only, owner decision (B-18)

Today ufw is inactive; every app (TranslateApp included) binds only 127.0.0.1 and reaches users through outbound
Cloudflare tunnels, so the only listening public service is SSH (port 22). A firewall therefore mainly protects SSH.
Enabling it touches the whole VM (NetSec AI, PadhAI), so it is the owner's call, done in one sitting with console access
ready in case SSH is cut.

```bash
# Dry run first: shows the rules without enabling anything.
ufw --dry-run default deny incoming
ufw --dry-run default allow outgoing
ufw --dry-run allow from <ADMIN_SUBNET> to any port 22 proto tcp   # e.g. the office/VPN range; never "any" by mistake
# Apply (owner, with console access available):
ufw default deny incoming && ufw default allow outgoing && ufw allow from <ADMIN_SUBNET> to any port 22 proto tcp && ufw enable
```
Notes: Docker publishes ports through its own iptables chain, which bypasses ufw; this is harmless here because every
published port is bound to 127.0.0.1. Cloudflare tunnels are outbound, so they need no inbound rule.

## 3. Key and secret rotation runbooks

All files live in `/etc/translateapp/secrets` (0400, owner uid per file). Every rotation ends with
`npm run status:translate` and one live translation through the public host.

**OllaLink partner key** (compromise or routine, e.g. every 90 days)
1. Create the new key in the OllaLink partner console; keep the old one active for now.
2. On the VM: `install -m 0400 -o 1000 -g 1000 /dev/stdin /etc/translateapp/secrets/ollalink_api_key` (paste, Ctrl-D).
3. `docker restart translateapp-gateway` (8 s drain; live speech sessions reconnect), then check `/readyz` and one
   translation, one TTS and one speech session.
4. Revoke the old key in the OllaLink console. 5. Check logs for `provider rejected the gateway credentials` (none).
If the key leaked: revoke first (minutes of downtime) instead of overlapping, then rotate.

**Session token secret** (`gateway_token_secret`, revokes every client session at once)
Write a new 48-byte random value the same way (`openssl rand -base64 48`), restart the gateway. Clients get 401 on
their next call and silently fetch a new session (built into the web, desktop and mobile clients). Use after a suspected
token leak.

**Database password**: `ALTER ROLE translateapp PASSWORD '<new>'` inside the container, then update `db_password`
(uid 999) and `database_url` (uid 1000) together. Only needed if the files leaked (the gateway itself uses `gw_rw`).
**Gateway database login** (`gw_rw`): write a new `openssl rand -hex 32` into `gw_db_password` (0400 root) and the matching
`gateway_database_url` (0400 uid 1000), then deploy (deploy.sh sets the password) or restart the gateway after
`ALTER ROLE gw_rw PASSWORD` over stdin.

**Cloudflare tunnel token**: Cloudflare dashboard > the `translateapp` tunnel > Refresh token, write the new
`TUNNEL_TOKEN` into `/etc/translateapp/cloudflared.env` (0600), `systemctl restart translateapp-cloudflared`.

**Old plaintext copies**: `ollalink_apis.txt` in both app folders on the workstation (git-ignored, never committed)
should be moved to a password manager and deleted from the project folders (B-8).

## 4. Attestation recommendation (owner decision, B-10)

Today anyone can mint a 15-minute session; abuse is bounded by per-IP rate limits, per-IP and global hourly spend
budgets (persisted), connection caps and 30-day security-event counts. Attestation raises the cost of scripted abuse;
it never makes a client "trusted", so the server-side limits stay.

| Platform | Mechanism | Cost | Effort | Recommendation |
|---|---|---|---|---|
| Web | Cloudflare Turnstile (invisible challenge) on `POST /v1/session` | free | small: widget in CB1, server-side verify call in the gateway, CSP allows `challenges.cloudflare.com` | **declined by the owner (2026-12-10)**: no captcha; web abuse is bounded by mandatory verified accounts, per-IP auth limits and a global hourly cap on account emails |
| Windows / macOS (Tauri) | same Turnstile widget inside the webview (no OS attestation exists for desktop) | free | small, shared with web | declined with web (2026-12-10) |
| Android | Play Integrity API (standard request, nonce bound to `client_id`) verified server-side | free quota | medium: Google Cloud project, Play Console app | when the app is in Play Console (B-5) |
| iOS | App Attest (DeviceCheck) attestation + assertion per session | free | medium: Apple Developer account | when the iOS app exists (B-2) |

Suggested policy once in place: attested sessions get today's limits; unattested ones (attestation unavailable or
failed) get a much smaller per-IP budget instead of being refused, so a Google/Apple outage degrades rather than breaks.
Gateway changes are small (a verifier per mechanism, an `attested` claim in the session token, limits keyed on it).
