#!/usr/bin/env bash
# tunnel-sync.sh prod   Quick-tunnel mode (D-021): the *.trycloudflare.com name changes whenever the tunnel restarts.
# Run by translateapp-quicktunnel.service after start: learns the current name from the tunnel's metrics endpoint,
# stores it as PUBLIC_HOST and, if it changed, re-renders the edge and recreates edge + gateway (server_name and
# ALLOWED_ORIGINS follow). Touches only TranslateApp resources.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
# With the named tunnel (stable name) configured, the public name is fixed in deploy.conf: a quick tunnel still running
# for a hostname move must not take it over.
if [ -s /etc/translateapp/cloudflared.env ]; then
  log "named tunnel configured: PUBLIC_HOST stays $(sed -n 's/^PUBLIC_HOST=//p' "$ETC_DIR/deploy.conf")"
  exit 0
fi
host=""
for _ in $(seq 1 60); do
  host=$(curl -fsS -m 3 http://127.0.0.1:20251/quicktunnel 2>/dev/null | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p') || true
  [ -n "$host" ] && break
  sleep 2
done
[[ "$host" =~ ^[a-z0-9-]+\.trycloudflare\.com$ ]] || die "no quick-tunnel hostname from 127.0.0.1:20251 (got '$host')"
current=$(sed -n 's/^PUBLIC_HOST=//p' "$ETC_DIR/deploy.conf" 2>/dev/null || true)
if [ "$host" = "$current" ] && [ -f "$APP_DIR/.env" ] && grep -qx "PUBLIC_HOST=$host" "$APP_DIR/.env"; then
  log "public name unchanged: https://$host"
  exit 0
fi
take_lock 600
umask 077
install -d -m 0700 "$ETC_DIR"
{ grep -v '^PUBLIC_HOST=' "$ETC_DIR/deploy.conf" 2>/dev/null || true; echo "PUBLIC_HOST=$host"; } >"$ETC_DIR/deploy.conf.new"
mv "$ETC_DIR/deploy.conf.new" "$ETC_DIR/deploy.conf"
echo "https://$host" >"$APP_DIR/PUBLIC_URL" # read by status/owner: the current public address
chmod 0644 "$APP_DIR/PUBLIC_URL"
log "public name is now https://$host"
[ -f "$APP_DIR/.env" ] || exit 0 # nothing deployed yet; deploy.sh will use the new name
release=$(current_release)
guard_release "$release"
BEFORE=$(foreign_snapshot)
render_edge "$APP_DIR/releases/$release" "$host"
write_env "$release" "$APP_DIR/.env"
tcompose up -d --remove-orphans
wait_healthy || die "unhealthy after switching to $host"
compare_foreign "$BEFORE"
