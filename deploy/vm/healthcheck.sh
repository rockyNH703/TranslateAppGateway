#!/usr/bin/env bash
# healthcheck.sh prod|staging   Run every minute by translateapp-healthcheck.timer. Logs to the journal; posts to
# ALERT_WEBHOOK_URL (from /etc/<project>/alert.env, optional) when something is wrong. Never restarts anything else.
set -uo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
set +e # lib.sh enables -e; a failing probe must reach the alert, not end the script silently
# shellcheck disable=SC1091
[ -f "$ETC_DIR/alert.env" ] && . "$ETC_DIR/alert.env"
problems=()
host=$(sed -n 's/^PUBLIC_HOST=//p' "$APP_DIR/.env" 2>/dev/null)
for p in healthz readyz; do
  code=$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H "Host: $host" "http://127.0.0.1:$EDGE_PORT/$p")
  [ "$code" = 200 ] || problems+=("$p=$code")
done
for c in edge gateway postgres; do
  state=$(docker inspect -f '{{.State.Status}}/{{if .State.Health}}{{.State.Health.Status}}{{end}}' \
    "${PROJECT}-$c" 2>/dev/null || echo missing)
  case "$state" in running/healthy | running/) ;; *) problems+=("$c=$state") ;; esac
done
avail=$(df -B1 --output=avail / | tail -1 | tr -d ' ')
((avail >= DISK_FLOOR_BYTES)) || problems+=("disk_free=$avail")
if ((${#problems[@]})); then
  msg="TranslateApp $ENVIRONMENT unhealthy: ${problems[*]}"
  logger -t translateapp -p user.err "$msg"
  if [ -n "${ALERT_WEBHOOK_URL:-}" ]; then
    curl -s -m 10 -H 'Content-Type: application/json' -d "{\"text\":\"$msg\"}" "$ALERT_WEBHOOK_URL" >/dev/null
  fi
  exit 1
fi
