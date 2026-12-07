#!/usr/bin/env bash
# status.sh prod|staging   Read-only: TranslateApp containers, health, release, resources. Shows nothing else.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
echo "release: $(current_release 2>/dev/null || echo none)"
docker ps -a --filter "label=app=translateapp" --filter "name=^${PROJECT}-" \
  --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
docker stats --no-stream --format '{{.Name}} cpu={{.CPUPerc}} mem={{.MemUsage}}' \
  "${PROJECT}-edge" "${PROJECT}-gateway" "${PROJECT}-postgres" 2>/dev/null || true
host=$(sed -n 's/^PUBLIC_HOST=//p' "$APP_DIR/.env" 2>/dev/null || true)
for p in healthz readyz; do
  printf '%s: ' "$p"
  curl -s -o /dev/null -w '%{http_code}\n' -m 3 -H "Host: $host" "http://127.0.0.1:$EDGE_PORT/$p" || echo down
done
echo "disk free bytes: $(df -B1 --output=avail / | tail -1 | tr -d ' ') (floor $DISK_FLOOR_BYTES)"
echo "memory available kB: $(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)"
ls -1t "$BACKUP_DIR" 2>/dev/null | head -3 | sed 's/^/backup: /'
