#!/usr/bin/env bash
# restore.sh prod|staging <dump> [--apply]
# Without --apply (default): restores the dump into a throwaway, network-less container and prints its tables and row
#   counts. This is the routine restore test; production data is not touched.
# With --apply: backs up the live database, stops the gateway, restores the dump over the live database, restarts.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
dump=${2:-}
guard_path "$dump"
[ -s "$dump" ] || die "no dump at '$dump'"
take_lock
check_disk

image=$(docker inspect -f '{{.Config.Image}}' "${PROJECT}-postgres") || die "${PROJECT}-postgres not found"
check=${PROJECT}-restore-check
guard_name "$check"
docker rm -f "$check" >/dev/null 2>&1 || true
docker run -d --name "$check" --label app=translateapp --network none --memory 192m --memory-swap 192m \
  --oom-score-adj 500 -e POSTGRES_PASSWORD=restore-check-only -e POSTGRES_USER=translateapp \
  -e POSTGRES_DB=translateapp "$image" >/dev/null
trap 'docker rm -f "$check" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 30); do docker exec "$check" pg_isready -U translateapp >/dev/null 2>&1 && break; sleep 2; done
docker exec -i "$check" pg_restore -U translateapp -d translateapp --no-owner <"$dump"
docker exec "$check" psql -U translateapp -d translateapp -At -c \
  "select relname || ' ' || n_live_tup from pg_stat_user_tables order by relname"
log "restore check passed for $dump"

if [ "${3:-}" = --apply ]; then
  "$(dirname "$0")/backup.sh" "$ENVIRONMENT" --no-lock
  tcompose stop gateway
  docker exec -i "${PROJECT}-postgres" pg_restore -U translateapp -d translateapp --clean --if-exists --no-owner <"$dump"
  tcompose start gateway
  wait_healthy || die "gateway unhealthy after restore"
  log "restored $dump into ${PROJECT}-postgres"
fi
