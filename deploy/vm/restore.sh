#!/usr/bin/env bash
# restore.sh prod|staging <dump> [--apply]
# Without --apply (default): restores the dump into a throwaway, network-less container and prints its tables and row
#   counts. This is the routine restore test; production data is not touched.
# With --apply: backs up the live database, stops the gateway, restores the dump over the live database in one
#   transaction, restarts the gateway (also on failure).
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
docker rm -fv "$check" >/dev/null 2>&1 || true
trap 'docker rm -fv "$check" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$check" --label app=translateapp --pull never --network none \
  --memory 192m --memory-swap 192m --cpus 0.5 --pids-limit 128 --oom-score-adj 500 \
  --user 999:999 --cap-drop ALL --security-opt no-new-privileges \
  --tmpfs /var/lib/postgresql/data:uid=999,gid=999 --tmpfs /var/run/postgresql:uid=999,gid=999 \
  -e POSTGRES_PASSWORD=restore-check-only -e POSTGRES_USER=translateapp -e POSTGRES_DB=translateapp \
  "$image" >/dev/null
# TCP readiness: the entrypoint's temporary init server listens only on the socket.
for _ in $(seq 1 45); do docker exec "$check" pg_isready -h 127.0.0.1 -U translateapp >/dev/null 2>&1 && break; sleep 2; done
# --no-privileges: the throwaway server has no gw_rw role for the dump's GRANTs (the --apply path keeps them).
docker exec -i "$check" pg_restore -h 127.0.0.1 -U translateapp -d translateapp --no-owner --no-privileges \
  --exit-on-error <"$dump"
docker exec "$check" psql -h 127.0.0.1 -U translateapp -d translateapp -At -c \
  "select relname || ' ' || n_live_tup from pg_stat_user_tables order by relname"
log "restore check passed for $dump"

if [ "${3:-}" = --apply ]; then
  "$(dirname "$0")/backup.sh" "$ENVIRONMENT" --no-lock
  trap 'tcompose start gateway >/dev/null 2>&1 || true; docker rm -fv "$check" >/dev/null 2>&1 || true' EXIT
  tcompose stop gateway
  docker exec -i "${PROJECT}-postgres" pg_restore -U translateapp -d translateapp \
    --clean --if-exists --no-owner --single-transaction --exit-on-error <"$dump"
  tcompose start gateway
  tcompose restart edge # the edge resolves the gateway address per request, this only clears idle upstreams
  wait_healthy || die "gateway unhealthy after restore"
  log "restored $dump into ${PROJECT}-postgres"
fi
