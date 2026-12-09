#!/usr/bin/env bash
# drill.sh staging <release-A> <release-B>   Owner-approved failure drills, STAGING ONLY (refuses prod).
# Both releases must already be uploaded (push.sh staging, twice). Prints PASS/FAIL per drill; exits non-zero on any FAIL.
# Precondition for (c): /etc/translateapp-staging/gateway.env sets TRANSLATE_CHARS_PER_HOUR=40 (about 3 real calls).
# The drill reports each check with `[ cond ]; result $? "name"`: $? of a test is exactly what is meant.
# shellcheck disable=SC2319
set -euo pipefail
. "$(dirname "$0")/lib.sh"
[ "${1:-}" = staging ] || die "drill.sh runs only against staging"
init_env staging
A=${2:-}; B=${3:-}
guard_release "$A"; guard_release "$B"
here=$(dirname "$0")
fails=0
result() { if [ "$1" = 0 ]; then echo "PASS $2"; else echo "FAIL $2"; fails=$((fails + 1)); fi; }
host=$(sed -n 's/^PUBLIC_HOST=//p' "$ETC_DIR/deploy.conf")
edge() { curl -s -o /dev/null -w '%{http_code}' -m 15 -H "Host: $host" "$@"; }
token() {
  curl -s -m 10 -H "Host: $host" -H 'Content-Type: application/json' \
    -d '{"client_id":"00000000-0000-4000-8000-000000000001","platform":"web"}' \
    "http://127.0.0.1:$EDGE_PORT/v1/session" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p'
}
translate() { # prints the HTTP status of one translation through the edge
  edge -H "Authorization: Bearer $1" -H 'Content-Type: application/json' -d '{"text":"Good morning","target":"es"}' \
    "http://127.0.0.1:$EDGE_PORT/v1/translate"
}
BEFORE=$(foreign_snapshot)

# Release A (the one in production), then B on top of it: the forward migration runs on A's data, and the checks
# below run against B. Each release is deployed with its own kit (as push.sh does); deploy.sh takes the lock itself.
bash "$APP_DIR/releases/$A/kit/deploy.sh" staging "$A"
bash "$APP_DIR/releases/$B/kit/deploy.sh" staging "$B"
[ "$(current_release)" = "$B" ] || die "release B is not live after its deploy"

# Budgets persist across restarts (that is drill (c)), so a drill run within the hour of an earlier one would start
# with an exhausted budget. Start from a clean window: STAGING data only (this script refuses prod).
docker stop "$PROJECT-gateway" >/dev/null
docker exec "$PROJECT-postgres" psql -U translateapp -d translateapp -qc "DELETE FROM gw.budget_windows" >/dev/null
docker start "$PROJECT-gateway" >/dev/null
wait_healthy || die "staging gateway did not come back after the budget reset"

set +e # from here on a failed check is reported, not fatal

# (a) real-database selfcheck, then least privilege seen from the database side
docker exec "$PROJECT-gateway" node src/selfcheck.ts >/dev/null; result $? "a selfcheck"
# As gw_rw over the container's local socket (the image trusts local connections, so no password is handled here).
for schema in gw public; do
  out=$(docker exec "$PROJECT-postgres" psql -X -q -v ON_ERROR_STOP=1 -U gw_rw -d translateapp \
    -c 'BEGIN' -c "CREATE TABLE $schema.drill_probe (x int)" -c 'ROLLBACK' 2>&1)
  grep -q 'permission denied' <<<"$out"; result $? "a gw_rw cannot create tables in $schema"
done
edge "http://127.0.0.1:$EDGE_PORT/readyz" >/dev/null # readiness pings the DB, so the gateway holds a connection now
users=$(docker exec "$PROJECT-postgres" psql -X -U translateapp -d translateapp -At -c \
  "SELECT DISTINCT usename FROM pg_stat_activity WHERE application_name = 'translateapp-gateway'")
[ "$users" = gw_rw ]; result $? "a gateway connects only as gw_rw (${users:-no connection})"

# (b) database down: API still serves, readiness says so, recovers
docker stop "$PROJECT-postgres" >/dev/null
t=$(token); [ "$(translate "$t")" = 200 ]; result $? "b translate 200 while the DB is down"
[ "$(edge "http://127.0.0.1:$EDGE_PORT/readyz")" = 503 ]; result $? "b readyz 503 while the DB is down"
docker start "$PROJECT-postgres" >/dev/null
ok=1; for _ in $(seq 1 20); do [ "$(edge "http://127.0.0.1:$EDGE_PORT/readyz")" = 200 ] && { ok=0; break; }; sleep 2; done
result $ok "b readyz 200 within 40 s after the DB returns"

# (c) spend survives a gateway restart: exhaust the small hourly budget, restart, expect it still exhausted
# Only the hourly budget answers 503; a 429 would be a per-minute limit, which is not persisted and proves nothing.
t=$(token); code=200; for _ in $(seq 1 10); do code=$(translate "$t"); [ "$code" = 200 ] || break; done
[ "$code" = 503 ]; result $? "c hourly budget exhausted before restart ($code)"
sleep 6 # one flush interval
docker restart "$PROJECT-gateway" >/dev/null; wait_healthy
t=$(token); code=$(translate "$t"); [ "$code" = 503 ]; result $? "c budget still exhausted after restart ($code)"

# (d) edge limits
head -c 71680 /dev/zero | tr '\0' 'a' >/tmp/translateapp-drill-body
[ "$(edge -H 'Content-Type: application/json' --data-binary @/tmp/translateapp-drill-body "http://127.0.0.1:$EDGE_PORT/v1/translate")" = 413 ]; result $? "d 70 KB body -> 413"
rm -f /tmp/translateapp-drill-body
[ "$(curl -s -o /dev/null -w '%{http_code}' -m 5 -H 'Host: evil.example' "http://127.0.0.1:$EDGE_PORT/")" = 000 ]; result $? "d unknown Host -> connection closed"
[ "$(edge -H 'CF-Connecting-IP: 203.0.113.7' "http://127.0.0.1:$EDGE_PORT/v1/session" -X POST -H 'Content-Type: application/json' -d '{"client_id":"00000000-0000-4000-8000-000000000002","platform":"web"}')" = 201 ]
result $? "d /v1 with a CF header works"

# (e) backup and restore check
bash "$here/backup.sh" staging >/dev/null; result $? "e backup"
latest=$(ls -1t "$BACKUP_DIR"/*.dump | head -1)
bash "$here/restore.sh" staging "$latest" >/dev/null; result $? "e restore check"

# (f) rollback to A (its own compose file and owner login, on the migrated database), then forward to B
bash "$here/rollback.sh" staging >/dev/null; [ "$(current_release)" = "$A" ]; result $? "f rollback to A"
[ "$(edge "http://127.0.0.1:$EDGE_PORT/readyz")" = 200 ]; result $? "f A is ready on the migrated database"
t=$(token); [ "$(translate "$t")" = 200 ]; result $? "f A translates after the rollback"
bash "$APP_DIR/releases/$B/kit/deploy.sh" staging "$B" >/dev/null; [ "$(current_release)" = "$B" ]; result $? "f forward to B"

# (g) the other applications never changed
( compare_foreign "$BEFORE" ) >/dev/null; result $? "g NetSec AI / PadhAI / ncert unchanged"
echo "drill: $fails failure(s)"
exit $((fails > 0))
