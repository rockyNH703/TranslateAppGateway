#!/usr/bin/env bash
# deploy.sh prod|staging <release>  (runs ON the VM as root; push.sh uploads the release and calls it)
# Builds the gateway image, backs up the database, switches the active release in /opt/<project>/.env, applies the
# database migrations (as the owner, before the new gateway starts), verifies health and rolls back automatically on
# failure. Touches only TranslateApp resources.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
RELEASE=${2:-}
guard_release "$RELEASE"
REL_DIR=$APP_DIR/releases/$RELEASE
guard_path "$REL_DIR"
readonly BUILD_HEADROOM_BYTES=700000000 # an image build may use this much before the floor is re-checked

take_lock
check_backup_window
check_disk
check_memory
check_edge_port
for d in gateway web kit; do [ -d "$REL_DIR/$d" ] || die "release is missing $d/ (upload with push.sh)"; done
[ -f "$ETC_DIR/deploy.conf" ] || die "missing $ETC_DIR/deploy.conf (PUBLIC_HOST=...)"
public_host=$(sed -n 's/^PUBLIC_HOST=//p' "$ETC_DIR/deploy.conf")
[[ "$public_host" =~ ^[a-z0-9.-]+$ ]] || die "PUBLIC_HOST in $ETC_DIR/deploy.conf must be exactly one valid hostname"
[ -d "$ETC_DIR/secrets" ] || die "missing $ETC_DIR/secrets (run secrets-init.sh)"
ensure_gw_secrets
ensure_auth_secrets
# database_url (owner login) stays: older releases, and so rollbacks, still connect with it.
for s in ollalink_api_key gateway_token_secret database_url db_password gw_db_password gateway_database_url \
  better_auth_secret auth_db_password auth_database_url ollastack_mail_token google_client_secret apple_private_key; do
  [ -s "$ETC_DIR/secrets/$s" ] || die "missing secret $ETC_DIR/secrets/$s (see secrets-init.sh)"
done
BEFORE=$(foreign_snapshot)

render_edge "$REL_DIR" "$public_host"

# Gateway and account-service images, built here (D-020 #2), at low priority so the other applications keep the CPU.
[ -f "$REL_DIR/gateway/auth/Dockerfile" ] || die "release is missing gateway/auth (the account service)"
for build in "translateapp-gateway:$RELEASE $REL_DIR/gateway" "translateapp-auth:$RELEASE $REL_DIR/gateway/auth"; do
  read -r image context <<<"$build"
  docker image inspect "$image" >/dev/null 2>&1 && continue
  check_disk "$BUILD_HEADROOM_BYTES"
  check_backup_window
  if ! nice -n 15 docker build --label app=translateapp -t "$image" "$context"; then
    docker image rm "$image" >/dev/null 2>&1 || true
    die "image build failed: $image"
  fi
done
check_disk

PREVIOUS=""
[ -f "$APP_DIR/.env" ] && PREVIOUS=$(current_release)
if [ -n "$PREVIOUS" ]; then
  # The migrations change the database, so there is always a backup first (Postgres is started if it was stopped).
  { tcompose up -d postgres && wait_postgres; } || die "postgres of $PREVIOUS is not ready; release not switched"
  "$(dirname "$0")/backup.sh" "$ENVIRONMENT" --no-lock
fi
MIGRATED=

# Puts the previous release back (or clears a failed first release) and stops with an error.
fail_back() {
  log "release $RELEASE failed: $1"
  tcompose logs --tail 50 >&2 || true
  if [ -n "$PREVIOUS" ]; then
    cp "$APP_DIR/.env.previous" "$APP_DIR/.env"
    tcompose up -d --remove-orphans || true
    # An older gateway that kept running recreates its tables (in public, empty) only when it starts.
    [ -z "$MIGRATED" ] || tcompose restart gateway || true
    if wait_healthy; then log "rolled back to $PREVIOUS"; else log "ROLLBACK ALSO UNHEALTHY: run status.sh"; fi
  else
    tcompose stop || true
    rm -f "$APP_DIR/.env" # a failed first release must never become the next "previous"
  fi
  compare_foreign "$BEFORE"
  die "deploy of $RELEASE failed"
}

install -d -m 0755 "$APP_DIR/desktop" # the desktop update channel the edge serves (push-desktop.sh)
[ -f "$APP_DIR/.env" ] && cp "$APP_DIR/.env" "$APP_DIR/.env.previous"
write_env "$RELEASE" "$APP_DIR/.env"
check_backup_window
log "starting release $RELEASE (previous: ${PREVIOUS:-none})"
# Schema first, as the owner: the new gateway runs no DDL and refuses an older schema.
{ tcompose up -d postgres && wait_postgres; } || fail_back "postgres not ready"
MIGRATED=1 # set first: a failure after the schema moved must still restart the old gateway (it recreates its tables)
migrate_db "$REL_DIR" || fail_back "database migration failed"
tcompose up -d --remove-orphans || fail_back "compose up failed"
wait_healthy || fail_back "not healthy"
# Real-database check inside the new gateway: shared budget windows, events, purge, and that it runs as gw_rw without DDL.
docker exec "${PROJECT}-gateway" node src/selfcheck.ts || fail_back "gateway selfcheck failed"
# The account service: ready (database reachable), runs as auth_rw without DDL, schema matches this release.
for _ in $(seq 1 30); do docker exec "${PROJECT}-auth" wget -qO /dev/null http://127.0.0.1:3000/readyz && break; sleep 2; done
docker exec "${PROJECT}-auth" wget -qO /dev/null http://127.0.0.1:3000/readyz || fail_back "auth service not ready"
docker exec "${PROJECT}-auth" node src/selfcheck.ts || fail_back "auth selfcheck failed"

# Keep the active release and the two before it; remove older release dirs and their images only.
mapfile -t old < <(ls -1t "$APP_DIR/releases" | tail -n +4)
for r in "${old[@]}"; do
  [[ "$r" =~ ^r[0-9]{8}T[0-9]{6}Z(-[0-9a-f]{7,12}){3}$ ]] || continue # never touch anything unexpected
  if [ "$r" = "$RELEASE" ] || [ "$r" = "$PREVIOUS" ]; then continue; fi
  rm -rf -- "${APP_DIR:?}/releases/$r"
  docker image rm "translateapp-gateway:$r" "translateapp-auth:$r" >/dev/null 2>&1 || true
done

# Stable path for the systemd timers (backup, healthcheck): the scripts of the live release.
install -d -m 0755 "$APP_DIR/bin"
install -m 0755 "$REL_DIR"/kit/*.sh "$APP_DIR/bin/"

compare_foreign "$BEFORE"
check_disk
log "release $RELEASE is live in $ENVIRONMENT"
