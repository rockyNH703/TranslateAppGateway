#!/usr/bin/env bash
# deploy.sh prod|staging <release>  (runs ON the VM as root; push.sh uploads the release and calls it)
# Builds the gateway image, backs up the database, switches the active release in /opt/<project>/.env, verifies
# health and rolls back automatically on failure. Touches only TranslateApp resources.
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
for s in ollalink_api_key gateway_token_secret database_url db_password; do
  [ -s "$ETC_DIR/secrets/$s" ] || die "missing secret $ETC_DIR/secrets/$s (see secrets-init.sh)"
done
BEFORE=$(foreign_snapshot)

# Edge config for this release.
sed "s/__PUBLIC_HOST__/$public_host/g" "$REL_DIR/kit/edge.conf.template" |
  { if [ "$ENVIRONMENT" = staging ]; then grep -v '# prod-only'; else cat; fi; } >"$REL_DIR/edge.conf"
chmod 0644 "$REL_DIR/edge.conf"

# Gateway image, built here (D-020 #2), at low priority so the other applications keep the CPU.
image=translateapp-gateway:$RELEASE
if ! docker image inspect "$image" >/dev/null 2>&1; then
  check_disk "$BUILD_HEADROOM_BYTES"
  check_backup_window
  if ! nice -n 15 docker build --label app=translateapp -t "$image" "$REL_DIR/gateway"; then
    docker image rm "$image" >/dev/null 2>&1 || true
    die "image build failed"
  fi
fi
check_disk

PREVIOUS=""
[ -f "$APP_DIR/.env" ] && PREVIOUS=$(current_release)
if [ -n "$PREVIOUS" ] && docker ps --format '{{.Names}}' | grep -qx "${PROJECT}-postgres"; then
  "$(dirname "$0")/backup.sh" "$ENVIRONMENT" --no-lock
fi

# Puts the previous release back (or clears a failed first release) and stops with an error.
fail_back() {
  log "release $RELEASE failed: $1"
  tcompose logs --tail 50 >&2 || true
  if [ -n "$PREVIOUS" ]; then
    cp "$APP_DIR/.env.previous" "$APP_DIR/.env"
    tcompose up -d --remove-orphans || true
    if wait_healthy; then log "rolled back to $PREVIOUS"; else log "ROLLBACK ALSO UNHEALTHY: run status.sh"; fi
  else
    tcompose stop || true
    rm -f "$APP_DIR/.env" # a failed first release must never become the next "previous"
  fi
  compare_foreign "$BEFORE"
  die "deploy of $RELEASE failed"
}

[ -f "$APP_DIR/.env" ] && cp "$APP_DIR/.env" "$APP_DIR/.env.previous"
write_env "$RELEASE" "$APP_DIR/.env"
check_backup_window
log "starting release $RELEASE (previous: ${PREVIOUS:-none})"
tcompose up -d --remove-orphans || fail_back "compose up failed"
wait_healthy || fail_back "not healthy"
# Real-database check inside the new gateway (migration, upsert read-back, events, purge).
docker exec "${PROJECT}-gateway" node src/selfcheck.ts || fail_back "gateway selfcheck failed"

# Keep the active release and the two before it; remove older release dirs and their images only.
mapfile -t old < <(ls -1t "$APP_DIR/releases" | tail -n +4)
for r in "${old[@]}"; do
  [[ "$r" =~ ^r[0-9]{8}T[0-9]{6}Z(-[0-9a-f]{7,12}){3}$ ]] || continue # never touch anything unexpected
  if [ "$r" = "$RELEASE" ] || [ "$r" = "$PREVIOUS" ]; then continue; fi
  rm -rf -- "${APP_DIR:?}/releases/$r"
  docker image rm "translateapp-gateway:$r" >/dev/null 2>&1 || true
done

# Stable path for the systemd timers (backup, healthcheck): the scripts of the live release.
install -d -m 0755 "$APP_DIR/bin"
install -m 0755 "$REL_DIR"/kit/*.sh "$APP_DIR/bin/"

compare_foreign "$BEFORE"
check_disk
log "release $RELEASE is live in $ENVIRONMENT"
