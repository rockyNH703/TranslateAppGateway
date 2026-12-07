#!/usr/bin/env bash
# rollback.sh prod|staging   Switches back to the previous known-good release (/opt/<project>/.env.previous).
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
take_lock
[ -f "$APP_DIR/.env.previous" ] || die "no previous release recorded"
previous=$(sed -n 's/^RELEASE=//p' "$APP_DIR/.env.previous")
guard_release "$previous"
[ -d "$APP_DIR/releases/$previous" ] || die "previous release $previous was removed"
docker image inspect "translateapp-gateway:$previous" >/dev/null 2>&1 || die "image for $previous is gone"
BEFORE=$(foreign_snapshot)
cp "$APP_DIR/.env" "$APP_DIR/.env.rolledback"
cp "$APP_DIR/.env.previous" "$APP_DIR/.env"
tcompose up -d --remove-orphans
wait_healthy || die "previous release $previous is not healthy either"
compare_foreign "$BEFORE"
log "rolled back to $previous"
