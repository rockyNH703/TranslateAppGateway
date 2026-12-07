#!/usr/bin/env bash
# backup.sh prod|staging [--no-lock]   Dumps the TranslateApp database to /var/backups/<project>, verifies the dump is
# readable, keeps 7 days. Run nightly by translateapp-backup.timer and before every deploy.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
[ "${2:-}" = --no-lock ] || take_lock
check_disk

container=${PROJECT}-postgres
docker ps --format '{{.Names}}' | grep -qx "$container" || die "$container is not running"
install -d -m 0700 "$BACKUP_DIR"
file=$BACKUP_DIR/$PROJECT-$(date -u +%Y%m%dT%H%M%SZ).dump
umask 077
docker exec "$container" pg_dump -U translateapp -d translateapp --format=custom >"$file.part"
# A dump that pg_restore cannot list is not a backup.
docker exec -i "$container" pg_restore --list <"$file.part" >/dev/null || { rm -f "$file.part"; die "dump unreadable"; }
mv "$file.part" "$file"
find "$BACKUP_DIR" -maxdepth 1 -name "$PROJECT-*.dump" -mtime +7 -delete
log "backup $file ($(stat -c %s "$file") bytes)"
