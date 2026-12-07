#!/usr/bin/env bash
# preflight.sh prod|staging   Read-only readiness check on the VM. Changes nothing; exits non-zero on any blocker.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
fail=0
check() { if "$@" >/dev/null 2>&1; then echo "ok   $*"; else echo "FAIL $*"; fail=1; fi; }
if (check_disk); then echo "ok   disk >= $DISK_FLOOR_BYTES bytes free"; else fail=1; fi
if (check_memory); then echo "ok   memory available"; else fail=1; fi
if (check_edge_port); then echo "ok   port $EDGE_PORT free or ours"; else fail=1; fi
check docker info --format '{{.ServerVersion}}'
check docker image inspect pgvector/pgvector@sha256:ccc6e83d6e35e931dc7c5def2022729d5a6c370318d099181995567ff1fb4d6b
# compose.yaml assumes the classic data layout of this image (VOLUME /var/lib/postgresql/data).
check sh -c "docker image inspect -f '{{json .Config.Volumes}}' pgvector/pgvector@sha256:ccc6e83d6e35e931dc7c5def2022729d5a6c370318d099181995567ff1fb4d6b | grep -q '/var/lib/postgresql/data'"
check test -f "$ETC_DIR/deploy.conf"
for s in ollalink_api_key gateway_token_secret database_url db_password; do check test -s "$ETC_DIR/secrets/$s"; done
for s in ollalink_api_key gateway_token_secret database_url; do
  check test "$(stat -c '%u %a' "$ETC_DIR/secrets/$s" 2>/dev/null)" = "1000 400"
done
check test "$(stat -c '%u %a' "$ETC_DIR/secrets/db_password" 2>/dev/null)" = "999 400"
echo "--- other applications (must stay as they are)"
foreign_snapshot
exit $fail
