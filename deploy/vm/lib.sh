#!/usr/bin/env bash
# Shared guards for every TranslateApp VM script. Source it, then call `init_env prod|staging`.
# These scripts may only ever touch TranslateApp resources; everything else on the VM belongs to NetSec AI or PadhAI.
set -euo pipefail

readonly DISK_FLOOR_BYTES=5500000000 # NetSec refuses uploads below 5e9 bytes free; keep a 0.5e9 margin (D-020 #1)
readonly MIN_MEM_AVAILABLE_KB=614400 # 600 MB
readonly LOCK_FILE=/opt/translateapp/.deploy.lock # one TranslateApp operation at a time, both environments
readonly FORBIDDEN_PORTS="22 53 3000 4100 4200 4300 4400 5432 55432 20241 20242"
readonly FOREIGN_CONTAINERS="compose-postgres-1 netsecai-postgres-postgres-1"
readonly FOREIGN_UNITS="aichat-api aichat-web ncert-kb-api netsecai-api netsecai-web cloudflared netsecai-cloudflared"

die() { echo "translateapp: $*" >&2; exit 1; }
log() { echo "translateapp: $*"; }

# init_env prod|staging -> PROJECT, EDGE_PORT, APP_DIR, ETC_DIR, BACKUP_DIR
init_env() {
  case "${1:-}" in
    prod) PROJECT=translateapp; EDGE_PORT=4800 ;;
    staging) PROJECT=translateapp-staging; EDGE_PORT=4801 ;;
    *) die "first argument must be 'prod' or 'staging' (got '${1:-}')" ;;
  esac
  ENVIRONMENT=$1
  APP_DIR=/opt/$PROJECT
  ETC_DIR=/etc/$PROJECT
  BACKUP_DIR=/var/backups/$PROJECT
  guard_name "$PROJECT"
  for p in "$APP_DIR" "$ETC_DIR" "$BACKUP_DIR"; do guard_path "$p"; done
  for p in $FORBIDDEN_PORTS; do [ "$EDGE_PORT" != "$p" ] || die "port $EDGE_PORT belongs to another application"; done
}

# Names we create or remove must be TranslateApp's: translateapp or translateapp-staging, optionally -suffix.
guard_name() {
  [[ "$1" =~ ^translateapp(-staging)?(-[a-z0-9][a-z0-9_-]*)?$ ]] || die "refusing non-TranslateApp name '$1'"
}

guard_path() {
  local path=$1
  [[ "$path" != *..* ]] || die "refusing path with '..': $path"
  case "$path" in
    /opt/translateapp | /opt/translateapp/* | /opt/translateapp-staging | /opt/translateapp-staging/* | \
      /etc/translateapp | /etc/translateapp/* | /etc/translateapp-staging | /etc/translateapp-staging/* | \
      /var/backups/translateapp | /var/backups/translateapp/* | \
      /var/backups/translateapp-staging | /var/backups/translateapp-staging/*) ;;
    *) die "refusing path outside TranslateApp: $path" ;;
  esac
}

# A release id: r<UTC timestamp>-<gateway sha>-<web sha>-<kit sha>, nothing else.
guard_release() {
  [[ "$1" =~ ^r[0-9]{8}T[0-9]{6}Z(-[0-9a-f]{7,12}){3}$ ]] || die "invalid release id '$1'"
}

take_lock() { # take_lock [wait seconds]
  mkdir -p /opt/translateapp
  exec 9>"$LOCK_FILE"
  flock -w "${1:-0}" 9 || die "another TranslateApp operation holds $LOCK_FILE"
}

check_disk() { # check_disk [extra bytes needed on top of the floor]
  local avail need=$((DISK_FLOOR_BYTES + ${1:-0}))
  # Docker's data must live on / for this check to cover images and volumes.
  # Same filesystem device as / (a bind mount of / counts; a separate disk would need its own floor).
  [ "$(df --output=source "$(docker info -f '{{.DockerRootDir}}' 2>/dev/null || echo /)" | tail -1)" = "$(df --output=source / | tail -1)" ] ||
    die "Docker root is not on the / filesystem; the disk guard would not cover it"
  avail=$(df -B1 --output=avail / | tail -1 | tr -d ' ')
  ((avail >= need)) || die "only $avail bytes free on /, need >= $need (NetSec needs 5e9)"
}

check_memory() {
  local avail
  avail=$(awk '/^MemAvailable:/ {print $2}' /proc/meminfo)
  ((avail >= MIN_MEM_AVAILABLE_KB)) || die "only ${avail} kB memory available, need >= $MIN_MEM_AVAILABLE_KB kB"
}

# Deploys stay out of the aichat nightly backup window (timer at 03:15 UTC).
check_backup_window() {
  local hm
  hm=$(date -u +%H%M)
  if ((10#$hm >= 300 && 10#$hm < 345)); then die "inside the aichat backup window (03:00-03:45 UTC); try later"; fi
}

# The edge port must be free, or already ours.
check_edge_port() {
  local holder
  holder=$(ss -ltnH "sport = :$EDGE_PORT" | head -1)
  [ -z "$holder" ] && return 0
  docker ps --filter "name=^${PROJECT}-edge$" --format '{{.Names}}' | grep -qx "${PROJECT}-edge" ||
    die "port $EDGE_PORT is held by something that is not ${PROJECT}-edge"
}

# State of the other applications, compared before/after any change (D-020 #8). Read-only.
foreign_snapshot() {
  local c u
  for c in $FOREIGN_CONTAINERS; do
    echo "container $c $(docker inspect -f '{{.State.Status}} {{.State.StartedAt}}' "$c" 2>/dev/null || echo absent)"
  done
  for u in $FOREIGN_UNITS; do
    echo "unit $u $(systemctl show -p ActiveState,NRestarts,ActiveEnterTimestamp --value "$u.service" | tr '\n' ' ')"
  done
  # Only the other applications' ports: transient listeners (ssh forwards) must not abort a healthy deploy.
  local p
  for p in $FORBIDDEN_PORTS; do ss -ltnH "sport = :$p" | awk -v p="$p" '{print "listen", p, $4}'; done | sort
}

compare_foreign() {
  local before=$1 after
  after=$(foreign_snapshot)
  if [ "$before" != "$after" ]; then
    diff <(echo "$before") <(echo "$after") >&2 || true
    die "ALERT: another application's state changed during this operation (TranslateApp state is as reported above); investigate now"
  fi
  log "other applications unchanged"
}

# Compose for this environment only, always with an explicit project name and env file.
tcompose() {
  local release
  release=$(current_release)
  docker compose --project-name "$PROJECT" --env-file "$APP_DIR/.env" \
    -f "$APP_DIR/releases/$release/kit/compose.yaml" "$@"
}

current_release() {
  [ -f "$APP_DIR/.env" ] || die "no active release in $APP_DIR/.env"
  sed -n 's/^RELEASE=//p' "$APP_DIR/.env"
}

# legacy_hosts: earlier public names still served while users move to PUBLIC_HOST (deploy.conf LEGACY_HOSTS=, space
# separated; may be empty). Their pages redirect to PUBLIC_HOST; their API, assets and live speech keep working.
legacy_hosts() {
  local hosts h
  hosts=$(sed -n 's/^LEGACY_HOSTS=//p' "$ETC_DIR/deploy.conf" 2>/dev/null || true)
  for h in $hosts; do [[ "$h" =~ ^[a-z0-9.-]+$ ]] || die "invalid hostname '$h' in LEGACY_HOSTS"; done
  echo $hosts
}

write_env() { # write_env <release> <file>
  local public_host legacy_origins="" h
  public_host=$(sed -n 's/^PUBLIC_HOST=//p' "$ETC_DIR/deploy.conf")
  [[ "$public_host" =~ ^[a-z0-9.-]+$ ]] || die "PUBLIC_HOST in $ETC_DIR/deploy.conf is missing or invalid"
  for h in $(legacy_hosts); do legacy_origins="$legacy_origins,https://$h"; done
  # Accounts (P2). PUBLIC_ORIGIN is the one origin cookies and tokens belong to (staging may set e.g.
  # http://localhost:4801 for an SSH-forwarded browser test). Account emails go through the owner's OllaStack mail
  # service from mailbox OLLASTACK_MAILBOX_ID; staging defaults to captured email (EMAIL_MODE=capture).
  local origin email_mode mailbox_id
  origin=$(conf_value PUBLIC_ORIGIN "https://$public_host")
  if [ "$ENVIRONMENT" = staging ]; then
    email_mode=$(conf_value EMAIL_MODE capture)
  else
    email_mode=$(conf_value EMAIL_MODE ollastack)
    [ "$origin" = "https://$public_host" ] || die "prod PUBLIC_ORIGIN must be https://$public_host"
    [ "$email_mode" = ollastack ] || die "prod EMAIL_MODE must be ollastack"
  fi
  mailbox_id=$(conf_value OLLASTACK_MAILBOX_ID)
  [ "$email_mode" != ollastack ] || [[ "$mailbox_id" =~ ^[A-Za-z0-9_-]{1,64}$ ]] ||
    die "OLLASTACK_MAILBOX_ID missing or invalid in $ETC_DIR/deploy.conf (the OllaStack mailbox that sends account email)"
  umask 077
  cat >"$2" <<EOF
COMPOSE_PROJECT_NAME=$PROJECT
RELEASE=$1
EDGE_PORT=$EDGE_PORT
PUBLIC_HOST=$public_host
LEGACY_ORIGINS=$legacy_origins
APP_DIR=$APP_DIR
ETC_DIR=$ETC_DIR
AUTH_ENVIRONMENT=$ENVIRONMENT
PUBLIC_ORIGIN=$origin
EMAIL_MODE=$email_mode
OLLASTACK_MAILBOX_ID=$mailbox_id
GOOGLE_CLIENT_IDS=$(conf_value GOOGLE_CLIENT_IDS)
APPLE_SERVICES_ID=$(conf_value APPLE_SERVICES_ID)
APPLE_TEAM_ID=$(conf_value APPLE_TEAM_ID)
APPLE_KEY_ID=$(conf_value APPLE_KEY_ID)
APPLE_APP_BUNDLE_IDS=$(conf_value APPLE_APP_BUNDLE_IDS)
EOF
}

# ios_app_id: the iOS app's id for apple-app-site-association (deploy.conf IOS_APP_ID=<Team ID>.<bundle id>, e.g.
# ABCDE12345.com.verba.translator; public, not a secret). Empty: the edge serves no association file (404).
ios_app_id() {
  local id
  id=$(sed -n 's/^IOS_APP_ID=//p' "$ETC_DIR/deploy.conf" 2>/dev/null | tail -n 1 || true)
  [ -z "$id" ] || [[ "$id" =~ ^[A-Z0-9]{10}\.[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]] ||
    die "invalid IOS_APP_ID '$id' in $ETC_DIR/deploy.conf (the Apple Team ID, a dot, the bundle id)"
  printf '%s' "$id"
}

# render_edge <release dir> <hostname>: writes the release's edge config for that public hostname.
render_edge() {
  [[ "$2" =~ ^[a-z0-9.-]+$ ]] || die "invalid hostname '$2'"
  local legacy ios
  legacy=$(legacy_hosts)
  ios=$(ios_app_id) || exit 1 # ios_app_id has said why
  sed -e "s/__PUBLIC_HOST__/$2/g" -e "s/__LEGACY_HOSTS__/$legacy/g" -e "s/__IOS_APP_ID__/$ios/g" "$1/kit/edge.conf.template" |
    { if [ -z "$ios" ]; then grep -v '# ios-aasa'; else cat; fi; } |
    { if [ "$ENVIRONMENT" = staging ]; then grep -v '# prod-only'; else cat; fi; } >"$1/edge.conf"
  chmod 0644 "$1/edge.conf"
}

# put_secret <name> <uid> <value>: creates one secret file (0400, owned by uid:uid); never overwrites. Values are never
# printed and never on a command line (printf is a builtin).
put_secret() {
  local f=$ETC_DIR/secrets/$1
  if [ -e "$f" ]; then log "$1 exists, kept"; return 0; fi
  printf '%s' "$3" | install -m 0400 -o "$2" -g "$2" /dev/stdin "$f"
  log "$1 created"
}

# role_db_password <secret name>: prints a runtime role's password; it must be openssl hex (so it is safe inside a SQL
# literal and a URL).
role_db_password() {
  local pw
  pw=$(cat "$ETC_DIR/secrets/$1") || return 1
  [[ "$pw" =~ ^[0-9a-f]{64}$ ]] || { echo "translateapp: $1 is not 64 hex characters" >&2; return 1; }
  printf '%s' "$pw"
}
gw_db_password() { role_db_password gw_db_password; }

# The account service's secrets (P2): cookie/JWT-key secret, its least-privilege login (role auth_rw, migrations/002),
# and the OllaStack mail token. The token comes from the owner's OllaStack account and is installed by the operator
# (deploy refuses without it); staging gets a placeholder unless a real token was installed first (capture needs none).
ensure_auth_secrets() {
  local pw
  put_secret better_auth_secret 1000 "$(openssl rand -base64 48 | tr -d '\n')"
  put_secret auth_db_password 0 "$(openssl rand -hex 32)"
  pw=$(role_db_password auth_db_password) || die "invalid $ETC_DIR/secrets/auth_db_password"
  put_secret auth_database_url 1000 "postgres://auth_rw:$pw@postgres:5432/translateapp"
  [ "$(cat "$ETC_DIR/secrets/auth_database_url")" = "postgres://auth_rw:$pw@postgres:5432/translateapp" ] ||
    die "$ETC_DIR/secrets/auth_database_url does not match auth_db_password"
  if [ "$ENVIRONMENT" = staging ]; then
    put_secret ollastack_mail_token 1000 "unused-in-capture-mode"
  fi
  # Social sign-in stays off until the operator replaces these with the owner's credentials (and sets the ids).
  put_secret google_client_secret 1000 "unset"
  put_secret apple_private_key 1000 "unset"
}

# conf_value <KEY> [default]: one value from deploy.conf; only plain characters, so it is safe in the compose .env.
conf_value() {
  local v
  v=$(sed -n "s/^$1=//p" "$ETC_DIR/deploy.conf" | tail -n 1)
  v=${v:-${2:-}}
  [[ "$v" =~ ^[A-Za-z0-9._:/@\<\>\ +,-]*$ ]] || die "$1 in $ETC_DIR/deploy.conf has characters that are not allowed"
  printf '%s' "$v"
}

# The gateway's least-privilege login (role gw_rw, migrations/001): its password (root only; migrate_db sets it in
# Postgres) and the gateway's URL derived from it. Never overwrites; the caller holds the lock.
ensure_gw_secrets() {
  local pw
  put_secret gw_db_password 0 "$(openssl rand -hex 32)"
  pw=$(gw_db_password) || die "invalid $ETC_DIR/secrets/gw_db_password"
  put_secret gateway_database_url 1000 "postgres://gw_rw:$pw@postgres:5432/translateapp"
  [ "$(cat "$ETC_DIR/secrets/gateway_database_url")" = "postgres://gw_rw:$pw@postgres:5432/translateapp" ] ||
    die "$ETC_DIR/secrets/gateway_database_url does not match gw_db_password"
}

# Waits until this environment's Postgres accepts TCP connections (on a first start the entrypoint's init server listens
# only on the socket, then restarts); returns non-zero on timeout.
wait_postgres() {
  for _ in $(seq 1 30); do
    docker exec "${PROJECT}-postgres" pg_isready -q -h 127.0.0.1 -U translateapp -d translateapp && return 0
    sleep 2
  done
  return 1
}

# migrate_db <release dir>: applies every migration of the release kit (sorted; each idempotent, each in one
# transaction) as the database owner, then gives gw_rw LOGIN and its password (over stdin, never on a command line).
# Explicit returns: callers use `migrate_db ... || fail_back`, and set -e does not apply inside such a call.
migrate_db() {
  local f pw files=("$1"/kit/migrations/*.sql)
  local psql=(docker exec -i -e "PGOPTIONS=-c lock_timeout=10s" "${PROJECT}-postgres"
    psql -X -q -v ON_ERROR_STOP=1 -U translateapp -d translateapp)
  [ -f "${files[0]}" ] || { log "no migrations in $1/kit/migrations"; return 1; }
  for f in "${files[@]}"; do
    log "applying migration ${f##*/}"
    "${psql[@]}" --single-transaction -f - <"$f" || { log "migration ${f##*/} failed (rolled back)"; return 1; }
  done
  local role
  for role in gw_rw auth_rw; do
    pw=$(role_db_password "${role%_rw}_db_password") || return 1
    # This session logs no statement, not even on error: the statement carries the password.
    printf "SET log_statement = 'none';\nSET log_min_error_statement = 'panic';\nALTER ROLE %s WITH LOGIN PASSWORD '%s';\n" "$role" "$pw" |
      "${psql[@]}" || { log "setting the $role login failed"; return 1; }
  done
}

# Waits for the edge (and through it the gateway) to answer; returns non-zero on timeout.
wait_healthy() {
  local host
  host=$(sed -n 's/^PUBLIC_HOST=//p' "$APP_DIR/.env")
  for _ in $(seq 1 30); do
    if curl -fsS -m 3 -H "Host: $host" "http://127.0.0.1:$EDGE_PORT/healthz" >/dev/null &&
      curl -fsS -m 3 -H "Host: $host" "http://127.0.0.1:$EDGE_PORT/readyz" >/dev/null; then
      return 0
    fi
    sleep 2
  done
  return 1
}
