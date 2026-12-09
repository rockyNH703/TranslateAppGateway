#!/usr/bin/env bash
# secrets-init.sh prod|staging   Creates the generated secrets that are missing (never overwrites one):
#   gateway_token_secret, db_password, database_url (owner login: older releases and rollbacks), gw_db_password and
#   gateway_database_url (the gateway's least-privilege login gw_rw). The OllaLink key is NOT generated: the owner
#   installs it with
#     install -m 0400 -o 1000 -g 1000 /dev/stdin /etc/<project>/secrets/ollalink_api_key   (paste, then Ctrl-D)
# Values are never printed. deploy.sh also creates the two gw_rw secrets when they are missing.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
take_lock
umask 077
install -d -m 0700 -o root -g root "$ETC_DIR" "$ETC_DIR/secrets"

put_secret gateway_token_secret 1000 "$(openssl rand -base64 48 | tr -d '\n')"
[ -e "$ETC_DIR/secrets/db_password" ] || put_secret db_password 999 "$(openssl rand -hex 32)"
# Derived from the stored password, so a run interrupted between the two files can simply be repeated.
put_secret database_url 1000 "postgres://translateapp:$(cat "$ETC_DIR/secrets/db_password")@postgres:5432/translateapp"
ensure_gw_secrets
ensure_auth_secrets # prod: turnstile_secret and resend_api_key are installed by the owner, like ollalink_api_key
[ -e "$ETC_DIR/secrets/ollalink_api_key" ] || log "ollalink_api_key missing: the owner installs it (see the header)"
[ -e "$ETC_DIR/deploy.conf" ] || log "create $ETC_DIR/deploy.conf with PUBLIC_HOST=<hostname>"
