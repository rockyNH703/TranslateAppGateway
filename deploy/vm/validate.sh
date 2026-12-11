#!/usr/bin/env bash
# validate.sh   Static checks of the deploy kit (no Docker, no VM). Run locally (bash/WSL) and in CI.
set -uo pipefail
cd "$(dirname "$0")"
fails=0
pass() { echo "ok   $*"; }
fail() { echo "FAIL $*"; fails=$((fails + 1)); }
expect_ok() { local d=$1; shift; if (set +e; "$@") >/dev/null 2>&1; then pass "$d"; else fail "$d"; fi; }
expect_die() { local d=$1; shift; if (set +e; "$@") >/dev/null 2>&1; then fail "$d"; else pass "$d"; fi; }

for f in *.sh; do bash -n "$f" && pass "syntax $f" || fail "syntax $f"; done
if command -v shellcheck >/dev/null; then shellcheck -S warning -x ./*.sh && pass shellcheck || fail shellcheck; else echo "skip shellcheck (not installed)"; fi

# Every TranslateApp cloudflared unit must ignore the default /etc/cloudflared/config.yml (PadhAI's tunnel config).
for u in systemd/translateapp-*.service; do
  grep -q '^ExecStart=/usr/bin/cloudflared' "$u" || continue
  grep -q -- '--config /dev/null' "$u" && pass "$u ignores the shared cloudflared config" || fail "$u can load /etc/cloudflared/config.yml"
done

# Guards (lib.sh functions in subshells).
# shellcheck source=lib.sh
. ./lib.sh
set +e
expect_ok "init_env prod" init_env prod
expect_ok "init_env staging" init_env staging
expect_die "init_env rejects other environments" init_env netsecai
expect_die "init_env rejects empty" init_env ""
for n in translateapp translateapp-staging translateapp-edge translateapp-staging-restore-check translateapp-backup; do
  expect_ok "guard_name accepts $n" guard_name "$n"
done
for n in netsecai-api aichat-web compose compose-postgres-1 netsecai-postgres ncert-kb-api cloudflared translateappx "" "translateapp;rm"; do
  expect_die "guard_name rejects '$n'" guard_name "$n"
done
for p in /opt/translateapp /opt/translateapp/releases/r1 /etc/translateapp/secrets /var/backups/translateapp-staging/x.dump; do
  expect_ok "guard_path accepts $p" guard_path "$p"
done
for p in /opt/aichat /etc/aichat /opt/netsecai /etc/netsecai /opt/ncert-kb /opt/translateapp/../aichat / /opt /etc/translateappx /var/backups/aichat; do
  expect_die "guard_path rejects $p" guard_path "$p"
done
expect_ok "guard_release accepts a release id" guard_release r20261207T101500Z-abc1234-def5678-0123abc
for r in latest ../x r2026-abc "r20261207T101500Z-abc1234-def5678-0123abc;x"; do
  expect_die "guard_release rejects '$r'" guard_release "$r"
done
set -u

# Static safety scans.
grep -n "docker compose" ./*.sh | grep -v "lib.sh" | grep -q . && fail "docker compose outside tcompose()" || pass "compose only via tcompose (explicit project)"
grep -nE "prune|docker (volume|network) rm|systemctl (stop|restart|disable) " ./*.sh | grep -v "^./validate.sh" | grep -v "systemctl [a-z]* --now translateapp-" | grep -q . && fail "broad prune/stop/restart found" || pass "no prune, no stop/restart of units"
grep -nE "service install" ./*.sh systemd/* | grep -v "never" | grep -q . && fail "cloudflared service install used" || pass "no cloudflared service install"
grep -nE "apt(-get)? |daemon.json|systemctl (restart|reload) docker" ./*.sh | grep -v "^./validate.sh" | grep -q . && fail "system package/daemon change found" || pass "no apt, no Docker daemon changes"
ports=$(grep -cE '^\s+ports:' compose.yaml)
[ "$ports" = 1 ] && grep -q '"127.0.0.1:${EDGE_PORT:?}:8080"' compose.yaml && pass "one host port, loopback only" || fail "host ports ($ports)"
for k in mem_limit memswap_limit pids_limit; do
  [ "$(grep -c "^    $k:" compose.yaml)" = 4 ] && pass "$k on all 4 services" || fail "$k missing on a service"
done
grep -q 'oom_score_adj: 500' compose.yaml && grep -c '<<: \*hardening' compose.yaml | grep -qx 4 && pass "hardening anchor on all 4 services" || fail "hardening anchor"
grep -q 'internal: true' compose.yaml && pass "backend network internal" || fail "backend network not internal"
grep -nE 'image: .*:latest|image: [^@]*$' compose.yaml | grep -vE 'translateapp-(gateway|auth):' | grep -q . && fail "image not pinned by digest" || pass "third-party images pinned by digest"
grep -q 'DATABASE_URL_FILE: /run/secrets/gateway_database_url' compose.yaml &&
  grep -q '^    secrets: \[ollalink_api_key, gateway_token_secret, gateway_database_url\]$' compose.yaml &&
  pass "gateway connects as gw_rw (gateway_database_url), not the owner" || fail "gateway database secret"
[ "$(grep -c '^    proxy_set_header X-Request-Id \$request_id;' edge.conf.template)" = 3 ] &&
  sed -n '/^log_format/,/;$/p' edge.conf.template | grep -q '"request_id":"\$request_id"' &&
  pass "edge: request id sent to the gateway (/v1/, realtime) and auth, and logged" || fail "edge request id"
# Accounts (P2): the auth service connects as auth_rw only; the gateway accepts account tokens only; the reset token in
# the path is never logged; the account route is rate-limited and, in prod, only reachable through the tunnel.
grep -q 'AUTH_DATABASE_URL_FILE: /run/secrets/auth_database_url' compose.yaml &&
  grep -q '^    secrets: \[better_auth_secret, auth_database_url, ollastack_mail_token, google_client_secret, apple_private_key]$' compose.yaml &&
  pass "auth connects as auth_rw (auth_database_url), not the owner" || fail "auth database secret"
grep -q 'LEGACY_SESSIONS: "false"' compose.yaml && grep -q 'AUTH_JWKS_URL: http://auth:3000/v1/auth/jwks' compose.yaml &&
  pass "gateway: accounts mandatory (no legacy sessions)" || fail "gateway legacy sessions or JWKS"
sed -n '/^log_format/,/;$/p' edge.conf.template | grep -q '"path":"\$log_path"' && grep -q 'reset-password/:token' edge.conf.template &&
  pass "edge: reset token never logged" || fail "edge log path redaction"
awk '/location \/v1\/auth\/ \{/,/^  \}/' edge.conf.template | grep -q 'limit_req zone=auth' &&
  awk '/location \/v1\/auth\/ \{/,/^  \}/' edge.conf.template | grep -q 'return 403; } # prod-only' &&
  pass "edge: /v1/auth rate-limited and tunnel-only in prod" || fail "edge /v1/auth limits"
grep -q '^  error_log /dev/stderr crit;' edge.conf.template && grep -q '^  limit_req_log_level warn;' edge.conf.template &&
  pass "edge: error log never quotes request lines with tokens" || fail "edge error_log level"
grep -q '^  client_body_buffer_size 64k;' edge.conf.template && pass "edge: request bodies never written to temp files" || fail "edge client_body_buffer_size"
grep -q 'return 444' edge.conf.template && grep -q 'X-Forwarded-For $client_ip' edge.conf.template && pass "edge: unknown Host dropped, XFF rebuilt" || fail "edge host/xff"
sed -n '/^log_format/,/;$/p' edge.conf.template | grep -q '\$request_uri\|\$request\b\|\$args\|\$http_sec_websocket_protocol' && fail "edge log may contain query/token" || pass "edge log has no query string or WS token"

awk "/default_server/,/}/" edge.conf.template | grep -q "access_log off" && grep -q "^  access_log /dev/stdout translateapp;" edge.conf.template && pass "edge: access log set per server (image log with query strings replaced)" || fail "edge access_log placement"
grep -qF 'if ($http_cf_connecting_ip != "") { return 404; }' edge.conf.template && pass 'edge: /readyz local only' || fail 'edge /readyz exposed'
grep -q '/index.html "no-cache"' edge.conf.template && grep -q 'add_header Cache-Control $index_cache_control always;' edge.conf.template && pass "edge: index.html revalidated (no-cache)" || fail "edge: index.html cacheable"
grep -q '^  proxy_hide_header X-Content-Type-Options;' edge.conf.template && grep -q '^  proxy_hide_header Referrer-Policy;' edge.conf.template && pass "edge: gateway security headers not duplicated" || fail "edge: duplicate security headers"
grep -q 'proxy_hide_header\|add_header' <(sed -n '/^  location/,/^  }/p' edge.conf.template) && fail "edge: a location-level add_header/proxy_hide_header drops the server-level ones" || pass "edge: headers set only at server level"
native_map=$(sed -n '/^map "\$http_origin|/,/^}/p' edge.conf.template)
grep -qF 'map "$http_origin|$upstream_http_access_control_allow_origin|$uri" $native_shell_origin {' <<<"$native_map" &&
  grep -qF '"~^(http://tauri\.localhost|tauri://localhost|https://localhost)\|\|" $http_origin;' <<<"$native_map" &&
  grep -qF '"~^capacitor://localhost\|\|/healthz$" $http_origin;' <<<"$native_map" &&
  [ "$(grep -c '\$http_origin;' <<<"$native_map")" = 2 ] &&
  grep -qF '  add_header Access-Control-Allow-Origin $native_shell_origin always;' edge.conf.template &&
  ! grep -qi 'Access-Control-Allow-Credentials' edge.conf.template &&
  pass "edge: CORS only for the desktop and Android shell origins and the iOS one on /healthz, only when upstream sent none, never with credentials" || fail "edge: native shell CORS"
# Android App Links: assetlinks.json is a static JSON answer (no proxy, no redirect) naming only Verba's package.
assetlinks=$(sed -n '/^  location = \/.well-known\/assetlinks.json {/,/^  }/p' edge.conf.template)
grep -q 'default_type application/json;' <<<"$assetlinks" &&
  grep -q "return 200 '\[{\"relation\":\[\"delegate_permission/common.handle_all_urls\"\]" <<<"$assetlinks" &&
  grep -q '"package_name":"com.verba.translator","sha256_cert_fingerprints":\["\([0-9A-F]\{2\}:\)\{31\}[0-9A-F]\{2\}"\]' <<<"$assetlinks" &&
  ! grep -q 'proxy_pass\|return 30' <<<"$assetlinks" &&
  pass "edge: assetlinks.json static, application/json, one package and certificate" || fail "edge: assetlinks.json"
sed -n '/^  location \/desktop\/ {/,/^  }/p' edge.conf.template | grep -q 'try_files $uri =404;' &&
  ! sed -n '/^  location \/desktop\/ {/,/^  }/p' edge.conf.template | grep -q 'proxy_pass\|autoindex' &&
  grep -qF '~^/desktop/[a-z0-9_-]+/latest\.json$ "no-cache"' edge.conf.template &&
  grep -qF '${APP_DIR}/desktop:/usr/share/verba/desktop:ro' compose.yaml &&
  pass "edge: desktop update channel is static, read-only, latest.json revalidated" || fail "edge: desktop update channel"
grep -q 'return 30[127] [^;]*\$uri' edge.conf.template && fail "edge: a redirect uses the decoded \$uri (CRLF injection)" || pass "edge: redirects keep the encoded \$request_uri"
# iOS Associated Domains: apple-app-site-association is a static JSON answer (no proxy, no redirect) for one app id
# from deploy.conf IOS_APP_ID, only for the sign-in return path; without IOS_APP_ID it is not served at all.
aasa=$(sed -n '/^  location = \/.well-known\/apple-app-site-association {/,/^  }/p' edge.conf.template)
grep -q 'default_type application/json; # ios-aasa' <<<"$aasa" &&
  grep -qF "return 200 '{\"applinks\":{\"details\":[{\"appIDs\":[\"__IOS_APP_ID__\"],\"components\":[{\"/\":\"/app/ios-callback\"}]}]},\"webcredentials\":{\"apps\":[\"__IOS_APP_ID__\"]}}'; # ios-aasa" <<<"$aasa" &&
  [ "$(grep -c '# ios-aasa' edge.conf.template)" = "$(wc -l <<<"$aasa")" ] &&
  ! grep -q 'proxy_pass\|return 30' <<<"$aasa" &&
  pass "edge: apple-app-site-association static, application/json, one app id, only /app/ios-callback" || fail "edge: apple-app-site-association"
aasa_render() { # aasa_render <IOS_APP_ID line or empty>: renders the template into a scratch release and prints it
  local tmp
  tmp=$(mktemp -d)
  mkdir -p "$tmp/rel/kit" && cp edge.conf.template "$tmp/rel/kit/" && printf 'PUBLIC_HOST=verba.example.com\n%s\n' "$1" >"$tmp/deploy.conf"
  (ETC_DIR=$tmp ENVIRONMENT=prod render_edge "$tmp/rel" verba.example.com && cat "$tmp/rel/edge.conf")
  local status=$?
  rm -rf "$tmp"
  return $status
}
set +e
aasa_render 'IOS_APP_ID=ABCDE12345.com.verba.translator' | grep -qF '"appIDs":["ABCDE12345.com.verba.translator"]' &&
  pass "render_edge: IOS_APP_ID fills apple-app-site-association" || fail "render_edge: IOS_APP_ID not rendered"
out=$(aasa_render '') && ! grep -q 'apple-app-site-association\|__IOS_APP_ID__' <<<"$out" && pass "render_edge: no IOS_APP_ID, no apple-app-site-association" || fail "render_edge: association served without IOS_APP_ID"
for bad in 'IOS_APP_ID=abcde12345.com.verba.translator' 'IOS_APP_ID=ABCDE12345' 'IOS_APP_ID=ABCDE12345.com/x' "IOS_APP_ID=ABCDE12345.com.verba&x"; do
  expect_die "render_edge rejects ${bad#IOS_APP_ID=}" aasa_render "$bad"
done
set -u

echo "validate: $fails failure(s)"
exit $((fails > 0))
