#!/usr/bin/env bash
# install-units.sh prod   Installs ONLY the translateapp-* systemd units shipped in this kit and enables the timers.
# The tunnel unit is enabled only when /etc/translateapp/cloudflared.env (TUNNEL_TOKEN) exists. Needs owner approval.
set -euo pipefail
. "$(dirname "$0")/lib.sh"
init_env "${1:-}"
[ "$ENVIRONMENT" = prod ] || die "units are for prod only; staging is driven by hand"
take_lock
for f in "$(dirname "$0")"/systemd/translateapp-*; do
  name=$(basename "$f")
  guard_name "${name%.*}"
  install -m 0644 "$f" "/etc/systemd/system/$name"
done
# The units call the scripts at a stable path; also needed before the first deploy (quick tunnel sync).
install -d -m 0755 "$APP_DIR/bin"
install -m 0755 "$(dirname "$0")"/*.sh "$APP_DIR/bin/"
systemctl daemon-reload
systemctl enable --now translateapp-backup.timer translateapp-healthcheck.timer
# Release the lock first: the quick tunnel's start-up hook (tunnel-sync.sh) takes it.
exec 9>&-
# Named tunnel (stable name) when the owner has provided a token; otherwise the quick tunnel (D-021).
if [ -s /etc/translateapp/cloudflared.env ]; then
  systemctl enable --now translateapp-cloudflared.service
  # During a hostname move (LEGACY_HOSTS set) the quick tunnel keeps serving the old name; retire it by hand later.
  if [ -n "$(legacy_hosts)" ]; then
    log "quick tunnel left as is for the old name(s); retire with: systemctl disable --now translateapp-quicktunnel"
  else
    systemctl disable --now translateapp-quicktunnel.service 2>/dev/null || true
  fi
else
  systemctl enable --now translateapp-quicktunnel.service
  log "quick tunnel up; public address: $(cat /opt/translateapp/PUBLIC_URL 2>/dev/null || echo 'see journalctl -u translateapp-quicktunnel')"
fi
