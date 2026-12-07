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
systemctl daemon-reload
systemctl enable --now translateapp-backup.timer translateapp-healthcheck.timer
if [ -s /etc/translateapp/cloudflared.env ]; then
  systemctl enable --now translateapp-cloudflared.service
else
  log "tunnel not started: put TUNNEL_TOKEN=... in /etc/translateapp/cloudflared.env (0600) first"
fi
