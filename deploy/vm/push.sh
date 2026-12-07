#!/usr/bin/env bash
# push.sh prod|staging   Run on the workstation (Git Bash or WSL). Packs the COMMITTED gateway, web and kit code,
# builds the web app in same-origin mode (it calls the host that serves it, so the build needs no hostname: works with
# the quick tunnel's changing name and with a stable domain), uploads one release to /opt/<project>/releases/<id> on the
# VM and runs deploy.sh. The VM's /etc/<project>/deploy.conf holds PUBLIC_HOST (tunnel-sync.sh keeps it current).
# Needs: SSH access as $VM. Owner approval is required before running it.
set -euo pipefail
env=${1:-}
case "$env" in prod) project=translateapp ;; staging) project=translateapp-staging ;; *) echo "usage: $0 prod|staging" >&2; exit 1 ;; esac
VM=${VM:-root@10.1.50.94}
GATEWAY_REPO=${GATEWAY_REPO:-F:/TranslateAppGateway}
WEB_REPO=${WEB_REPO:-F:/TanslateAppWebWinMacos}
KIT_REPO=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)

sha() { git -C "$1" rev-parse --short=7 HEAD; }
for r in "$GATEWAY_REPO" "$WEB_REPO" "$KIT_REPO"; do
  [ -z "$(git -C "$r" status --porcelain)" ] || echo "note: $r has uncommitted changes; only HEAD is deployed" >&2
done
release=r$(date -u +%Y%m%dT%H%M%SZ)-$(sha "$GATEWAY_REPO")-$(sha "$WEB_REPO")-$(sha "$KIT_REPO")

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/gateway" "$work/kit"
git -C "$GATEWAY_REPO" archive HEAD | tar -x -C "$work/gateway"
git -C "$KIT_REPO" archive HEAD deploy/vm | tar -x -C "$work/kit" --strip-components=2

# Web: a fresh clone of HEAD (never the developer's working tree), built for the same-origin gateway.
git clone --quiet --depth 1 "file://$WEB_REPO" "$work/websrc"
(cd "$work/websrc" && npm ci --ignore-scripts --no-audit --no-fund &&
  VITE_API_MODE=live VITE_API_BASE_URL=same-origin npm run build)
mv "$work/websrc/dist" "$work/web"
if grep -rIl -i ollalink "$work/web"; then echo "refusing: the web bundle names the provider" >&2; exit 1; fi

echo "uploading $release to $VM ($project)"
tar -C "$work" -cz gateway web kit |
  ssh -o BatchMode=yes "$VM" "set -e; d=/opt/$project/releases/$release; install -d -m 0755 \"\$d\"; tar -xz -C \"\$d\""
ssh -o BatchMode=yes "$VM" "bash /opt/$project/releases/$release/kit/deploy.sh $env $release"
