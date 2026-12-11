#!/usr/bin/env bash
# push-desktop.sh prod|staging <channel-dir>     publish a Verba desktop release to the update channel
# push-desktop.sh prod|staging --rollback        put the previous latest.json back (undo the last publish)
#
# Run on the workstation (Git Bash or WSL). <channel-dir> is what the web repo's `npm run desktop:build:release`
# writes: release/windows/channel/ with windows-x86_64/latest.json and windows-x86_64/<version>/<installer>{,.sig}.
# Files go to /opt/<project>/desktop on the VM, which the edge serves read-only at https://<host>/desktop/.
#
# Publishing uploads the version's installer and signature first, then swaps latest.json atomically, keeping the one it
# replaces as latest.json.prev. Installed apps pick up the new latest.json on their next check (start, then every 6 h).
# --rollback only stops apps that have not updated yet; apps already on a bad version need a fixed, higher version
# (the apps never install an older version: their updater refuses downgrades). Needs SSH access as $VM and owner
# approval for prod, like push.sh.
set -euo pipefail
env=${1:-}
case "$env" in prod) project=translateapp ;; staging) project=translateapp-staging ;; *) echo "usage: $0 prod|staging <channel-dir>|--rollback" >&2; exit 1 ;; esac
VM=${VM:-root@10.1.50.94}
TARGET=${TARGET:-windows-x86_64} # macOS: TARGET=darwin-aarch64 / darwin-x86_64 (web repo docs/MACOS.md)
case $TARGET in windows-x86_64|darwin-aarch64|darwin-x86_64) ;; *) echo "push-desktop: unknown TARGET $TARGET" >&2; exit 2 ;; esac
remote_dir=/opt/$project/desktop/$TARGET
ssh_vm() { ssh -o BatchMode=yes "$VM" "$@"; }

if [ "${2:-}" = "--rollback" ]; then
  ssh_vm "set -e; cd $remote_dir; [ -f latest.json.prev ] || { echo 'nothing to roll back to' >&2; exit 1; }
    cp latest.json latest.json.rolled-back; cp latest.json.prev latest.json.tmp; mv -f latest.json.tmp latest.json
    echo \"channel now offers: \$(grep -o '\"version\": *\"[^\"]*\"' latest.json)\""
  exit 0
fi

channel=${2:?usage: $0 prod|staging <channel-dir>}
latest=$channel/$TARGET/latest.json
[ -f "$latest" ] || { echo "no $latest" >&2; exit 1; }
# Version, installer name and host from latest.json; the installer and its signature must be there and match it.
info=$(node -e '
  const l = JSON.parse(require("fs").readFileSync(process.argv[1], "utf8"));
  const p = l.platforms?.[process.argv[2]];
  if (!/^\d+\.\d+\.\d+$/.test(l.version) || !p?.url || !p?.signature) throw new Error("latest.json is incomplete");
  const u = new URL(p.url);
  const name = decodeURIComponent(u.pathname.split("/").pop());
  if (u.protocol !== "https:" || u.pathname !== `/desktop/${process.argv[2]}/${l.version}/${name}`) throw new Error("unexpected url " + p.url);
  if (!/^[A-Za-z0-9._-]+$/.test(name)) throw new Error("unexpected file name " + name);
  console.log(l.version, name, u.host);' "$latest" "$TARGET") # a bad latest.json stops here (set -e)
read -r version file host <<<"$info"
dir=$channel/$TARGET/$version
[ -z "$(find "$dir" -type l)" ] || { echo "refusing: $dir contains symlinks" >&2; exit 1; }
[ -f "$dir/$file" ] && [ -f "$dir/$file.sig" ] || { echo "missing $dir/$file or its .sig" >&2; exit 1; }
signature=$(node -e 'console.log(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).platforms[process.argv[2]].signature)' "$latest" "$TARGET")
[ "$(tr -d '\r\n' < "$dir/$file.sig")" = "$(printf %s "$signature" | tr -d '\r\n')" ] || { echo "latest.json's signature is not $file.sig" >&2; exit 1; }
public_host=$(ssh_vm "sed -n 's/^PUBLIC_HOST=//p' /etc/$project/deploy.conf" | tr -d "\"'\r")
[ "$host" = "$public_host" ] || { echo "latest.json points at $host, but $env serves $public_host: rebuild with VERBA_FRONTEND_URL=https://$public_host" >&2; exit 1; }
digest=$(sha256sum "$dir/$file" | cut -d' ' -f1)

echo "publishing Verba $version to $env ($host)"
tar -C "$channel/$TARGET" -c "$version" | ssh_vm "set -e; install -d -m 0755 $remote_dir; tar -x -C $remote_dir --no-same-owner --no-same-permissions"
ssh_vm "set -e; cd $remote_dir; chmod -R a+rX $version
  echo '$digest  $version/$file' | sha256sum -c --quiet
  cat > latest.json.tmp; [ ! -f latest.json ] || cp latest.json latest.json.prev; chmod 0644 latest.json.tmp; mv -f latest.json.tmp latest.json" < "$latest"
echo "published: https://$host/desktop/$TARGET/latest.json -> $version"
