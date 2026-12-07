#!/usr/bin/env bash
# pull-backups.sh prod|staging [count]   Run on the PC: copies the newest TranslateApp dumps off the VM into
# F:/translateapp-backups/<project>/ and verifies each copy by SHA-256 (off-VM copy, B-17). Read-only on the VM.
set -euo pipefail
env=${1:-}
case "$env" in prod) project=translateapp ;; staging) project=translateapp-staging ;; *) echo "usage: $0 prod|staging [count]" >&2; exit 1 ;; esac
count=${2:-3}
[[ "$count" =~ ^[0-9]+$ ]] || { echo "count must be a number" >&2; exit 1; }
VM=${VM:-root@10.1.50.94}
dest=${BACKUP_DEST:-F:/translateapp-backups}/$project
mkdir -p "$dest"
mapfile -t files < <(ssh -o BatchMode=yes "$VM" "ls -1t /var/backups/$project/$project-*.dump 2>/dev/null | head -$count")
[ "${#files[@]}" -gt 0 ] || { echo "no dumps on the VM for $project" >&2; exit 1; }
for f in "${files[@]}"; do
  [[ "$f" =~ ^/var/backups/$project/$project-[0-9]{8}T[0-9]{6}Z\.dump$ ]] || { echo "skipping unexpected name $f" >&2; continue; }
  name=$(basename "$f")
  [ -f "$dest/$name" ] && { echo "have $name"; continue; }
  remote=$(ssh -o BatchMode=yes "$VM" "sha256sum '$f'" | cut -d' ' -f1)
  scp -q -o BatchMode=yes "$VM:$f" "$dest/$name.part"
  local_sum=$(sha256sum "$dest/$name.part" | cut -d' ' -f1)
  [ "$remote" = "$local_sum" ] || { rm -f "$dest/$name.part"; echo "checksum mismatch for $name" >&2; exit 1; }
  mv "$dest/$name.part" "$dest/$name"
  echo "$local_sum  $name" >>"$dest/SHA256SUMS"
  echo "copied $name (sha256 ok)"
done
