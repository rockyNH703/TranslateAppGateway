#!/usr/bin/env bash
# remote.sh <script> prod|staging [args]   Runs a kit script on the VM. Used by the npm shortcuts, which on Windows
# run under cmd.exe (no ${VAR:-default}); bash here keeps VM overridable: VM=root@host npm run status:translate.
set -euo pipefail
case "${2:-}" in prod) project=translateapp ;; staging) project=translateapp-staging ;; *) echo "usage: $0 <script> prod|staging [args]" >&2; exit 1 ;; esac
case "${1:-}" in preflight | status | rollback | backup | restore) ;; *) echo "unknown script '${1:-}'" >&2; exit 1 ;; esac
exec ssh -o BatchMode=yes "${VM:-root@10.1.50.94}" bash "/opt/$project/bin/$1.sh" "${@:2}"
