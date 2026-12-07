#!/usr/bin/env bash
# Explicitly staged LIVE upgrade; stop OLD EVALUATION instance first. Never edits old config or index.
set -euo pipefail
umask 077
if [[ $# -ne 4 ]]; then echo 'Usage: stage-upgrade.sh OLD_LIVE_HOME NEW_BACKUP_DIR NEW_LIVE_HOME NEW_PORT' >&2; exit 2; fi
old="$1"; backup="$2"; new="$3"; port="$4"
# Run using the NEW version already installed and selected in PATH.
vektor --home "$old" backup-home "$backup"
vektor --home "$new" recover-home "$backup" --port "$port" --yes
vektor --home "$new" doctor
printf 'Staged only. Review sources and port; issue new tokens. Start using: vektor --home %q start\n' "$new"
printf 'Rollback: stop new instance, use old environment and untouched original index/config.\n'
