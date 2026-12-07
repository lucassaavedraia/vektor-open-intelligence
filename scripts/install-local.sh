#!/usr/bin/env bash
# Install this extracted evaluation release into a NEW virtual environment.
set -euo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
DEST="${1:-$ROOT/.venv}"
case "${2:-core}" in core) EXTRAS='' ;; all) EXTRAS='[geo,mcp]' ;; certify) EXTRAS='[geo,mcp,test]' ;; *) echo 'Usage: install-local.sh [new-venv] [core|all|certify]' >&2; exit 2;; esac
if [[ -e "$DEST" ]]; then echo 'Choose a new environment; existing environment unchanged.' >&2; exit 1; fi
(cd "$ROOT" && sha256sum --quiet -c SHA256SUMS)
python3 -m venv "$DEST"
PY="$DEST/bin/python"
"$PY" -m pip install "$ROOT/dist/vektor_security-4.0.0rc4-py3-none-any.whl$EXTRAS"
"$PY" -m pip check
"$PY" -m vektor_dashboard version
printf 'Installed in %s. Run %s/bin/vektor --help\n' "$DEST" "$DEST"
