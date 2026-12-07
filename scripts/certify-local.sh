#!/usr/bin/env bash
set -euo pipefail
umask 077
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
if [[ $# -lt 2 ]]; then printf 'Usage: %s NEW_VENV NEW_EVIDENCE_DIR [--geo-city PATH --geo-country PATH --geo-asn PATH]\n' "$0" >&2; exit 2; fi
ENV_DIR="$1"; OUT="$2"; shift 2
bash "$ROOT/scripts/install-local.sh" "$ENV_DIR" certify
PY="$ENV_DIR/bin/python"
"$PY" -m pip install pip-audit
"$PY" "$ROOT/scripts/verify_release.py" --out "$OUT" --full "$@"
