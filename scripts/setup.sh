#!/usr/bin/env bash
set -euo pipefail
# The Go setup command owns validation, planning, installation and rollback.
REPO="."
if [[ $# -gt 0 && "$1" != -* ]]; then REPO="$1"; shift; fi
BASE="${XZHI_HOME:-$HOME/opt/xzhi}"
RT_CURRENT="${XZHI_RUNTIME_CURRENT:-${BASE}/runtime/current}"
RULES_CURRENT="${XZHI_RULES_CURRENT:-${BASE}/rules/current}"
LAUNCHER="${RT_CURRENT}/bin/xzhi-launcher"
MODE=(--apply)
for arg in "$@"; do
  case "$arg" in --dry-run|--apply|--check|--uninstall) MODE=();; esac
done
exec "$LAUNCHER" setup --repo "$REPO" --rules-pack "$RULES_CURRENT" "${MODE[@]}" "$@"
