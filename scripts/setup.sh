#!/usr/bin/env bash
set -euo pipefail
# The Go setup command owns validation, planning, installation and rollback.
REPO="."
if [[ $# -gt 0 && "$1" != -* ]]; then REPO="$1"; shift; fi
BASE="${XZHI_HOME:-${XZHI_BASE:-$HOME/opt/xzhi}}"
RT_CURRENT="${XZHI_RUNTIME_CURRENT:-${BASE}/runtime/current}"
MODE=--apply
USE_DEFAULT_RULES=1
for arg in "$@"; do
  case "$arg" in
    --dry-run|--apply|--check|--uninstall|--dry-run=*|--apply=*|--check=*|--uninstall=*) MODE= ;;
    --rules-pack|--rules-pack=*) USE_DEFAULT_RULES=0 ;;
  esac
done
if [[ $USE_DEFAULT_RULES == 1 && -z ${XZHI_RULES_CURRENT+x} && -z ${XZHI_RULES_PACK+x} && -e "${BASE}/rules/current" ]]; then
  export XZHI_RULES_CURRENT="${BASE}/rules/current"
fi
if [[ -n $MODE ]]; then set -- "$MODE" "$@"; fi
exec "${RT_CURRENT}/bin/xzhi-launcher" setup --repo "$REPO" "$@"
