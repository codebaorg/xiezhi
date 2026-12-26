#!/usr/bin/env bash
set -euo pipefail
# The Go setup command owns validation, planning, installation and rollback.
REPO="."
if [[ $# -gt 0 && "$1" != -* ]]; then REPO="$1"; shift; fi
BASE="${XZHI_HOME:-${XZHI_BASE:-$HOME/opt/xzhi}}"
RT_CURRENT="${XZHI_RUNTIME_CURRENT:-${BASE}/runtime/current}"
MODE=--apply
USE_DEFAULT_RULES=1
IS_UNINSTALL=0
for arg in "$@"; do
  case "$arg" in
    --dry-run|--apply|--check|--dry-run=*|--apply=*|--check=*) MODE= ;;
    --uninstall|--uninstall=*) MODE=; IS_UNINSTALL=1 ;;
    --rules-pack|--rules-pack=*) USE_DEFAULT_RULES=0 ;;
  esac
done
LAUNCHER="${RT_CURRENT}/bin/xzhi-launcher"
if [[ ! -x "$LAUNCHER" ]]; then
  echo "error: xzhi-launcher not found at ${LAUNCHER}; run bash scripts/install.sh or set XZHI_RUNTIME_CURRENT" >&2
  exit 1
fi
if [[ $IS_UNINSTALL == 1 ]]; then
  unset XZHI_RULES_CURRENT XZHI_RULES_PACK
elif [[ $USE_DEFAULT_RULES == 1 && -z ${XZHI_RULES_CURRENT+x} && -z ${XZHI_RULES_PACK+x} && -e "${BASE}/rules/current" ]]; then
  export XZHI_RULES_CURRENT="${BASE}/rules/current"
fi
if [[ -n $MODE ]]; then set -- "$MODE" "$@"; fi
exec "$LAUNCHER" setup --repo "$REPO" "$@"