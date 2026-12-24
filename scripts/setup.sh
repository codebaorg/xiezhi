#!/usr/bin/env bash
set -euo pipefail

# One-command repository onboarding: runs `xzhi init` + `xzhi sync`.
# Usage: bash scripts/setup.sh [repo-path] [--dry-run] [--client claude|codex|all]

REPO="."
MODE="--apply"
CLIENT="all"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="--dry-run"; shift ;;
    --apply) MODE="--apply"; shift ;;
    --client)
      [[ $# -ge 2 ]] || { echo "error: --client requires a value" >&2; exit 2; }
      CLIENT="$2"; shift 2 ;;
    -h|--help)
      echo "usage: bash scripts/setup.sh [repo-path] [--dry-run] [--client claude|codex|all]"
      exit 0 ;;
    *) REPO="$1"; shift ;;
  esac
done

BASE="${XZHI_HOME:-$HOME/opt/xzhi}"
RT_CURRENT="${XZHI_RUNTIME_CURRENT:-${BASE}/runtime/current}"
RULES_CURRENT="${XZHI_RULES_CURRENT:-${BASE}/rules/current}"
LAUNCHER="${RT_CURRENT}/bin/xzhi-launcher"

if [[ ! -x "$LAUNCHER" ]]; then
  echo "error: xzhi-launcher not found at $LAUNCHER (run scripts/install.sh first or set XZHI_RUNTIME_CURRENT)" >&2
  exit 1
fi
if [[ ! -d "$RULES_CURRENT" ]]; then
  echo "error: rules pack not found at $RULES_CURRENT (run scripts/install.sh first or set XZHI_RULES_CURRENT)" >&2
  exit 1
fi

echo "[1/2] xzhi init ($MODE) -> $REPO"
"$LAUNCHER" init --repo "$REPO" "$MODE" --xzhi-bin "$LAUNCHER"

echo "[2/2] xzhi sync ($MODE, client=$CLIENT) -> $REPO"
"$LAUNCHER" sync --repo "$REPO" --source "$RULES_CURRENT" --client "$CLIENT" "$MODE"

cat <<EOF

Done ($MODE)!
- Remember to trust this repository directory once when first launching Claude Code or Codex.
- Note: Claude Code trusts the whole folder without re-prompting on .claude/settings.json edits.
EOF
