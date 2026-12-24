#!/usr/bin/env bash
set -euo pipefail

# One-command repository onboarding: runs `xzhi init` + `xzhi sync`.
# Usage: bash scripts/setup.sh [repo-path] [--dry-run] [--client claude|codex|all]
#   [--gitleaks-bin <abs>] [--gitleaks-sha256 <64-hex>]
#   [--gitleaks-config <abs>] [--gitleaks-ignore <abs>]

REPO="."
MODE="--apply"
CLIENT="all"
GITLEAKS_BIN=""
GITLEAKS_SHA256=""
GITLEAKS_CONFIG=""
GITLEAKS_IGNORE=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) MODE="--dry-run"; shift ;;
    --apply) MODE="--apply"; shift ;;
    --client)
      [[ $# -ge 2 ]] || { echo "error: --client requires a value" >&2; exit 2; }
      CLIENT="$2"; shift 2 ;;
    --gitleaks-bin)
      [[ $# -ge 2 ]] || { echo "error: --gitleaks-bin requires a value" >&2; exit 2; }
      GITLEAKS_BIN="$2"; shift 2 ;;
    --gitleaks-sha256)
      [[ $# -ge 2 ]] || { echo "error: --gitleaks-sha256 requires a value" >&2; exit 2; }
      GITLEAKS_SHA256="$2"; shift 2 ;;
    --gitleaks-config)
      [[ $# -ge 2 ]] || { echo "error: --gitleaks-config requires a value" >&2; exit 2; }
      GITLEAKS_CONFIG="$2"; shift 2 ;;
    --gitleaks-ignore)
      [[ $# -ge 2 ]] || { echo "error: --gitleaks-ignore requires a value" >&2; exit 2; }
      GITLEAKS_IGNORE="$2"; shift 2 ;;
    -h|--help)
      echo "usage: bash scripts/setup.sh [repo-path] [--dry-run] [--client claude|codex|all] [--gitleaks-bin <abs>] [--gitleaks-sha256 <64-hex>] [--gitleaks-config <abs>] [--gitleaks-ignore <abs>]"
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

check_regular_abs() {
  local label="$1" p="$2" req_exec="$3"
  [[ "$p" == /* ]] || { echo "error: $label must be an absolute path: $p" >&2; exit 2; }
  [[ ! -L "$p" && -f "$p" ]] || { echo "error: $label must be a non-symlink regular file: $p" >&2; exit 2; }
  if [[ "$req_exec" == "1" && ! -x "$p" ]]; then
    echo "error: $label is not executable: $p" >&2; exit 2
  fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  else
    shasum -a 256 "$1" | awk '{print $1}'
  fi
}

if [[ -n "$GITLEAKS_BIN" ]]; then
  check_regular_abs "--gitleaks-bin" "$GITLEAKS_BIN" 1
  if [[ -z "$GITLEAKS_SHA256" ]]; then
    GITLEAKS_SHA256="$(sha256_file "$GITLEAKS_BIN")"
  fi
fi
if [[ -n "$GITLEAKS_SHA256" ]]; then
  [[ "$GITLEAKS_SHA256" =~ ^[0-9a-f]{64}$ ]] || { echo "error: --gitleaks-sha256 must be 64 lowercase hex characters" >&2; exit 2; }
fi
if [[ -n "$GITLEAKS_CONFIG" ]]; then
  check_regular_abs "--gitleaks-config" "$GITLEAKS_CONFIG" 0
fi
if [[ -n "$GITLEAKS_IGNORE" ]]; then
  check_regular_abs "--gitleaks-ignore" "$GITLEAKS_IGNORE" 0
fi

INIT_ARGS=(init --repo "$REPO" "$MODE" --xzhi-bin "$LAUNCHER")
if [[ -n "$GITLEAKS_BIN" || -n "$GITLEAKS_CONFIG" || -n "$GITLEAKS_IGNORE" ]]; then
  if ! REPO_TOP="$(env -i PATH="$PATH" LC_ALL=C GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null GIT_TERMINAL_PROMPT=0 GIT_OPTIONAL_LOCKS=0 GIT_NO_REPLACE_OBJECTS=1 git -C "$REPO" rev-parse --show-toplevel 2>/dev/null)" || [[ ! -d "$REPO_TOP" ]]; then
    echo "error: failed to resolve git repository root for --config-path: $REPO" >&2
    exit 2
  fi
  REPO_REAL="$(cd "$REPO_TOP" && pwd -P)"
  INIT_ARGS+=(--config-path "${REPO_REAL}/.xiezhi/config.yaml")
fi
[[ -n "$GITLEAKS_BIN" ]] && INIT_ARGS+=(--gitleaks-bin "$GITLEAKS_BIN")
[[ -n "$GITLEAKS_SHA256" ]] && INIT_ARGS+=(--gitleaks-sha256 "$GITLEAKS_SHA256")
[[ -n "$GITLEAKS_CONFIG" ]] && INIT_ARGS+=(--gitleaks-config "$GITLEAKS_CONFIG")
[[ -n "$GITLEAKS_IGNORE" ]] && INIT_ARGS+=(--gitleaks-ignore "$GITLEAKS_IGNORE")

echo "[1/2] xzhi init ($MODE) -> $REPO"
"$LAUNCHER" "${INIT_ARGS[@]}"

echo "[2/2] xzhi sync ($MODE, client=$CLIENT) -> $REPO"
"$LAUNCHER" sync --repo "$REPO" --source "$RULES_CURRENT" --client "$CLIENT" "$MODE"

cat <<EOF

Done ($MODE)!
- Remember to trust this repository directory once when first launching Claude Code or Codex.
- Note: Claude Code trusts the whole folder without re-prompting on .claude/settings.json edits.
EOF
if [[ -z "$GITLEAKS_BIN" || -z "$GITLEAKS_SHA256" || -z "$GITLEAKS_CONFIG" || -z "$GITLEAKS_IGNORE" ]]; then
  cat <<EOF
- Warning: lefthook.yml still contains <trusted-*> placeholders; pre-commit will fail closed (exit 2).
  Re-run with --gitleaks-bin, --gitleaks-sha256, --gitleaks-config, and --gitleaks-ignore to enable local pre-commit checks.
EOF
fi
