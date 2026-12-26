#!/usr/bin/env bash
set -euo pipefail
# The Go setup command owns validation, planning, installation and rollback.
REPO="."
if [[ $# -gt 0 && "$1" != -* ]]; then REPO="$1"; shift; fi
BASE="${XZHI_HOME:-${XZHI_BASE:-$HOME/opt/xzhi}}"
ACTIVE_JSON="${BASE}/active.json"
COMBO_RT=""; COMBO_RULES=""
if [[ -z "${XZHI_RUNTIME_CURRENT:-}" ]] && [[ -e "$ACTIVE_JSON" || -L "$ACTIVE_JSON" ]]; then
  if [[ -L "$ACTIVE_JSON" || ! -f "$ACTIVE_JSON" ]]; then
    echo "error: invalid combo state at ${ACTIVE_JSON} (expected regular file)" >&2
    exit 2
  fi
  PARSED_COMBO="$(python3 - "$ACTIVE_JSON" "$BASE" <<'PY'
import json, pathlib, re, shlex, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
base = pathlib.Path(sys.argv[2])
if not isinstance(d, dict) or d.get("schema_version") != 1:
    raise SystemExit("error: invalid active.json schema_version")
rv, ruv = str(d.get("runtime_version", "")), str(d.get("rules_version", ""))
rt, ru = str(d.get("runtime_dir", "")), str(d.get("rules_dir", ""))
ok = lambda v: bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v)) and ".." not in v and v[0] not in ".-"
if not (ok(rv) and ok(ruv) and rt == f"runtime/releases/{rv}" and ru == f"rules/releases/{ruv}"):
    raise SystemExit("error: invalid active.json runtime/rules coordinates")
def reject_symlink_chain(root, rel_parts, label):
    cur = root
    if cur.is_symlink():
        raise SystemExit(f"error: active.json {label} base must not be symlink: {cur}")
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            raise SystemExit(f"error: active.json {label} path must not contain symlink: {cur}")
    return cur
rt_path = reject_symlink_chain(base, ("runtime", "releases", rv, "bin", "xzhi-launcher"), "runtime")
ru_path = reject_symlink_chain(base, ("rules", "releases", ruv), "rules")
if not rt_path.is_file():
    raise SystemExit(f"error: active.json runtime launcher missing at {rt_path}")
if not ru_path.is_dir():
    raise SystemExit(f"error: active.json rules dir missing at {ru_path}")
print(f"COMBO_RT={shlex.quote(str(base / rt))}")
print(f"COMBO_RULES={shlex.quote(str(ru_path))}")
PY
)"
  eval "$PARSED_COMBO"
fi
RT_CURRENT="${XZHI_RUNTIME_CURRENT:-${COMBO_RT:-${BASE}/runtime/current}}"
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
elif [[ $USE_DEFAULT_RULES == 1 && -z ${XZHI_RULES_CURRENT+x} && -z ${XZHI_RULES_PACK+x} ]]; then
  if [[ -n "$COMBO_RULES" ]]; then
    export XZHI_RULES_PACK="$COMBO_RULES"
  elif [[ -e "${BASE}/rules/current" ]]; then
    export XZHI_RULES_CURRENT="${BASE}/rules/current"
  fi
fi
if [[ -n $MODE ]]; then set -- "$MODE" "$@"; fi
exec "$LAUNCHER" setup --repo "$REPO" "$@"
