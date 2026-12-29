#!/usr/bin/env bash
set -euo pipefail

# One-command installer, upgrade checker, and rollback tool for xiezhi (macOS/Linux).
# Usage: bash scripts/install.sh [--check | --rollback]
# Env overrides: XZHI_BASE/XZHI_HOME, XZHI_VERSION, XZHI_RULES_VERSION, XZHI_COMPAT_MANIFEST, XZHI_OFFLINE_DIR

MODE="install"
CHECK_FLAG=0
ROLLBACK_FLAG=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --check) CHECK_FLAG=1 ;;
    --rollback) ROLLBACK_FLAG=1 ;;
    -h|--help)
      cat <<'USAGE'
Usage: bash scripts/install.sh [--check | --rollback]
  (default)   Install or upgrade runtime + rules pack atomically
  --check     Read-only preview of current vs target version (zero writes)
  --rollback  Atomically roll back runtime + rules pack to previous combo in active.json
Env overrides: XZHI_BASE, XZHI_HOME, XZHI_VERSION, XZHI_RULES_VERSION, XZHI_COMPAT_MANIFEST, XZHI_OFFLINE_DIR
USAGE
      exit 0
      ;;
    *)
      echo "error: unknown argument: $1 (usage: bash scripts/install.sh [--check | --rollback])" >&2
      exit 2
      ;;
  esac
  shift
done
if [[ "$CHECK_FLAG" -eq 1 && "$ROLLBACK_FLAG" -eq 1 ]]; then
  echo "error: --check and --rollback are mutually exclusive" >&2
  exit 2
fi
if [[ "$CHECK_FLAG" -eq 1 ]]; then MODE="check"; fi
if [[ "$ROLLBACK_FLAG" -eq 1 ]]; then MODE="rollback"; fi

BASE="${XZHI_BASE:-${XZHI_HOME:-$HOME/opt/xzhi}}"
COMPAT_MANIFEST="${XZHI_COMPAT_MANIFEST:-}"
OFFLINE_DIR="${XZHI_OFFLINE_DIR:-}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "error: unsupported arch: $RAW_ARCH" >&2; exit 1 ;;
esac
PLATFORM="${OS}-${ARCH}"
case "$PLATFORM" in
  darwin-arm64|linux-amd64|linux-arm64) ;;
  *) echo "error: unsupported platform: ${PLATFORM} (available: darwin-arm64, linux-amd64, linux-arm64)" >&2; exit 1 ;;
esac

M_RT_VER=""; M_RULES_VER=""; M_RT_URL=""; M_RULES_URL=""; M_RT_SHA=""; M_RULES_SHA=""
if [[ -n "$COMPAT_MANIFEST" ]]; then
  PARSED_CM="$(python3 - "$COMPAT_MANIFEST" "$PLATFORM" <<'PY'
import json, shlex, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
plat = sys.argv[2]
if not isinstance(d, dict) or d.get("schema_version") != 1:
    raise SystemExit("error: unsupported compat manifest schema_version")
rt_sha = (d.get("runtime_sha256") or {}).get(plat, "")
rules_sha = d.get("rules_sha256") or ""
for k, v in (
    ("M_RT_VER", d.get("runtime_version", "")),
    ("M_RULES_VER", d.get("rules_version", "")),
    ("M_RT_URL", d.get("runtime_base_url", "")),
    ("M_RULES_URL", d.get("rules_base_url", "")),
    ("M_RT_SHA", rt_sha),
    ("M_RULES_SHA", rules_sha),
):
    print(f"{k}={shlex.quote(str(v))}")
PY
)"
  eval "$PARSED_CM"
fi

VER="${XZHI_VERSION:-${M_RT_VER:-0.3.8}}"
RULES_VER="${XZHI_RULES_VERSION:-${M_RULES_VER:-2026.12.1}}"
PIN_RT_SHA=""; PIN_RULES_SHA=""
RT_DEFAULT_URL="https://github.com/codebaorg/xiezhi/releases/download/v${VER}"
RULES_DEFAULT_URL="https://github.com/codebaorg/xzhi-rules/releases/download/v${RULES_VER}"
if [[ -n "$M_RT_VER" && "$VER" == "$M_RT_VER" ]]; then
  [[ -n "$M_RT_URL" ]] && RT_DEFAULT_URL="$M_RT_URL"
  PIN_RT_SHA="$M_RT_SHA"
fi
if [[ -n "$M_RULES_VER" && "$RULES_VER" == "$M_RULES_VER" ]]; then
  [[ -n "$M_RULES_URL" ]] && RULES_DEFAULT_URL="$M_RULES_URL"
  PIN_RULES_SHA="$M_RULES_SHA"
fi
RT_PKG="xzhi-runtime-${VER}-${PLATFORM}.tar.gz"
RULES_PKG="xzhi-rules-${RULES_VER}.tar.gz"
RT_URL="${XZHI_RUNTIME_URL:-$RT_DEFAULT_URL}"
RULES_URL="${XZHI_RULES_URL:-$RULES_DEFAULT_URL}"

DL=""
STAGE_RT=""
BAK_RT=""
SHIM_TMP=""
RT_DIR="${BASE}/runtime/releases/${VER}"
LOCK_DIR="${BASE}/.install.lock"
LOCK_HELD=0
LOCK_TOKEN=""
ACTIVE_FILE="${BASE}/active.json"
ACTIVE_TMP=""
HAD_PREV_ACTIVE_JSON=0
PREV_ACTIVE_BAK=""
KEEP_ACTIVE_BAK=0
ACTIVE_ATTEMPTED=0
MOVED_NEW=0
RUNTIME_CUR_ATTEMPTED=0
PREV_CURRENT=""
HAD_PREV_CURRENT=0
HAD_PREV_RULES_CUR=0
PREV_RULES_CUR=""
HAD_PREV_RULES_PREV=0
PREV_RULES_PREV_BAK=""
KEEP_PREV_BAK=0
RULES_ATTEMPTED=0
COMMITTED=0

cleanup() {
  local rc=$?
  set +e
  if [[ -n "$DL" && -d "$DL" ]]; then rm -rf "$DL"; fi
  if [[ -n "$STAGE_RT" && -d "$STAGE_RT" ]]; then rm -rf "$STAGE_RT"; fi
  if [[ -n "$ACTIVE_TMP" && -f "$ACTIVE_TMP" ]]; then rm -f "$ACTIVE_TMP"; fi
  if [[ -n "$SHIM_TMP" && -f "$SHIM_TMP" ]]; then rm -f "$SHIM_TMP"; fi
  if [[ "$COMMITTED" -eq 0 ]]; then
    if [[ "$ACTIVE_ATTEMPTED" -eq 1 ]]; then
      if [[ "$HAD_PREV_ACTIVE_JSON" -eq 1 && -n "$PREV_ACTIVE_BAK" && -f "$PREV_ACTIVE_BAK" ]]; then
        if ! mv -f "$PREV_ACTIVE_BAK" "$ACTIVE_FILE"; then
          KEEP_ACTIVE_BAK=1
          echo "error: rollback failed to restore ${ACTIVE_FILE}; backup preserved at ${PREV_ACTIVE_BAK}" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        else
          PREV_ACTIVE_BAK=""
        fi
      elif [[ "$HAD_PREV_ACTIVE_JSON" -eq 0 ]] && [[ -e "$ACTIVE_FILE" || -L "$ACTIVE_FILE" ]]; then
        if ! rm -f "$ACTIVE_FILE"; then
          echo "error: rollback failed to remove ${ACTIVE_FILE}" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        fi
      fi
    fi
    if [[ "$RULES_ATTEMPTED" -eq 1 ]]; then
      if [[ "$HAD_PREV_RULES_CUR" -eq 1 ]]; then
        if ! ln -sfn "$PREV_RULES_CUR" "${BASE}/rules/current"; then
          echo "error: rollback failed to restore ${BASE}/rules/current" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        fi
      elif [[ -L "${BASE}/rules/current" || -e "${BASE}/rules/current" ]]; then
        if ! rm -f "${BASE}/rules/current"; then
          echo "error: rollback failed to remove ${BASE}/rules/current" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        fi
      fi
      if [[ "$HAD_PREV_RULES_PREV" -eq 1 && -n "$PREV_RULES_PREV_BAK" && -f "$PREV_RULES_PREV_BAK" ]]; then
        if ! mv -f "$PREV_RULES_PREV_BAK" "${BASE}/rules/.previous"; then
          KEEP_PREV_BAK=1
          echo "error: rollback failed to restore ${BASE}/rules/.previous; backup preserved at ${PREV_RULES_PREV_BAK}" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        else
          PREV_RULES_PREV_BAK=""
        fi
      elif [[ "$HAD_PREV_RULES_PREV" -eq 0 ]] && [[ -e "${BASE}/rules/.previous" || -L "${BASE}/rules/.previous" ]]; then
        if ! rm -f "${BASE}/rules/.previous"; then
          echo "error: rollback failed to remove ${BASE}/rules/.previous" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        fi
      fi
    fi
    if [[ "$MOVED_NEW" -eq 1 ]]; then
      if ! rm -rf "$RT_DIR"; then
        echo "error: rollback failed to remove ${RT_DIR}" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      fi
    fi
    if [[ -n "$BAK_RT" && -d "$BAK_RT" ]]; then
      if [[ -e "$RT_DIR" || -L "$RT_DIR" ]]; then
        echo "error: rollback skipped restoring ${RT_DIR} because target still exists; backup preserved at ${BAK_RT}" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      elif ! mv "$BAK_RT" "$RT_DIR"; then
        echo "error: rollback failed to restore ${RT_DIR}; backup preserved at ${BAK_RT}" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      fi
    fi
    if [[ "$HAD_PREV_CURRENT" -eq 1 && -n "$PREV_CURRENT" ]]; then
      if ! ln -sfn "$PREV_CURRENT" "${BASE}/runtime/current"; then
        echo "error: rollback failed to restore ${BASE}/runtime/current" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      fi
    elif [[ "$HAD_PREV_CURRENT" -eq 0 && ( "$MOVED_NEW" -eq 1 || "$RUNTIME_CUR_ATTEMPTED" -eq 1 ) && -L "${BASE}/runtime/current" ]]; then
      if ! rm -f "${BASE}/runtime/current"; then
        echo "error: rollback failed to remove ${BASE}/runtime/current" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      fi
    fi
  elif [[ -n "$BAK_RT" && -d "$BAK_RT" ]]; then
    rm -rf "$BAK_RT"
  fi
  if [[ "$KEEP_PREV_BAK" -eq 0 && -n "$PREV_RULES_PREV_BAK" && -f "$PREV_RULES_PREV_BAK" ]]; then
    rm -f "$PREV_RULES_PREV_BAK"
  fi
  if [[ "$KEEP_ACTIVE_BAK" -eq 0 && -n "$PREV_ACTIVE_BAK" && -f "$PREV_ACTIVE_BAK" ]]; then
    rm -f "$PREV_ACTIVE_BAK"
  fi
  if [[ "$LOCK_HELD" -eq 1 ]]; then
    rm -f "${LOCK_DIR}/token" 2>/dev/null || true
    if ! rmdir "$LOCK_DIR" 2>/dev/null; then
      echo "error: failed to release lock ${LOCK_DIR}" >&2
      [[ "$rc" -eq 0 ]] && rc=1
    fi
  fi
  return "$rc"
}
trap cleanup EXIT

rewrite_manifest() {
  python3 - "$1" "$2" <<'PY'
import json, re, sys
p, root = sys.argv[1], sys.argv[2].rstrip("/")
d = json.loads(open(p, encoding="utf-8").read())
for v in d["tools"].values():
    v["path"] = root + "/" + re.sub(r"^.*/releases/[^/]+/", "", v["path"])
open(p, "w", encoding="utf-8").write(json.dumps(d, indent=2) + "\n")
PY
}

# Never let a parent shell's old XZHI_RUNTIME_CURRENT/XZHI_RULES_* hijack installer checks.
run_clean_launcher() {
  env -u XZHI_RUNTIME_CURRENT -u XZHI_RULES_CURRENT -u XZHI_RULES_PACK "$@"
}

verify_runtime_doctor() {
  local rt_root="$1"
  local rt_ver="$2"
  run_clean_launcher "${rt_root}/bin/xzhi-launcher" version >/dev/null 2>&1 || "${rt_root}/bin/xzhi" version >/dev/null
  local doc_out
  doc_out="$("${rt_root}/bin/xzhi" doctor --manifest "${rt_root}/manifest.json" --json)"
  python3 - "$doc_out" "${rt_root}/manifest.json" "$rt_ver" <<'PY'
import json, re, sys
d = json.loads(sys.argv[1])
manifest = json.loads(open(sys.argv[2], encoding="utf-8").read())
ver_parts = [int(x) for x in re.split(r"[-+]", sys.argv[3].lstrip("v"))[0].split(".")[:3]]
while len(ver_parts) < 3:
    ver_parts.append(0)
if d.get("manifest", {}).get("status") != "OK":
    raise SystemExit(f"manifest not OK: {d.get('manifest')}")
by_name = {t.get("name"): t for t in d.get("tools", [])}
required = ["jre21", "pmd", "spotless_cli", "archunit_runner"]
if "rulesync" in manifest.get("tools", {}) or tuple(ver_parts) >= (0, 4, 0):
    required.append("rulesync")
for name in required:
    t = by_name.get(name)
    if not (t and t.get("status") == "OK"):
        raise SystemExit(f"{name} not OK: {t}")
print("doctor OK: manifest=OK, " + ", ".join(f"{n}=OK" for n in required))
PY
}

supports_combo_lock() {
  local rt_root="$1"
  local probe_dir="$2"
  mkdir -p "${probe_dir}/rules" "${probe_dir}/.install.lock"
  printf 'probe-expected\n' > "${probe_dir}/.install.lock/token"
  local probe_out
  probe_out="$(XZHI_INSTALL_LOCK_TOKEN=probe-wrong run_clean_launcher "${rt_root}/bin/xzhi-launcher" rules switch --root "${probe_dir}/rules" --version 1.0.0 --json 2>&1 || true)"
  [[ "$probe_out" == *"install_lock_held"* ]]
}

assert_shim_safe() {
  local base_dir="$1"
  if [[ -L "$base_dir" ]]; then
    echo "error: base directory must not be a symlink: ${base_dir}" >&2
    return 2
  fi
  local bin_dir="${base_dir}/bin"
  if [[ -L "$bin_dir" ]]; then
    echo "error: shim directory must not be a symlink: ${bin_dir}" >&2
    return 2
  fi
  if [[ -e "$bin_dir" && ! -d "$bin_dir" ]]; then
    echo "error: shim path exists and is not a directory: ${bin_dir}" >&2
    return 2
  fi
  local shim_path="${bin_dir}/xzhi"
  if [[ -L "$shim_path" || -d "$shim_path" ]]; then
    echo "error: unsupported existing shim target (symlink or directory): ${shim_path}" >&2
    return 2
  fi
}

write_unix_shim() {
  local base_dir="$1"
  assert_shim_safe "$base_dir"
  local bin_dir="${base_dir}/bin"
  mkdir -p "$bin_dir"
  local shim_path="${bin_dir}/xzhi"
  local base_real
  base_real="$(cd "$base_dir" && pwd -P)"
  local quoted_base
  quoted_base="$(python3 -c 'import shlex, sys; print(shlex.quote(sys.argv[1]))' "$base_real")"
  SHIM_TMP="$(mktemp "${bin_dir}/.xzhi.tmp.XXXXXX")"
  cat > "$SHIM_TMP" <<SHIM_HEAD
#!/usr/bin/env bash
set -euo pipefail
# Stable xzhi entrypoint generated by scripts/install.sh.
DEFAULT_BASE=${quoted_base}
SHIM_HEAD
  cat >> "$SHIM_TMP" <<'SHIM_BODY'
BASE="${XZHI_HOME:-${XZHI_BASE:-$DEFAULT_BASE}}"
ACTIVE_JSON="${BASE}/active.json"
COMBO_RT=""
COMBO_RULES=""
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
LAUNCHER="${RT_CURRENT}/bin/xzhi-launcher"
if [[ ! -x "$LAUNCHER" ]]; then
  echo "error: xzhi-launcher not found at ${LAUNCHER}; run bash scripts/install.sh or set XZHI_RUNTIME_CURRENT" >&2
  exit 1
fi
USE_DEFAULT_RULES=1
if [[ $# -gt 0 && "$1" == "rules" ]]; then
  USE_DEFAULT_RULES=0
elif [[ $# -gt 0 && ( "$1" == "setup" || "$1" == "sync" ) ]]; then
  for arg in "${@:2}"; do
    [[ "$arg" == "--" ]] && break
    case "$arg" in
      --uninstall|-uninstall|--uninstall=true|-uninstall=true) USE_DEFAULT_RULES=0 ;;
    esac
  done
fi
if [[ "$USE_DEFAULT_RULES" -eq 1 ]]; then
  for arg in "$@"; do
    [[ "$arg" == "--" ]] && break
    case "$arg" in
      --rules-pack|-rules-pack|--rules-pack=*|-rules-pack=*) USE_DEFAULT_RULES=0 ;;
    esac
  done
fi
if [[ "$USE_DEFAULT_RULES" -eq 1 && -z "${XZHI_RULES_CURRENT+x}" && -z "${XZHI_RULES_PACK+x}" ]]; then
  if [[ -n "$COMBO_RULES" ]]; then
    export XZHI_RULES_PACK="$COMBO_RULES"
  elif [[ -e "${BASE}/rules/current" ]]; then
    export XZHI_RULES_CURRENT="${BASE}/rules/current"
  fi
fi
exec "$LAUNCHER" "$@"
SHIM_BODY
  chmod 0755 "$SHIM_TMP"
  mv -f "$SHIM_TMP" "$shim_path"
  SHIM_TMP=""
}

if [[ "$MODE" == "check" ]]; then
  python3 - "$BASE" "$VER" "$RULES_VER" "$PIN_RT_SHA" "$PIN_RULES_SHA" "$COMPAT_MANIFEST" <<'PY'
import json, os, pathlib, re, shlex, sys
base = pathlib.Path(sys.argv[1])
target_rt, target_ru, pin_rt, pin_ru, cm_path = sys.argv[2:]
active = base / "active.json"

def valid_ver(v):
    return bool(v) and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v)) and ".." not in v and v[0] not in ".-"

def parse_ver_tuple(v):
    core = re.split(r"[-+]", v.lstrip("v"))[0]
    parts = [int(x) for x in core.split(".")[:3] if x.isdigit()]
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts)

cur_rt = ""
cur_ru = ""
cur_mode = "none"
prev_rt = ""
prev_ru = ""

if active.exists() or active.is_symlink():
    if active.is_symlink() or not active.is_file():
        raise SystemExit(f"error: invalid combo state at {active} (expected regular file)")
    d = json.loads(active.read_text(encoding="utf-8"))
    if not isinstance(d, dict) or d.get("schema_version") != 1:
        raise SystemExit(f"error: invalid active.json schema_version at {active}")
    rv, ruv = str(d.get("runtime_version", "")), str(d.get("rules_version", ""))
    rd, rud = str(d.get("runtime_dir", "")), str(d.get("rules_dir", ""))
    if not (valid_ver(rv) and valid_ver(ruv) and rd == f"runtime/releases/{rv}" and rud == f"rules/releases/{ruv}"):
        raise SystemExit(f"error: invalid active.json coordinates at {active}")
    cur_rt, cur_ru, cur_mode = rv, ruv, "combo"
    prev = d.get("previous")
    if isinstance(prev, dict):
        prv, pruv = str(prev.get("runtime_version", "")), str(prev.get("rules_version", ""))
        if valid_ver(prv) and valid_ver(pruv):
            prev_rt, prev_ru = prv, pruv
else:
    rt_link = base / "runtime" / "current"
    ru_link = base / "rules" / "current"
    if rt_link.is_symlink():
        tgt = os.readlink(rt_link)
        if tgt.startswith("releases/"):
            cur_rt = tgt.removeprefix("releases/")
    if ru_link.is_symlink():
        tgt = os.readlink(ru_link)
        if tgt.startswith("releases/"):
            cur_ru = tgt.removeprefix("releases/")
    if cur_rt or cur_ru:
        cur_mode = "legacy"

print("mode: check (read-only)")
print(f"base: {base}")
if cur_mode == "none":
    print("current: not installed")
else:
    suffix = " [legacy]" if cur_mode == "legacy" else ""
    print(f"current: runtime={cur_rt or 'missing'} rules={cur_ru or 'missing'}{suffix}")
print(f"target:  runtime={target_rt} rules={target_ru}")
print(f"sha256_pin: runtime={'pinned' if pin_rt else 'unpinned'} rules={'pinned' if pin_ru else 'unpinned'}")
if prev_rt and prev_ru:
    print(f"previous: runtime={prev_rt} rules={prev_ru} (rollback available: bash scripts/install.sh --rollback)")
if cur_mode == "combo" and parse_ver_tuple(target_rt) < (0, 4, 0):
    print(f"note: target runtime {target_rt} is older than 0.4.0 and will downgrade from combo mode (active.json) to legacy pointer mode")

if cur_rt == target_rt and cur_ru == target_ru:
    print("status: up-to-date")
else:
    print("status: not-installed" if cur_mode == "none" else "status: update-available")
    cmd_parts = []
    if cm_path:
        cmd_parts.append(f"XZHI_COMPAT_MANIFEST={shlex.quote(cm_path)}")
    else:
        cmd_parts.append(f"XZHI_VERSION={shlex.quote(target_rt)}")
        cmd_parts.append(f"XZHI_RULES_VERSION={shlex.quote(target_ru)}")
    if str(base) != os.path.expanduser("~/opt/xzhi"):
        cmd_parts.append(f"XZHI_BASE={shlex.quote(str(base))}")
    cmd_parts.append("bash scripts/install.sh")
    print("Next: " + " ".join(cmd_parts))
PY
  exit 0
fi

if [[ "$MODE" == "rollback" ]]; then
  if [[ -L "$BASE" ]]; then
    echo "error: base directory must not be a symlink: ${BASE}" >&2
    exit 2
  fi
  if [[ ! -d "$BASE" ]]; then
    echo "error: install base not found: ${BASE}" >&2
    exit 2
  fi
  if ! mkdir "$LOCK_DIR" 2>/dev/null; then
    echo "error: another install/activation holds ${LOCK_DIR}" >&2
    exit 2
  fi
  LOCK_HELD=1
  LOCK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  printf '%s\n' "$LOCK_TOKEN" > "${LOCK_DIR}/token"

  if [[ ! -e "$ACTIVE_FILE" && ! -L "$ACTIVE_FILE" ]]; then
    echo "error: ${ACTIVE_FILE} not found; combo rollback requires active.json" >&2
    exit 2
  fi
  if [[ -L "$ACTIVE_FILE" || ! -f "$ACTIVE_FILE" ]]; then
    echo "error: unsupported combo state at ${ACTIVE_FILE} (expected regular file)" >&2
    exit 2
  fi

  PARSED_RB="$(python3 - "$ACTIVE_FILE" "$BASE" <<'PY'
import json, pathlib, re, shlex, sys
active_path = pathlib.Path(sys.argv[1])
base = pathlib.Path(sys.argv[2])
d = json.loads(active_path.read_text(encoding="utf-8"))
if not isinstance(d, dict) or d.get("schema_version") != 1:
    raise SystemExit("error: invalid active.json schema_version")
ok = lambda v: bool(v) and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v)) and ".." not in v and v[0] not in ".-"
def parse_entry(e, label):
    if not isinstance(e, dict):
        raise SystemExit(f"error: missing or invalid {label} entry in active.json")
    rv, ruv = str(e.get("runtime_version", "")), str(e.get("rules_version", ""))
    rd, rud = str(e.get("runtime_dir", "")), str(e.get("rules_dir", ""))
    if not (ok(rv) and ok(ruv) and rd == f"runtime/releases/{rv}" and rud == f"rules/releases/{ruv}"):
        raise SystemExit(f"error: invalid {label} coordinates in active.json")
    return rv, ruv, rd, rud

cur_rv, cur_ruv, cur_rd, cur_rud = parse_entry(d, "current")
if "previous" not in d or d["previous"] is None:
    raise SystemExit("error: no previous combo recorded in active.json; nothing to rollback")
prev_rv, prev_ruv, prev_rd, prev_rud = parse_entry(d["previous"], "previous")
if prev_rd == cur_rd and prev_rud == cur_rud:
    raise SystemExit("error: active.json previous matches current; nothing to rollback")

def reject_symlink_chain(root, rel_parts, label):
    cur = root
    if cur.is_symlink():
        raise SystemExit(f"error: rollback {label} base must not be symlink: {cur}")
    for part in rel_parts:
        cur = cur / part
        if cur.is_symlink():
            raise SystemExit(f"error: rollback {label} path must not contain symlink: {cur}")
    return cur

prev_launcher = reject_symlink_chain(base, ("runtime", "releases", prev_rv, "bin", "xzhi-launcher"), "runtime")
prev_xzhi = reject_symlink_chain(base, ("runtime", "releases", prev_rv, "bin", "xzhi"), "runtime")
prev_manifest = reject_symlink_chain(base, ("runtime", "releases", prev_rv, "manifest.json"), "runtime")
prev_rules = reject_symlink_chain(base, ("rules", "releases", prev_ruv), "rules")
prev_rules_manifest = reject_symlink_chain(base, ("rules", "releases", prev_ruv, "rules-manifest.json"), "rules")

if not prev_launcher.is_file():
    raise SystemExit(f"error: previous runtime launcher missing at {prev_launcher}")
if not prev_xzhi.is_file():
    raise SystemExit(f"error: previous runtime binary missing at {prev_xzhi}")
if not prev_manifest.is_file():
    raise SystemExit(f"error: previous runtime manifest missing at {prev_manifest}")
if not prev_rules.is_dir() or not prev_rules_manifest.is_file():
    raise SystemExit(f"error: previous rules pack incomplete at {prev_rules}")

for k, v in (
    ("RB_CUR_RT_VER", cur_rv),
    ("RB_CUR_RULES_VER", cur_ruv),
    ("RB_PREV_RT_VER", prev_rv),
    ("RB_PREV_RULES_VER", prev_ruv),
    ("RB_PREV_RT_DIR", str(base / prev_rd)),
):
    print(f"{k}={shlex.quote(v)}")
PY
)"
  eval "$PARSED_RB"

  echo "[1/2] Verifying rollback target runtime (${RB_PREV_RT_VER}) and rules pack v${RB_PREV_RULES_VER}..."
  assert_shim_safe "$BASE"
  RB_PREV_RT_REAL="$(cd "$RB_PREV_RT_DIR" && pwd -P)"
  verify_runtime_doctor "$RB_PREV_RT_REAL" "$RB_PREV_RT_VER"

  echo "[2/2] Switching active pointers to runtime (${RB_PREV_RT_VER}) and rules pack v${RB_PREV_RULES_VER}..."
  HAD_PREV_ACTIVE_JSON=1
  PREV_ACTIVE_BAK="$(mktemp "${BASE}/.active.json.bak.XXXXXX")"
  cp -p "$ACTIVE_FILE" "$PREV_ACTIVE_BAK"
  if [[ -L "${BASE}/runtime/current" ]]; then
    HAD_PREV_CURRENT=1
    PREV_CURRENT="$(readlink "${BASE}/runtime/current")"
  fi
  RULES_CUR_LINK="${BASE}/rules/current"
  RULES_PREV_FILE="${BASE}/rules/.previous"
  if [[ -L "$RULES_CUR_LINK" ]]; then
    HAD_PREV_RULES_CUR=1
    PREV_RULES_CUR="$(readlink "$RULES_CUR_LINK")"
  elif [[ -e "$RULES_CUR_LINK" ]]; then
    echo "error: unsupported rules state at ${RULES_CUR_LINK} (expected symlink)" >&2
    exit 2
  fi
  if [[ -f "$RULES_PREV_FILE" && ! -L "$RULES_PREV_FILE" ]]; then
    HAD_PREV_RULES_PREV=1
    PREV_RULES_PREV_BAK="$(mktemp "${BASE}/rules/.previous.bak.XXXXXX")"
    cp -p "$RULES_PREV_FILE" "$PREV_RULES_PREV_BAK"
  elif [[ -e "$RULES_PREV_FILE" || -L "$RULES_PREV_FILE" ]]; then
    echo "error: unsupported rules state at ${RULES_PREV_FILE} (expected regular file)" >&2
    exit 2
  fi

  RUNTIME_CUR_ATTEMPTED=1
  ln -sfn "releases/${RB_PREV_RT_VER}" "${BASE}/runtime/current"
  RULES_ATTEMPTED=1
  XZHI_INSTALL_LOCK_TOKEN="$LOCK_TOKEN" run_clean_launcher "${RB_PREV_RT_REAL}/bin/xzhi-launcher" rules switch \
    --root "${BASE}/rules" \
    --version "$RB_PREV_RULES_VER" \
    --json >/dev/null

  DL="$(mktemp -d "${TMPDIR:-/tmp}/xzhi-rb.XXXXXX")"
  if supports_combo_lock "$RB_PREV_RT_REAL" "${DL}/combo-probe"; then
    ACTIVE_TMP="${BASE}/.active.json.tmp.$$"
    python3 - "$ACTIVE_TMP" "$RB_PREV_RT_VER" "$RB_PREV_RULES_VER" "$RB_CUR_RT_VER" "$RB_CUR_RULES_VER" <<'PY'
import json, pathlib, sys
out, rt_ver, ru_ver, old_rt, old_ru = sys.argv[1:]
combo = {
    "schema_version": 1,
    "runtime_version": rt_ver,
    "rules_version": ru_ver,
    "runtime_dir": f"runtime/releases/{rt_ver}",
    "rules_dir": f"rules/releases/{ru_ver}",
    "previous": {
        "runtime_version": old_rt,
        "rules_version": old_ru,
        "runtime_dir": f"runtime/releases/{old_rt}",
        "rules_dir": f"rules/releases/{old_ru}",
    },
}
pathlib.Path(out).write_text(json.dumps(combo, indent=2) + "\n", encoding="utf-8")
PY
    ACTIVE_ATTEMPTED=1
    mv -f "$ACTIVE_TMP" "$ACTIVE_FILE"
    ACTIVE_TMP=""
  else
    ACTIVE_ATTEMPTED=1
    rm -f "$ACTIVE_FILE"
    echo "note: runtime ${RB_PREV_RT_VER} does not support combo-lock sync; using legacy pointer mode."
  fi
  COMMITTED=1
  write_unix_shim "$BASE"
  echo "Rollback complete! Active combo: runtime=${RB_PREV_RT_VER}, rules=${RB_PREV_RULES_VER}"
  exit 0
fi

DL="$(mktemp -d "${TMPDIR:-/tmp}/xzhi-dl.XXXXXX")"

if [[ -n "$OFFLINE_DIR" ]]; then
  echo "[1/5] Copying offline runtime (${RT_PKG}) and rules (${RULES_PKG}) from ${OFFLINE_DIR}..."
  cp -f "${OFFLINE_DIR}/${RT_PKG}" "${DL}/${RT_PKG}"
  cp -f "${OFFLINE_DIR}/${RT_PKG}.sha256" "${DL}/${RT_PKG}.sha256"
  cp -f "${OFFLINE_DIR}/${RULES_PKG}" "${DL}/${RULES_PKG}"
  cp -f "${OFFLINE_DIR}/${RULES_PKG}.sha256" "${DL}/${RULES_PKG}.sha256"
else
  echo "[1/5] Downloading runtime (${RT_PKG}) and rules (${RULES_PKG})..."
  curl -fsSL -o "${DL}/${RT_PKG}" "${RT_URL}/${RT_PKG}"
  curl -fsSL -o "${DL}/${RT_PKG}.sha256" "${RT_URL}/${RT_PKG}.sha256"
  curl -fsSL -o "${DL}/${RULES_PKG}" "${RULES_URL}/${RULES_PKG}"
  curl -fsSL -o "${DL}/${RULES_PKG}.sha256" "${RULES_URL}/${RULES_PKG}.sha256"
fi

echo "[2/5] Verifying SHA-256 checksums..."
(
  cd "$DL"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${RT_PKG}.sha256" "${RULES_PKG}.sha256"
  else
    shasum -a 256 -c "${RT_PKG}.sha256" "${RULES_PKG}.sha256"
  fi
)
if [[ -n "$PIN_RT_SHA" || -n "$PIN_RULES_SHA" ]]; then
  python3 - "$DL" "$RT_PKG" "$PIN_RT_SHA" "$RULES_PKG" "$PIN_RULES_SHA" <<'PY'
import hashlib, pathlib, sys
dl, rt, pin_rt, ru, pin_ru = sys.argv[1:]
for name, pin in ((rt, pin_rt), (ru, pin_ru)):
    if not pin:
        continue
    got = hashlib.file_digest((pathlib.Path(dl) / name).open("rb"), "sha256").hexdigest()
    if got != pin:
        raise SystemExit(f"error: {name} sha256 {got} != compat manifest {pin}")
PY
fi

echo "[3/5] Staging runtime for ${VER}..."
mkdir -p "${BASE}/runtime/releases" "${BASE}/rules"
STAGE_RT="$(mktemp -d "${BASE}/runtime/releases/.${VER}.staging.XXXXXX")"
tar -xzf "${DL}/${RT_PKG}" -C "$STAGE_RT" --strip-components=1
STAGE_REAL="$(cd "$STAGE_RT" && pwd -P)"
rewrite_manifest "${STAGE_RT}/manifest.json" "$STAGE_REAL"

echo "[4/5] Running doctor and rules dry-run before activation..."
verify_runtime_doctor "$STAGE_REAL" "$VER"
"${STAGE_REAL}/bin/xzhi" rules install \
  --archive "${DL}/${RULES_PKG}" \
  --sha256-file "${DL}/${RULES_PKG}.sha256" \
  --root "${BASE}/rules" \
  --dry-run \
  --json >/dev/null

echo "[5/5] Activating runtime (${VER}) and rules pack v${RULES_VER}..."
assert_shim_safe "$BASE"
# Acquire root-level lock so concurrent installs and rules CLI never interleave pointers.
if ! mkdir "$LOCK_DIR" 2>/dev/null; then
  echo "error: another install/activation holds ${LOCK_DIR}" >&2
  exit 2
fi
LOCK_HELD=1
LOCK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
printf '%s\n' "$LOCK_TOKEN" > "${LOCK_DIR}/token"
# Install rules without activating first; this also drains any in-flight rules CLI on .state.lock.
XZHI_INSTALL_LOCK_TOKEN="$LOCK_TOKEN" run_clean_launcher "${STAGE_REAL}/bin/xzhi-launcher" rules install \
  --archive "${DL}/${RULES_PKG}" \
  --sha256-file "${DL}/${RULES_PKG}.sha256" \
  --root "${BASE}/rules" \
  --apply \
  --json >/dev/null
if [[ -f "$ACTIVE_FILE" && ! -L "$ACTIVE_FILE" ]]; then
  HAD_PREV_ACTIVE_JSON=1
  PREV_ACTIVE_BAK="$(mktemp "${BASE}/.active.json.bak.XXXXXX")"
  cp -p "$ACTIVE_FILE" "$PREV_ACTIVE_BAK"
elif [[ -e "$ACTIVE_FILE" || -L "$ACTIVE_FILE" ]]; then
  echo "error: unsupported combo state at ${ACTIVE_FILE} (expected regular file)" >&2
  exit 2
fi
if [[ -L "${BASE}/runtime/current" ]]; then
  HAD_PREV_CURRENT=1
  PREV_CURRENT="$(readlink "${BASE}/runtime/current")"
fi
RULES_CUR_LINK="${BASE}/rules/current"
RULES_PREV_FILE="${BASE}/rules/.previous"
if [[ -L "$RULES_CUR_LINK" ]]; then
  HAD_PREV_RULES_CUR=1
  PREV_RULES_CUR="$(readlink "$RULES_CUR_LINK")"
elif [[ -e "$RULES_CUR_LINK" ]]; then
  echo "error: unsupported rules state at ${RULES_CUR_LINK} (expected symlink)" >&2
  exit 2
fi
if [[ -f "$RULES_PREV_FILE" && ! -L "$RULES_PREV_FILE" ]]; then
  HAD_PREV_RULES_PREV=1
  PREV_RULES_PREV_BAK="$(mktemp "${BASE}/rules/.previous.bak.XXXXXX")"
  cp -p "$RULES_PREV_FILE" "$PREV_RULES_PREV_BAK"
elif [[ -e "$RULES_PREV_FILE" || -L "$RULES_PREV_FILE" ]]; then
  echo "error: unsupported rules state at ${RULES_PREV_FILE} (expected regular file)" >&2
  exit 2
fi
if [[ -d "$RT_DIR" ]]; then
  BAK_RT="${BASE}/runtime/releases/.${VER}.bak.$$"
  mv "$RT_DIR" "$BAK_RT"
fi
mv "$STAGE_RT" "$RT_DIR"
MOVED_NEW=1
STAGE_RT=""
RT_REAL="$(cd "$RT_DIR" && pwd -P)"
rewrite_manifest "${RT_DIR}/manifest.json" "$RT_REAL"
ln -sfn "releases/${VER}" "${BASE}/runtime/current"
RULES_ATTEMPTED=1
XZHI_INSTALL_LOCK_TOKEN="$LOCK_TOKEN" run_clean_launcher "${RT_REAL}/bin/xzhi-launcher" rules switch \
  --root "${BASE}/rules" \
  --version "$RULES_VER" \
  --json >/dev/null
# Only enable combo mode when the installed runtime enforces the combo-lock protocol.
if supports_combo_lock "$RT_REAL" "${DL}/combo-probe"; then
  ACTIVE_TMP="${BASE}/.active.json.tmp.$$"
  python3 - "$ACTIVE_TMP" "$VER" "$RULES_VER" "$PREV_ACTIVE_BAK" "$PREV_CURRENT" "$PREV_RULES_CUR" <<'PY'
import json, pathlib, re, sys
out, rt_ver, ru_ver, prev_bak, prev_rt_link, prev_ru_link = sys.argv[1:]
combo = {
    "schema_version": 1,
    "runtime_version": rt_ver,
    "rules_version": ru_ver,
    "runtime_dir": f"runtime/releases/{rt_ver}",
    "rules_dir": f"rules/releases/{ru_ver}",
}
def valid_entry(e):
    if not isinstance(e, dict):
        return None
    rv, ruv = str(e.get("runtime_version", "")), str(e.get("rules_version", ""))
    rd, rud = str(e.get("runtime_dir", "")), str(e.get("rules_dir", ""))
    ok = lambda v: bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v)) and ".." not in v and v[0] not in ".-"
    if not (ok(rv) and ok(ruv) and rd == f"runtime/releases/{rv}" and rud == f"rules/releases/{ruv}"):
        return None
    return {"runtime_version": rv, "rules_version": ruv, "runtime_dir": rd, "rules_dir": rud}
prev = None
if prev_bak and pathlib.Path(prev_bak).is_file():
    old = json.loads(pathlib.Path(prev_bak).read_text(encoding="utf-8"))
    old_entry = valid_entry(old)
    if old_entry:
        if old_entry["runtime_dir"] != combo["runtime_dir"] or old_entry["rules_dir"] != combo["rules_dir"]:
            prev = old_entry
        else:
            prev = valid_entry(old.get("previous"))
elif prev_rt_link.startswith("releases/") and prev_ru_link.startswith("releases/"):
    cand = valid_entry({
        "runtime_version": prev_rt_link.removeprefix("releases/"),
        "rules_version": prev_ru_link.removeprefix("releases/"),
        "runtime_dir": "runtime/" + prev_rt_link,
        "rules_dir": "rules/" + prev_ru_link,
    })
    if cand:
        prev = cand
if prev and (prev["runtime_dir"] != combo["runtime_dir"] or prev["rules_dir"] != combo["rules_dir"]):
    combo["previous"] = prev
pathlib.Path(out).write_text(json.dumps(combo, indent=2) + "\n", encoding="utf-8")
PY
  ACTIVE_ATTEMPTED=1
  mv -f "$ACTIVE_TMP" "$ACTIVE_FILE"
  ACTIVE_TMP=""
else
  if [[ "$HAD_PREV_ACTIVE_JSON" -eq 1 ]]; then
    ACTIVE_ATTEMPTED=1
    rm -f "$ACTIVE_FILE"
  fi
  echo "note: runtime ${VER} does not support combo-lock sync; using legacy pointer mode."
fi
COMMITTED=1
write_unix_shim "$BASE"

cat <<EOF

Done! Add this line to your ~/.zshrc or ~/.bashrc (optional: export XZHI_HOME="${BASE}"):

  export PATH="${BASE}/bin:\$PATH"

Next step (preview first, then apply):
  xzhi setup --repo /path/to/your-repo --dry-run
  xzhi setup --repo /path/to/your-repo --apply

Upgrade preview / rollback:
  bash scripts/install.sh --check
  bash scripts/install.sh --rollback
EOF
