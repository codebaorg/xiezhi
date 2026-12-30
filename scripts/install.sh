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
import json, re, shlex, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
plat = sys.argv[2]
WIN_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)", re.IGNORECASE)
def valid_ver(v):
    return (
        type(v) is str
        and 1 <= len(v) <= 64
        and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v))
        and ".." not in v
        and v[0] not in ".-"
        and v[-1] != "."
        and WIN_RESERVED.match(v) is None
    )
def req_opt_str(obj, key):
    val = obj.get(key)
    if val is None:
        return ""
    if type(val) is not str:
        raise SystemExit(f"error: compat manifest field {key} must be a string")
    return val
if not isinstance(d, dict) or type(d.get("schema_version")) is not int or d.get("schema_version") != 1:
    raise SystemExit("error: unsupported compat manifest schema_version")
rt_ver = req_opt_str(d, "runtime_version")
ru_ver = req_opt_str(d, "rules_version")
if rt_ver and not valid_ver(rt_ver):
    raise SystemExit(f"error: invalid compat manifest runtime_version: {rt_ver}")
if ru_ver and not valid_ver(ru_ver):
    raise SystemExit(f"error: invalid compat manifest rules_version: {ru_ver}")
rt_url = req_opt_str(d, "runtime_base_url")
ru_url = req_opt_str(d, "rules_base_url")
ru_sha = req_opt_str(d, "rules_sha256")
rt_shas = d.get("runtime_sha256")
rt_sha = ""
if rt_shas is not None:
    if not isinstance(rt_shas, dict):
        raise SystemExit("error: compat manifest runtime_sha256 must be an object")
    rt_sha = req_opt_str(rt_shas, plat)
for k, v in (
    ("M_RT_VER", rt_ver),
    ("M_RULES_VER", ru_ver),
    ("M_RT_URL", rt_url),
    ("M_RULES_URL", ru_url),
    ("M_RT_SHA", rt_sha),
    ("M_RULES_SHA", ru_sha),
):
    print(f"{k}={shlex.quote(v)}")
PY
)"
  eval "$PARSED_CM"
fi

VER="${XZHI_VERSION:-${M_RT_VER:-0.3.8}}"
RULES_VER="${XZHI_RULES_VERSION:-${M_RULES_VER:-2026.12.1}}"
python3 - "$VER" "$RULES_VER" <<'PY'
import re, sys
WIN_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)", re.IGNORECASE)
def valid_ver(v):
    return (
        type(v) is str
        and 1 <= len(v) <= 64
        and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v))
        and ".." not in v
        and v[0] not in ".-"
        and v[-1] != "."
        and WIN_RESERVED.match(v) is None
    )
for label, val in (("runtime version", sys.argv[1]), ("rules version", sys.argv[2])):
    if not valid_ver(val):
        raise SystemExit(f"error: invalid {label}: {val}")
PY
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
STAGE_DEV=""
STAGE_INO=""
BAK_RT=""
BAK_RT_DIR=""
SHIM_TMP=""
HAD_PREV_SHIM=0
PREV_SHIM_BAK=""
KEEP_SHIM_BAK=0
SHIM_ATTEMPTED=0
RT_DIR="${BASE}/runtime/releases/${VER}"
LOCK_DIR="${BASE}/.install.lock"
LOCK_HELD=0
LOCK_ARMED=0
LOCK_TOKEN=""
IN_CRITICAL=0
INTERRUPTED_RC=0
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

replace_symlink_atomic() {
  python3 - "$1" "$2" <<'PY'
import os, pathlib, secrets, signal, sys
target, dst = sys.argv[1], pathlib.Path(sys.argv[2])
parent = dst.parent
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGHUP})
for _ in range(16):
    tmp = parent / f".{dst.name}.lnk.{secrets.token_hex(6)}"
    try:
        os.symlink(target, tmp)
        break
    except FileExistsError:
        continue
else:
    raise SystemExit(f"error: failed to allocate temp symlink in {parent}")
try:
    os.replace(tmp, dst)
except BaseException:
    try:
        os.unlink(tmp)
    except OSError:
        pass
    raise
PY
}

replace_file_atomic() {
  python3 - "$1" "$2" <<'PY'
import os, sys
os.replace(sys.argv[1], sys.argv[2])
PY
}

cleanup() {
  local rc=$?
  set +e
  if [[ -n "$DL" && -d "$DL" ]]; then rm -rf "$DL"; fi
  if [[ -n "$STAGE_RT" && -d "$STAGE_RT" ]]; then rm -rf "$STAGE_RT"; fi
  if [[ -n "$ACTIVE_TMP" && -f "$ACTIVE_TMP" ]]; then rm -f "$ACTIVE_TMP"; fi
  if [[ -n "$SHIM_TMP" && -f "$SHIM_TMP" ]]; then rm -f "$SHIM_TMP"; fi
  if [[ "$COMMITTED" -eq 0 ]]; then
    if [[ "$SHIM_ATTEMPTED" -eq 1 ]]; then
      if [[ "$HAD_PREV_SHIM" -eq 1 && -n "$PREV_SHIM_BAK" && -f "$PREV_SHIM_BAK" ]]; then
        if ! replace_file_atomic "$PREV_SHIM_BAK" "${BASE}/bin/xzhi"; then
          KEEP_SHIM_BAK=1
          echo "error: rollback failed to restore ${BASE}/bin/xzhi; backup preserved at ${PREV_SHIM_BAK}" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        else
          PREV_SHIM_BAK=""
        fi
      elif [[ "$HAD_PREV_SHIM" -eq 0 ]] && [[ -e "${BASE}/bin/xzhi" || -L "${BASE}/bin/xzhi" ]]; then
        if ! rm -f "${BASE}/bin/xzhi"; then
          echo "error: rollback failed to remove ${BASE}/bin/xzhi" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        fi
      fi
    fi
    if [[ "$ACTIVE_ATTEMPTED" -eq 1 ]]; then
      if [[ "$HAD_PREV_ACTIVE_JSON" -eq 1 && -n "$PREV_ACTIVE_BAK" && -f "$PREV_ACTIVE_BAK" ]]; then
        if ! replace_file_atomic "$PREV_ACTIVE_BAK" "$ACTIVE_FILE"; then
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
        if ! replace_symlink_atomic "$PREV_RULES_CUR" "${BASE}/rules/current"; then
          echo "error: rollback failed to restore ${BASE}/rules/current" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        fi
      elif [[ -L "${BASE}/rules/current" ]]; then
        if ! rm -f "${BASE}/rules/current"; then
          echo "error: rollback failed to remove ${BASE}/rules/current" >&2
          [[ "$rc" -eq 0 ]] && rc=1
        fi
      fi
      if [[ "$HAD_PREV_RULES_PREV" -eq 1 && -n "$PREV_RULES_PREV_BAK" && -f "$PREV_RULES_PREV_BAK" ]]; then
        if ! replace_file_atomic "$PREV_RULES_PREV_BAK" "${BASE}/rules/.previous"; then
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
    local rt_is_new=0
    if [[ "$MOVED_NEW" -eq 1 ]]; then
      rt_is_new=1
    elif [[ -n "$STAGE_DEV" && -n "$STAGE_INO" && -d "$RT_DIR" && ! -L "$RT_DIR" ]]; then
      if python3 - "$RT_DIR" "$STAGE_DEV" "$STAGE_INO" <<'PY' 2>/dev/null
import os, sys
st = os.lstat(sys.argv[1])
sys.exit(0 if (str(st.st_dev) == sys.argv[2] and str(st.st_ino) == sys.argv[3]) else 1)
PY
      then
        rt_is_new=1
      fi
    fi
    if [[ "$rt_is_new" -eq 1 ]]; then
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
      else
        if [[ -n "$BAK_RT_DIR" && -d "$BAK_RT_DIR" ]]; then rmdir "$BAK_RT_DIR" 2>/dev/null || true; fi
      fi
    elif [[ -n "$BAK_RT_DIR" && -d "$BAK_RT_DIR" ]]; then
      rmdir "$BAK_RT_DIR" 2>/dev/null || true
    fi
    if [[ "$HAD_PREV_CURRENT" -eq 1 && -n "$PREV_CURRENT" ]]; then
      if ! replace_symlink_atomic "$PREV_CURRENT" "${BASE}/runtime/current"; then
        echo "error: rollback failed to restore ${BASE}/runtime/current" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      fi
    elif [[ "$HAD_PREV_CURRENT" -eq 0 && ( "$rt_is_new" -eq 1 || "$RUNTIME_CUR_ATTEMPTED" -eq 1 ) && -L "${BASE}/runtime/current" ]]; then
      if ! rm -f "${BASE}/runtime/current"; then
        echo "error: rollback failed to remove ${BASE}/runtime/current" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      fi
    fi
  elif [[ -n "$BAK_RT_DIR" && -d "$BAK_RT_DIR" ]]; then
    rm -rf "$BAK_RT_DIR"
  elif [[ -n "$BAK_RT" && -d "$BAK_RT" ]]; then
    rm -rf "$BAK_RT"
  fi
  if [[ "$KEEP_SHIM_BAK" -eq 0 && -n "$PREV_SHIM_BAK" && -f "$PREV_SHIM_BAK" ]]; then
    rm -f "$PREV_SHIM_BAK"
  fi
  if [[ "$KEEP_PREV_BAK" -eq 0 && -n "$PREV_RULES_PREV_BAK" && -f "$PREV_RULES_PREV_BAK" ]]; then
    rm -f "$PREV_RULES_PREV_BAK"
  fi
  if [[ "$KEEP_ACTIVE_BAK" -eq 0 && -n "$PREV_ACTIVE_BAK" && -f "$PREV_ACTIVE_BAK" ]]; then
    rm -f "$PREV_ACTIVE_BAK"
  fi
  if [[ "$LOCK_HELD" -eq 1 || "$LOCK_ARMED" -eq 1 ]]; then
    local owned=0
    if [[ -n "$LOCK_TOKEN" && -f "${LOCK_DIR}/token" && "$(cat "${LOCK_DIR}/token" 2>/dev/null)" == "$LOCK_TOKEN" ]]; then
      owned=1
    elif [[ "$LOCK_HELD" -eq 1 && -f "${LOCK_DIR}/pid" && "$(cat "${LOCK_DIR}/pid" 2>/dev/null)" == "$$" ]]; then
      owned=1
    fi
    if [[ "$owned" -eq 1 ]]; then
      rm -f "${LOCK_DIR}/token" "${LOCK_DIR}/pid" 2>/dev/null || true
      if ! rmdir "$LOCK_DIR" 2>/dev/null; then
        echo "error: failed to release lock ${LOCK_DIR}" >&2
        [[ "$rc" -eq 0 ]] && rc=1
      fi
    fi
  fi
  return "$rc"
}
on_signal() {
  local sig_rc="$1"
  if [[ "$IN_CRITICAL" -eq 1 ]]; then
    INTERRUPTED_RC="$sig_rc"
    return 0
  fi
  exit "$sig_rc"
}
begin_critical() { IN_CRITICAL=1; }
end_critical() {
  IN_CRITICAL=0
  if [[ "$INTERRUPTED_RC" -ne 0 ]]; then
    exit "$INTERRUPTED_RC"
  fi
}
acquire_install_lock() {
  LOCK_TOKEN="$(python3 -c 'import secrets; print(secrets.token_hex(16))')"
  begin_critical
  LOCK_ARMED=1
  if ! python3 - "$LOCK_DIR" "$$" "$LOCK_TOKEN" <<'PY'
import errno, os, signal, sys
lock_dir, pid_str, token = sys.argv[1], sys.argv[2], sys.argv[3]
sigs = {signal.SIGTERM, signal.SIGINT, signal.SIGHUP}
signal.pthread_sigmask(signal.SIG_BLOCK, sigs)
created = False
try:
    try:
        os.mkdir(lock_dir)
        created = True
    except FileExistsError:
        sys.stderr.write(f"error: another install/activation holds {lock_dir}\n")
        sys.exit(2)
    for name, val in (("pid", pid_str), ("token", token)):
        fd = os.open(os.path.join(lock_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            os.write(fd, (val + "\n").encode("utf-8"))
        finally:
            os.close(fd)
except SystemExit:
    raise
except BaseException as e:
    if created:
        for name in ("token", "pid"):
            try:
                os.unlink(os.path.join(lock_dir, name))
            except OSError:
                pass
        try:
            os.rmdir(lock_dir)
        except OSError:
            pass
    sys.stderr.write(f"error: failed to initialize lock {lock_dir}: {e}\n")
    sys.exit(2)
PY
  then
    end_critical
    exit 2
  fi
  LOCK_HELD=1
  end_critical
}

assert_live_file_identity() {
  python3 - "$1" "$2" "$3" <<'PY'
import os, pathlib, stat, sys
p = pathlib.Path(sys.argv[1])
want_dev, want_ino = int(sys.argv[2]), int(sys.argv[3])
cur = pathlib.Path("/")
for seg in [s for s in p.parent.parts[1:] if s]:
    cur = cur / seg
    st = os.lstat(cur)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"error: live path rejected (symlink/non-dir) at {cur}")
dfd = os.open(str(p.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    ffd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        st = os.fstat(ffd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (want_dev, want_ino) or os.path.realpath(str(p)) != str(p):
            raise SystemExit(f"error: live executable identity changed at {p}")
    finally:
        os.close(ffd)
finally:
    os.close(dfd)
PY
}

run_pinned_launcher_with_identity() {
  python3 - "$@" <<'PY'
import os, pathlib, stat, subprocess, sys
p = pathlib.Path(sys.argv[1])
want_dev, want_ino, lock_token = int(sys.argv[2]), int(sys.argv[3]), sys.argv[4]
cmd_args = sys.argv[5:]
cur = pathlib.Path("/")
for seg in [s for s in p.parent.parts[1:] if s]:
    cur = cur / seg
    st = os.lstat(cur)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"error: live path rejected (symlink/non-dir) at {cur}")
dfd = os.open(str(p.parent), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
try:
    ffd = os.open(p.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dfd)
    try:
        st = os.fstat(ffd)
        if not stat.S_ISREG(st.st_mode) or (st.st_dev, st.st_ino) != (want_dev, want_ino) or os.path.realpath(str(p)) != str(p):
            raise SystemExit(f"error: live executable identity changed at {p}")
        env = {k: v for k, v in os.environ.items() if k not in ("XZHI_RUNTIME_CURRENT", "XZHI_RULES_CURRENT", "XZHI_RULES_PACK")}
        if lock_token:
            env["XZHI_INSTALL_LOCK_TOKEN"] = lock_token
        if sys.platform.startswith("linux") and os.path.isdir("/proc/self/fd"):
            res = subprocess.run([f"/proc/self/fd/{ffd}", *cmd_args], env=env, pass_fds=(ffd,))
        else:
            # macOS lacks /proc/self/fd and fexecve; launch verified live path immediately after live-chain check.
            res = subprocess.run([str(p), *cmd_args], env=env)
        sys.exit(res.returncode)
    finally:
        os.close(ffd)
finally:
    os.close(dfd)
PY
}
trap cleanup EXIT
trap 'on_signal 130' INT
trap 'on_signal 143' TERM
trap 'on_signal 129' HUP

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

supports_setup_cmd() {
  local rt_root="$1"
  run_clean_launcher "${rt_root}/bin/xzhi-launcher" setup --help >/dev/null 2>&1
}

assert_no_symlink_ancestors() {
  local target_path="$1"
  local require_exists="${2:-1}"
  python3 - "$target_path" "$require_exists" <<'PY'
import errno, os, pathlib, stat, sys
raw, req = sys.argv[1], sys.argv[2] == "1"
if not raw or "\x00" in raw:
    raise SystemExit(f"error: invalid base path: {raw!r}")
p = pathlib.Path(raw)
if not p.is_absolute():
    p = pathlib.Path.cwd() / p
parts = [seg for seg in p.parts[1:] if seg]
if any(seg in (".", "..") for seg in parts):
    raise SystemExit(f"error: base path must not contain traversal segments: {raw}")
cur = pathlib.Path("/")
for seg in parts:
    cur = cur / seg
    try:
        st = os.lstat(cur)
    except OSError as e:
        if e.errno == errno.ENOENT and not req:
            break
        raise SystemExit(f"error: base path rejected (missing or inaccessible) at {cur}: {e}")
    if stat.S_ISLNK(st.st_mode):
        raise SystemExit(f"error: base path must not contain symlink: {cur}")
    if not stat.S_ISDIR(st.st_mode):
        raise SystemExit(f"error: base path component is not a directory: {cur}")
if req:
    fd = os.open(str(cur), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.path.realpath(str(cur)) != str(cur):
            raise SystemExit(f"error: base path contains symlink in ancestor chain: {cur}")
    finally:
        os.close(fd)
PY
}

assert_shim_safe() {
  local base_dir="$1"
  assert_no_symlink_ancestors "$base_dir" 1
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

stage_unix_shim() {
  local base_dir="$1"
  assert_shim_safe "$base_dir"
  local bin_dir="${base_dir}/bin"
  mkdir -p "$bin_dir"
  local shim_path="${bin_dir}/xzhi"
  if [[ -f "$shim_path" && ! -L "$shim_path" ]]; then
    HAD_PREV_SHIM=1
    PREV_SHIM_BAK="$(mktemp "${bin_dir}/.xzhi.bak.XXXXXX")"
    cp -p "$shim_path" "$PREV_SHIM_BAK"
  fi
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
# Pass code via -c so fd 0 (stdin) stays untouched for pre-push and agent hook payloads.
exec python3 -c '
import errno, json, os, pathlib, re, stat, sys

base_raw = sys.argv[1]
argv = sys.argv[2:]
env = dict(os.environ)

WIN_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)", re.IGNORECASE)

def valid_version(v):
    return (
        type(v) is str
        and 1 <= len(v) <= 64
        and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v))
        and ".." not in v
        and v[0] not in ".-"
        and v[-1] != "."
        and WIN_RESERVED.match(v) is None
    )

def open_dir_from_root(path_str, label):
    if not path_str or "\x00" in path_str:
        raise SystemExit(f"error: invalid {label} path")
    p = pathlib.Path(path_str)
    if not p.is_absolute():
        raise SystemExit(f"error: {label} path must be absolute: {path_str}")
    parts = [seg for seg in p.parts[1:] if seg]
    if any(seg in (".", "..") for seg in parts):
        raise SystemExit(f"error: {label} path contains traversal segment: {path_str}")
    cur = pathlib.Path("/")
    for seg in parts:
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except OSError as e:
            raise SystemExit(f"error: {label} path missing or inaccessible at {cur}: {e}")
        if stat.S_ISLNK(st.st_mode):
            raise SystemExit(f"error: {label} path must not contain symlink at {cur}")
        if not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"error: {label} path component is not a directory at {cur}")
    try:
        fd = os.open(str(cur), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise SystemExit(f"error: {label} path rejected at {cur}: {e}")
    if os.path.realpath(str(cur)) != str(cur):
        os.close(fd)
        raise SystemExit(f"error: {label} path contains symlink in ancestor chain: {cur}")
    return fd, cur

def open_subdir_chain(root_fd, root_path, parts, label):
    fd = os.dup(root_fd)
    cur = root_path
    try:
        for seg in parts:
            cur = cur / seg
            nxt = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd, cur
    except OSError as e:
        os.close(fd)
        raise SystemExit(f"error: active.json {label} path rejected at {cur}: {e}")

def read_regular_file_at(dir_fd, name, max_bytes=1 << 20):
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
            raise SystemExit(f"error: invalid combo state at {name} (expected bounded regular file)")
        chunks = []
        total = 0
        while True:
            b = os.read(fd, 65536)
            if not b:
                break
            total += len(b)
            if total > max_bytes:
                raise SystemExit(f"error: combo state {name} exceeds max size")
            chunks.append(b)
        return b"".join(chunks)
    finally:
        os.close(fd)

# Decide whether default rules injection is needed BEFORE touching rules dir on disk.
need_default_rules = True
if "XZHI_RULES_CURRENT" in env or "XZHI_RULES_PACK" in env:
    need_default_rules = False
elif argv and argv[0] == "rules":
    need_default_rules = False
elif argv and argv[0] in ("setup", "sync"):
    for a in argv[1:]:
        if a == "--":
            break
        if a in ("--uninstall", "-uninstall", "--uninstall=true", "-uninstall=true"):
            need_default_rules = False
            break
if need_default_rules:
    for a in argv:
        if a == "--":
            break
        if a in ("--rules-pack", "-rules-pack") or a.startswith("--rules-pack=") or a.startswith("-rules-pack="):
            need_default_rules = False
            break

rt_override = env.get("XZHI_RUNTIME_CURRENT", "")
if rt_override:
    launcher = pathlib.Path(rt_override) / "bin" / "xzhi-launcher"
    if not (launcher.is_file() and os.access(launcher, os.X_OK)):
        raise SystemExit(f"error: xzhi-launcher not found at {launcher}; run bash scripts/install.sh or check XZHI_RUNTIME_CURRENT")
    os.execve(str(launcher), [str(launcher), *argv], env)

base_fd, base_path = open_dir_from_root(base_raw, "base")
try:
    active_bytes = None
    try:
        active_bytes = read_regular_file_at(base_fd, "active.json")
    except OSError as e:
        if e.errno != errno.ENOENT:
            raise SystemExit(f"error: invalid combo state at {base_path}/active.json: {e}")

    if active_bytes is not None:
        try:
            d = json.loads(active_bytes.decode("utf-8"))
        except Exception as e:
            raise SystemExit(f"error: invalid active.json JSON: {e}")
        if not isinstance(d, dict) or type(d.get("schema_version")) is not int or d.get("schema_version") != 1:
            raise SystemExit("error: invalid active.json schema_version")
        rv, ruv = d.get("runtime_version"), d.get("rules_version")
        rt, ru = d.get("runtime_dir"), d.get("rules_dir")
        if not (
            valid_version(rv)
            and valid_version(ruv)
            and type(rt) is str
            and type(ru) is str
            and rt == f"runtime/releases/{rv}"
            and ru == f"rules/releases/{ruv}"
        ):
            raise SystemExit("error: invalid active.json runtime/rules coordinates")

        bin_fd, bin_path = open_subdir_chain(base_fd, base_path, ("runtime", "releases", rv, "bin"), "runtime")
        try:
            try:
                lfd = os.open("xzhi-launcher", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=bin_fd)
            except OSError as e:
                raise SystemExit(f"error: active.json runtime launcher rejected at {bin_path}/xzhi-launcher: {e}")
            try:
                lst = os.fstat(lfd)
                launcher_path = bin_path / "xzhi-launcher"
                if not stat.S_ISREG(lst.st_mode) or not os.access(launcher_path, os.X_OK):
                    raise SystemExit(f"error: active.json runtime launcher not executable regular file at {launcher_path}")
                if need_default_rules:
                    ru_fd, ru_path = open_subdir_chain(base_fd, base_path, ("rules", "releases", ruv), "rules")
                    os.close(ru_fd)
                    env["XZHI_RULES_PACK"] = str(ru_path)
                if os.execve in os.supports_fd:
                    os.execve(lfd, [str(launcher_path), *argv], env)
                # macOS lacks fexecve; re-open the live path from root with O_NOFOLLOW to catch directory swaps before execve.
                bin_st = os.fstat(bin_fd)
                live_bin_fd, _ = open_dir_from_root(str(bin_path), "live runtime bin")
                try:
                    live_bin_st = os.fstat(live_bin_fd)
                    live_lfd = os.open("xzhi-launcher", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=live_bin_fd)
                    try:
                        live_lst = os.fstat(live_lfd)
                    finally:
                        os.close(live_lfd)
                finally:
                    os.close(live_bin_fd)
                if (live_bin_st.st_dev, live_bin_st.st_ino) != (bin_st.st_dev, bin_st.st_ino) or (live_lst.st_dev, live_lst.st_ino) != (lst.st_dev, lst.st_ino) or os.path.realpath(str(launcher_path)) != str(launcher_path):
                    raise SystemExit(f"error: launcher identity changed during launch at {launcher_path}")
                os.execve(str(launcher_path), [str(launcher_path), *argv], env)
            finally:
                os.close(lfd)
        finally:
            os.close(bin_fd)
    else:
        # Legacy pointer fallback (e.g. 0.3.8 without active.json).
        launcher_path = base_path / "runtime" / "current" / "bin" / "xzhi-launcher"
        if not (launcher_path.is_file() and os.access(launcher_path, os.X_OK)):
            raise SystemExit(f"error: xzhi-launcher not found at {launcher_path}; run bash scripts/install.sh or set XZHI_RUNTIME_CURRENT")
        if need_default_rules and (base_path / "rules" / "current").exists():
            env["XZHI_RULES_CURRENT"] = str(base_path / "rules" / "current")
        os.execve(str(launcher_path), [str(launcher_path), *argv], env)
finally:
    os.close(base_fd)
' "$BASE" "$@"
SHIM_BODY
  chmod 0755 "$SHIM_TMP"
}

commit_unix_shim() {
  local base_dir="$1"
  SHIM_ATTEMPTED=1
  replace_file_atomic "$SHIM_TMP" "${base_dir}/bin/xzhi"
  SHIM_TMP=""
}

if [[ "$MODE" == "check" ]]; then
  assert_no_symlink_ancestors "$BASE" 0
  python3 - "$BASE" "$VER" "$RULES_VER" "$PIN_RT_SHA" "$PIN_RULES_SHA" "$COMPAT_MANIFEST" "$OFFLINE_DIR" "${XZHI_RUNTIME_URL:-}" "${XZHI_RULES_URL:-}" <<'PY'
import errno, json, os, pathlib, re, shlex, stat, sys
base_raw = sys.argv[1]
target_rt, target_ru, pin_rt, pin_ru, cm_path, offline_dir, explicit_rt_url, explicit_ru_url = sys.argv[2:]
base = pathlib.Path(base_raw)
if not base.is_absolute():
    base = pathlib.Path.cwd() / base

WIN_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)", re.IGNORECASE)
def valid_ver(v):
    return (
        type(v) is str
        and 1 <= len(v) <= 64
        and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v))
        and ".." not in v
        and v[0] not in ".-"
        and v[-1] != "."
        and WIN_RESERVED.match(v) is None
    )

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

if base.exists():
    cur = pathlib.Path("/")
    for seg in [s for s in base.parts[1:] if s]:
        cur = cur / seg
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"error: base path must not contain symlink at {cur}")
    base_fd = os.open(str(cur), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if os.path.realpath(str(cur)) != str(cur):
            raise SystemExit(f"error: base path contains symlink in ancestor chain: {cur}")
        active_data = None
        try:
            afd = os.open("active.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=base_fd)
            try:
                st = os.fstat(afd)
                if not stat.S_ISREG(st.st_mode) or st.st_size > (1 << 20):
                    raise SystemExit(f"error: invalid combo state at {base / 'active.json'} (expected bounded regular file)")
                active_data = os.read(afd, (1 << 20) + 1)
                if len(active_data) > (1 << 20):
                    raise SystemExit(f"error: combo state too large at {base / 'active.json'}")
            finally:
                os.close(afd)
        except OSError as e:
            if e.errno != errno.ENOENT:
                raise SystemExit(f"error: invalid combo state at {base / 'active.json'}: {e}")
    finally:
        os.close(base_fd)

    if active_data is not None:
        d = json.loads(active_data.decode("utf-8"))
        if not isinstance(d, dict) or type(d.get("schema_version")) is not int or d.get("schema_version") != 1:
            raise SystemExit(f"error: invalid active.json schema_version at {base / 'active.json'}")
        rv, ruv = d.get("runtime_version"), d.get("rules_version")
        rd, rud = d.get("runtime_dir"), d.get("rules_dir")
        if not (valid_ver(rv) and valid_ver(ruv) and type(rd) is str and type(rud) is str and rd == f"runtime/releases/{rv}" and rud == f"rules/releases/{ruv}"):
            raise SystemExit(f"error: invalid active.json coordinates at {base / 'active.json'}")
        cur_rt, cur_ru, cur_mode = rv, ruv, "combo"
        prev = d.get("previous")
        if isinstance(prev, dict):
            prv, pruv = prev.get("runtime_version"), prev.get("rules_version")
            prd, prud = prev.get("runtime_dir"), prev.get("rules_dir")
            if valid_ver(prv) and valid_ver(pruv) and type(prd) is str and type(prud) is str and prd == f"runtime/releases/{prv}" and prud == f"rules/releases/{pruv}":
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
    cmd_parts.append(f"XZHI_VERSION={shlex.quote(target_rt)}")
    cmd_parts.append(f"XZHI_RULES_VERSION={shlex.quote(target_ru)}")
    if offline_dir:
        cmd_parts.append(f"XZHI_OFFLINE_DIR={shlex.quote(offline_dir)}")
    if explicit_rt_url:
        cmd_parts.append(f"XZHI_RUNTIME_URL={shlex.quote(explicit_rt_url)}")
    if explicit_ru_url:
        cmd_parts.append(f"XZHI_RULES_URL={shlex.quote(explicit_ru_url)}")
    cmd_parts.append(f"XZHI_BASE={shlex.quote(str(base))}")
    cmd_parts.append("bash scripts/install.sh")
    print("Next: " + " ".join(cmd_parts))
PY
  exit 0
fi

if [[ "$MODE" == "rollback" ]]; then
  assert_no_symlink_ancestors "$BASE" 1
  acquire_install_lock

  PARSED_RB="$(python3 - "$BASE" <<'PY'
import errno, json, os, pathlib, re, shlex, stat, subprocess, sys
base = pathlib.Path(sys.argv[1])
if not base.is_absolute():
    base = pathlib.Path.cwd() / base

WIN_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)", re.IGNORECASE)
def valid_ver(v):
    return (
        type(v) is str
        and 1 <= len(v) <= 64
        and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v))
        and ".." not in v
        and v[0] not in ".-"
        and v[-1] != "."
        and WIN_RESERVED.match(v) is None
    )

def parse_entry(e, label):
    if not isinstance(e, dict):
        raise SystemExit(f"error: missing or invalid {label} entry in active.json")
    rv, ruv = e.get("runtime_version"), e.get("rules_version")
    rd, rud = e.get("runtime_dir"), e.get("rules_dir")
    if not (valid_ver(rv) and valid_ver(ruv) and type(rd) is str and type(rud) is str and rd == f"runtime/releases/{rv}" and rud == f"rules/releases/{ruv}"):
        raise SystemExit(f"error: invalid {label} coordinates in active.json")
    return rv, ruv, rd, rud

def open_dir_from_root(p: pathlib.Path, label: str):
    cur = pathlib.Path("/")
    for seg in [s for s in p.parts[1:] if s]:
        cur = cur / seg
        try:
            st = os.lstat(cur)
        except OSError as e:
            raise SystemExit(f"error: rollback {label} path missing or inaccessible at {cur}: {e}")
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"error: rollback {label} path must not contain symlink at {cur}")
    try:
        fd = os.open(str(cur), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    except OSError as e:
        raise SystemExit(f"error: rollback {label} path rejected at {cur}: {e}")
    if os.path.realpath(str(cur)) != str(cur):
        os.close(fd)
        raise SystemExit(f"error: rollback {label} path contains symlink in ancestor chain: {cur}")
    return fd

def open_subdir_chain(root_fd: int, root_path: pathlib.Path, parts, label: str):
    fd = os.dup(root_fd)
    cur = root_path
    try:
        for seg in parts:
            cur = cur / seg
            nxt = os.open(seg, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = nxt
        return fd, cur
    except OSError as e:
        os.close(fd)
        raise SystemExit(f"error: rollback {label} path must not contain symlink or be missing at {cur}: {e}")

def open_regular_at(dir_fd: int, dir_path: pathlib.Path, name: str, label: str):
    try:
        ffd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=dir_fd)
    except OSError as e:
        raise SystemExit(f"error: rollback {label} missing or symlink at {dir_path / name}: {e}")
    st = os.fstat(ffd)
    if not stat.S_ISREG(st.st_mode):
        os.close(ffd)
        raise SystemExit(f"error: rollback {label} must be regular file at {dir_path / name}")
    return ffd, st

base_fd = open_dir_from_root(base, "base")
try:
    try:
        afd = os.open("active.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=base_fd)
    except OSError as e:
        if e.errno == errno.ENOENT:
            raise SystemExit(f"error: {base / 'active.json'} not found; combo rollback requires active.json")
        raise SystemExit(f"error: unsupported combo state at {base / 'active.json'}: {e}")
    try:
        st = os.fstat(afd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > (1 << 20):
            raise SystemExit(f"error: unsupported combo state at {base / 'active.json'} (expected bounded regular file)")
        active_bytes = os.read(afd, (1 << 20) + 1)
        if len(active_bytes) > (1 << 20):
            raise SystemExit(f"error: active.json exceeds size limit")
    finally:
        os.close(afd)

    d = json.loads(active_bytes.decode("utf-8"))
    if not isinstance(d, dict) or type(d.get("schema_version")) is not int or d.get("schema_version") != 1:
        raise SystemExit("error: invalid active.json schema_version")
    cur_rv, cur_ruv, cur_rd, cur_rud = parse_entry(d, "current")
    if "previous" not in d or d["previous"] is None:
        raise SystemExit("error: no previous combo recorded in active.json; nothing to rollback")
    prev_rv, prev_ruv, prev_rd, prev_rud = parse_entry(d["previous"], "previous")
    if prev_rd == cur_rd and prev_rud == cur_rud:
        raise SystemExit("error: active.json previous matches current; nothing to rollback")

    rt_fd, rt_path = open_subdir_chain(base_fd, base, ("runtime", "releases", prev_rv), "runtime")
    ru_fd = None
    bin_fd = None
    mfd = lfd = xfd = rmfd = None
    try:
        mfd, mst = open_regular_at(rt_fd, rt_path, "manifest.json", "runtime manifest")
        if mst.st_size > (1 << 20):
            raise SystemExit("error: rollback runtime manifest exceeds size limit")
        manifest_bytes = os.read(mfd, (1 << 20) + 1)
        manifest = json.loads(manifest_bytes.decode("utf-8"))
        bin_fd, bin_path = open_subdir_chain(rt_fd, rt_path, ("bin",), "runtime bin")
        lfd, lst = open_regular_at(bin_fd, bin_path, "xzhi-launcher", "runtime launcher")
        xfd, xst = open_regular_at(bin_fd, bin_path, "xzhi", "runtime binary")
        ru_fd, ru_path = open_subdir_chain(base_fd, base, ("rules", "releases", prev_ruv), "rules")
        rmfd, _ = open_regular_at(ru_fd, ru_path, "rules-manifest.json", "rules manifest")

        # Run doctor verification while directory and file handles remain pinned.
        clean_env = {k: v for k, v in os.environ.items() if k not in ("XZHI_RUNTIME_CURRENT", "XZHI_RULES_CURRENT", "XZHI_RULES_PACK")}
        launcher_p = str(bin_path / "xzhi-launcher")
        xzhi_p = str(bin_path / "xzhi")
        manifest_p = str(rt_path / "manifest.json")
        rt_st = os.fstat(rt_fd)
        bin_st = os.fstat(bin_fd)
        def assert_live_chain():
            lrt_fd = open_dir_from_root(rt_path, "live runtime")
            try:
                lrt_st = os.fstat(lrt_fd)
                lbin_fd = os.open("bin", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=lrt_fd)
                try:
                    lbin_st = os.fstat(lbin_fd)
                    lm = os.open("manifest.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=lrt_fd)
                    ll = os.open("xzhi-launcher", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=lbin_fd)
                    lx = os.open("xzhi", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=lbin_fd)
                    try:
                        lm_st, ll_st, lx_st = os.fstat(lm), os.fstat(ll), os.fstat(lx)
                    finally:
                        os.close(lx); os.close(ll); os.close(lm)
                finally:
                    os.close(lbin_fd)
            finally:
                os.close(lrt_fd)
            if ((lrt_st.st_dev, lrt_st.st_ino) != (rt_st.st_dev, rt_st.st_ino) or
                (lbin_st.st_dev, lbin_st.st_ino) != (bin_st.st_dev, bin_st.st_ino) or
                (lm_st.st_dev, lm_st.st_ino) != (mst.st_dev, mst.st_ino) or
                (ll_st.st_dev, ll_st.st_ino) != (lst.st_dev, lst.st_ino) or
                (lx_st.st_dev, lx_st.st_ino) != (xst.st_dev, xst.st_ino)):
                raise SystemExit("error: rollback runtime identity changed during verification")
        assert_live_chain()
        use_proc_fd = sys.platform.startswith("linux") and os.path.isdir("/proc/self/fd")
        if use_proc_fd:
            v_res = subprocess.run([f"/proc/self/fd/{lfd}", "version"], env=clean_env, pass_fds=(lfd,), capture_output=True, text=True)
        else:
            v_res = subprocess.run([launcher_p, "version"], env=clean_env, capture_output=True, text=True)
        if v_res.returncode != 0:
            assert_live_chain()
            if use_proc_fd:
                v2 = subprocess.run([f"/proc/self/fd/{xfd}", "version"], env=clean_env, pass_fds=(xfd,), capture_output=True, text=True)
            else:
                v2 = subprocess.run([xzhi_p, "version"], env=clean_env, capture_output=True, text=True)
            if v2.returncode != 0:
                raise SystemExit(f"error: rollback runtime version check failed: {v_res.stderr or v2.stderr}")
        assert_live_chain()
        if use_proc_fd:
            doc_res = subprocess.run([f"/proc/self/fd/{xfd}", "doctor", "--manifest", manifest_p, "--json"], env=clean_env, pass_fds=(xfd,), capture_output=True, text=True)
        else:
            doc_res = subprocess.run([xzhi_p, "doctor", "--manifest", manifest_p, "--json"], env=clean_env, capture_output=True, text=True)
        if doc_res.returncode != 0:
            raise SystemExit(f"error: rollback doctor failed rc={doc_res.returncode}: {doc_res.stderr}")
        doc = json.loads(doc_res.stdout)
        ver_parts = [int(x) for x in re.split(r"[-+]", prev_rv.lstrip("v"))[0].split(".")[:3] if x.isdigit()]
        while len(ver_parts) < 3:
            ver_parts.append(0)
        if doc.get("manifest", {}).get("status") != "OK":
            raise SystemExit(f"manifest not OK: {doc.get('manifest')}")
        by_name = {t.get("name"): t for t in doc.get("tools", [])}
        required = ["jre21", "pmd", "spotless_cli", "archunit_runner"]
        if "rulesync" in (manifest.get("tools") or {}) or tuple(ver_parts) >= (0, 4, 0):
            required.append("rulesync")
        for name in required:
            t = by_name.get(name)
            if not (t and t.get("status") == "OK"):
                raise SystemExit(f"{name} not OK: {t}")
        sys.stderr.write("doctor OK: manifest=OK, " + ", ".join(f"{n}=OK" for n in required) + "\n")
    finally:
        for f in (rmfd, xfd, lfd, mfd, ru_fd, bin_fd, rt_fd):
            if f is not None:
                os.close(f)

    for k, v in (
        ("RB_CUR_RT_VER", cur_rv),
        ("RB_CUR_RULES_VER", cur_ruv),
        ("RB_PREV_RT_VER", prev_rv),
        ("RB_PREV_RULES_VER", prev_ruv),
        ("RB_PREV_RT_DIR", str(base / prev_rd)),
        ("RB_PREV_LAUNCHER_DEV", str(lst.st_dev)),
        ("RB_PREV_LAUNCHER_INO", str(lst.st_ino)),
    ):
        print(f"{k}={shlex.quote(v)}")
finally:
    os.close(base_fd)
PY
)"
  eval "$PARSED_RB"

  echo "[1/2] Verified rollback target runtime (${RB_PREV_RT_VER}) and rules pack v${RB_PREV_RULES_VER}."
  RB_PREV_RT_REAL="$(cd "$RB_PREV_RT_DIR" && pwd -P)"

  echo "[2/2] Switching active pointers to runtime (${RB_PREV_RT_VER}) and rules pack v${RB_PREV_RULES_VER}..."
  if [[ -L "${BASE}/runtime/current" ]]; then
    HAD_PREV_CURRENT=1
    PREV_CURRENT="$(readlink "${BASE}/runtime/current")"
  elif [[ -e "${BASE}/runtime/current" ]]; then
    echo "error: unsupported runtime state at ${BASE}/runtime/current (expected symlink)" >&2
    exit 2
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
  HAD_PREV_ACTIVE_JSON=1
  PREV_ACTIVE_BAK="$(mktemp "${BASE}/.active.json.bak.XXXXXX")"
  cp -p "$ACTIVE_FILE" "$PREV_ACTIVE_BAK"

  # Pre-stage shim before mutating any pointer so unwritable bin/ fails cleanly with zero state change.
  stage_unix_shim "$BASE"

  begin_critical
  RUNTIME_CUR_ATTEMPTED=1
  replace_symlink_atomic "releases/${RB_PREV_RT_VER}" "${BASE}/runtime/current"
  end_critical
  RULES_ATTEMPTED=1
  run_pinned_launcher_with_identity "${RB_PREV_RT_REAL}/bin/xzhi-launcher" "$RB_PREV_LAUNCHER_DEV" "$RB_PREV_LAUNCHER_INO" "$LOCK_TOKEN" \
    rules switch --root "${BASE}/rules" --version "$RB_PREV_RULES_VER" --json >/dev/null

  DL="$(mktemp -d "${TMPDIR:-/tmp}/xzhi-rb.XXXXXX")"
  assert_live_file_identity "${RB_PREV_RT_REAL}/bin/xzhi-launcher" "$RB_PREV_LAUNCHER_DEV" "$RB_PREV_LAUNCHER_INO"
  if supports_combo_lock "$RB_PREV_RT_REAL" "${DL}/combo-probe"; then
    ACTIVE_TMP="$(mktemp "${BASE}/.active.json.tmp.XXXXXX")"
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
    begin_critical
    ACTIVE_ATTEMPTED=1
    replace_file_atomic "$ACTIVE_TMP" "$ACTIVE_FILE"
    ACTIVE_TMP=""
    end_critical
  else
    begin_critical
    ACTIVE_ATTEMPTED=1
    rm -f "$ACTIVE_FILE"
    end_critical
    echo "note: runtime ${RB_PREV_RT_VER} does not support combo-lock sync; using legacy pointer mode."
  fi
  begin_critical
  commit_unix_shim "$BASE"
  COMMITTED=1
  end_critical
  echo "Rollback complete! Active combo: runtime=${RB_PREV_RT_VER}, rules=${RB_PREV_RULES_VER}"
  exit 0
fi

assert_no_symlink_ancestors "$BASE" 0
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
assert_no_symlink_ancestors "${BASE}/runtime/releases" 0
assert_no_symlink_ancestors "${BASE}/rules/releases" 0
mkdir -p "${BASE}/runtime/releases" "${BASE}/rules"
assert_no_symlink_ancestors "${BASE}/runtime/releases" 1
assert_no_symlink_ancestors "${BASE}/rules" 1
assert_no_symlink_ancestors "${BASE}/rules/releases" 0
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
acquire_install_lock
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
elif [[ -e "${BASE}/runtime/current" ]]; then
  echo "error: unsupported runtime state at ${BASE}/runtime/current (expected symlink)" >&2
  exit 2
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
# Pre-stage shim before mutating any pointer so unwritable bin/ fails cleanly with zero state change.
stage_unix_shim "$BASE"
PARSED_STAGE_ID="$(python3 - "$STAGE_RT" <<'PY'
import os, sys
st = os.lstat(sys.argv[1])
print(f"STAGE_DEV={st.st_dev}; STAGE_INO={st.st_ino}")
PY
)"
eval "$PARSED_STAGE_ID"
if [[ -d "$RT_DIR" ]]; then
  BAK_RT_DIR="$(mktemp -d "${BASE}/runtime/releases/.${VER}.bak.XXXXXX")"
  BAK_RT="${BAK_RT_DIR}/release"
fi
begin_critical
python3 - "$STAGE_RT" "$RT_DIR" "$BAK_RT" <<'PY'
import os, signal, sys
stage_rt, rt_dir, bak_rt = sys.argv[1], sys.argv[2], sys.argv[3]
signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGTERM, signal.SIGINT, signal.SIGHUP})
moved_bak = False
try:
    if bak_rt and os.path.isdir(rt_dir):
        os.rename(rt_dir, bak_rt)
        moved_bak = True
    os.rename(stage_rt, rt_dir)
except BaseException:
    if moved_bak and not os.path.exists(rt_dir) and os.path.isdir(bak_rt):
        try:
            os.rename(bak_rt, rt_dir)
        except OSError:
            pass
    raise
PY
MOVED_NEW=1
STAGE_RT=""
end_critical
RT_REAL="$(cd "$RT_DIR" && pwd -P)"
rewrite_manifest "${RT_DIR}/manifest.json" "$RT_REAL"
begin_critical
RUNTIME_CUR_ATTEMPTED=1
replace_symlink_atomic "releases/${VER}" "${BASE}/runtime/current"
end_critical
RULES_ATTEMPTED=1
XZHI_INSTALL_LOCK_TOKEN="$LOCK_TOKEN" run_clean_launcher "${RT_REAL}/bin/xzhi-launcher" rules switch \
  --root "${BASE}/rules" \
  --version "$RULES_VER" \
  --json >/dev/null
# Only enable combo mode when the installed runtime enforces the combo-lock protocol.
if supports_combo_lock "$RT_REAL" "${DL}/combo-probe"; then
  ACTIVE_TMP="$(mktemp "${BASE}/.active.json.tmp.XXXXXX")"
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
WIN_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|$)", re.IGNORECASE)
def valid_ver(v):
    return (
        type(v) is str
        and 1 <= len(v) <= 64
        and bool(re.fullmatch(r"[A-Za-z0-9._+-]+", v))
        and ".." not in v
        and v[0] not in ".-"
        and v[-1] != "."
        and WIN_RESERVED.match(v) is None
    )
def valid_entry(e):
    if not isinstance(e, dict):
        return None
    rv, ruv = e.get("runtime_version"), e.get("rules_version")
    rd, rud = e.get("runtime_dir"), e.get("rules_dir")
    if not (valid_ver(rv) and valid_ver(ruv) and type(rd) is str and type(rud) is str and rd == f"runtime/releases/{rv}" and rud == f"rules/releases/{ruv}"):
        return None
    return {"runtime_version": rv, "rules_version": ruv, "runtime_dir": rd, "rules_dir": rud}
prev = None
if prev_bak and pathlib.Path(prev_bak).is_file():
    old = json.loads(pathlib.Path(prev_bak).read_text(encoding="utf-8"))
    old_entry = valid_entry(old) if (isinstance(old, dict) and type(old.get("schema_version")) is int and old.get("schema_version") == 1) else None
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
  begin_critical
  ACTIVE_ATTEMPTED=1
  replace_file_atomic "$ACTIVE_TMP" "$ACTIVE_FILE"
  ACTIVE_TMP=""
  end_critical
else
  if [[ "$HAD_PREV_ACTIVE_JSON" -eq 1 ]]; then
    begin_critical
    ACTIVE_ATTEMPTED=1
    rm -f "$ACTIVE_FILE"
    end_critical
  fi
  echo "note: runtime ${VER} does not support combo-lock sync; using legacy pointer mode."
fi
begin_critical
commit_unix_shim "$BASE"
COMMITTED=1
end_critical

cat <<EOF

Done! Add this line to your ~/.zshrc or ~/.bashrc (optional: export XZHI_HOME="${BASE}"):

  export PATH="${BASE}/bin:\$PATH"
EOF
if supports_setup_cmd "$RT_REAL"; then
  cat <<EOF

Next step (preview first, then apply):
  xzhi setup --repo /path/to/your-repo --dry-run
  xzhi setup --repo /path/to/your-repo --apply
EOF
else
  cat <<EOF

Next step (runtime ${VER} does not include 'xzhi setup'; verify runtime or use v${VER} setup script):
  xzhi doctor
  # Preview repository init directly with the installed CLI:
  xzhi init --repo /path/to/your-repo --dry-run
  # Or use scripts/setup.sh from tag v${VER} (matching runtime ${VER}).
EOF
fi
cat <<EOF

Upgrade preview / rollback:
  bash scripts/install.sh --check
  bash scripts/install.sh --rollback
EOF
