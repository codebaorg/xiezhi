#!/usr/bin/env bash
set -euo pipefail

# One-command installer for xiezhi runtime + rules pack (macOS/Linux).
# Usage: bash scripts/install.sh
# Env overrides: XZHI_VERSION, XZHI_RULES_VERSION, XZHI_BASE, XZHI_COMPAT_MANIFEST, XZHI_OFFLINE_DIR

BASE="${XZHI_BASE:-$HOME/opt/xzhi}"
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

DL="$(mktemp -d)"
STAGE_RT=""
BAK_RT=""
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
  rm -rf "$DL"
  if [[ -n "$STAGE_RT" && -d "$STAGE_RT" ]]; then rm -rf "$STAGE_RT"; fi
  if [[ -n "$ACTIVE_TMP" && -f "$ACTIVE_TMP" ]]; then rm -f "$ACTIVE_TMP"; fi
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
    elif [[ "$HAD_PREV_CURRENT" -eq 0 && "$MOVED_NEW" -eq 1 && -L "${BASE}/runtime/current" ]]; then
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
run_clean_launcher "${STAGE_REAL}/bin/xzhi-launcher" version >/dev/null 2>&1 || "${STAGE_REAL}/bin/xzhi" version >/dev/null
DOC_OUT="$("${STAGE_REAL}/bin/xzhi" doctor --manifest "${STAGE_REAL}/manifest.json" --json)"
python3 - "$DOC_OUT" "${STAGE_REAL}/manifest.json" "$VER" <<'PY'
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
"${STAGE_REAL}/bin/xzhi" rules install \
  --archive "${DL}/${RULES_PKG}" \
  --sha256-file "${DL}/${RULES_PKG}.sha256" \
  --root "${BASE}/rules" \
  --dry-run \
  --json >/dev/null

echo "[5/5] Activating runtime (${VER}) and rules pack v${RULES_VER}..."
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
PROBE_DIR="${DL}/combo-probe"
mkdir -p "${PROBE_DIR}/rules" "${PROBE_DIR}/.install.lock"
printf 'probe-expected\n' > "${PROBE_DIR}/.install.lock/token"
PROBE_OUT="$(XZHI_INSTALL_LOCK_TOKEN=probe-wrong run_clean_launcher "${RT_REAL}/bin/xzhi-launcher" rules switch --root "${PROBE_DIR}/rules" --version 1.0.0 --json 2>&1 || true)"
if [[ "$PROBE_OUT" == *"install_lock_held"* ]]; then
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

cat <<EOF

Done! Add these lines to your ~/.zshrc or ~/.bashrc:

  export XZHI_HOME="${BASE}"
  export XZHI_RUNTIME_CURRENT="\$XZHI_HOME/runtime/current"
  export XZHI_RULES_CURRENT="\$XZHI_HOME/rules/current"
  export PATH="\$XZHI_RUNTIME_CURRENT/bin:\$PATH"
  alias xzhi="\$XZHI_RUNTIME_CURRENT/bin/xzhi-launcher"

Next step (configure a repository in one command):
  bash scripts/setup.sh /path/to/your-repo
EOF
