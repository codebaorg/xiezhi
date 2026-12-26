#!/usr/bin/env bash
set -euo pipefail

# One-command installer for xiezhi runtime + rules pack (macOS/Linux).
# Usage: bash scripts/install.sh
# Env overrides: XZHI_VERSION, XZHI_RULES_VERSION, XZHI_BASE

VER="${XZHI_VERSION:-0.3.8}"
RULES_VER="${XZHI_RULES_VERSION:-2026.12.1}"
BASE="${XZHI_BASE:-$HOME/opt/xzhi}"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
RAW_ARCH="$(uname -m)"
case "$RAW_ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
  *) echo "error: unsupported arch: $RAW_ARCH" >&2; exit 1 ;;
esac
case "${OS}-${ARCH}" in
  darwin-arm64|linux-amd64|linux-arm64) ;;
  *) echo "error: unsupported platform: ${OS}-${ARCH} (available: darwin-arm64, linux-amd64, linux-arm64)" >&2; exit 1 ;;
esac

RT_PKG="xzhi-runtime-${VER}-${OS}-${ARCH}.tar.gz"
RULES_PKG="xzhi-rules-${RULES_VER}.tar.gz"
RT_URL="${XZHI_RUNTIME_URL:-https://github.com/codebaorg/xiezhi/releases/download/v${VER}}"
RULES_URL="${XZHI_RULES_URL:-https://github.com/codebaorg/xzhi-rules/releases/download/v${RULES_VER}}"

DL="$(mktemp -d)"
STAGE_RT=""
BAK_RT=""
RT_DIR="${BASE}/runtime/releases/${VER}"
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
  rm -rf "$DL"
  if [[ -n "$STAGE_RT" && -d "$STAGE_RT" ]]; then rm -rf "$STAGE_RT"; fi
  if [[ "$COMMITTED" -eq 0 ]]; then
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
    if [[ "$MOVED_NEW" -eq 1 ]]; then rm -rf "$RT_DIR"; fi
    if [[ -n "$BAK_RT" && -d "$BAK_RT" ]]; then mv "$BAK_RT" "$RT_DIR"; fi
    if [[ "$HAD_PREV_CURRENT" -eq 1 && -n "$PREV_CURRENT" ]]; then
      ln -sfn "$PREV_CURRENT" "${BASE}/runtime/current"
    elif [[ "$HAD_PREV_CURRENT" -eq 0 && "$MOVED_NEW" -eq 1 && -L "${BASE}/runtime/current" ]]; then
      rm -f "${BASE}/runtime/current"
    fi
  elif [[ -n "$BAK_RT" && -d "$BAK_RT" ]]; then
    rm -rf "$BAK_RT"
  fi
  if [[ "$KEEP_PREV_BAK" -eq 0 && -n "$PREV_RULES_PREV_BAK" && -f "$PREV_RULES_PREV_BAK" ]]; then
    rm -f "$PREV_RULES_PREV_BAK"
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

echo "[1/5] Downloading runtime (${RT_PKG}) and rules (${RULES_PKG})..."
curl -fsSL -o "${DL}/${RT_PKG}" "${RT_URL}/${RT_PKG}"
curl -fsSL -o "${DL}/${RT_PKG}.sha256" "${RT_URL}/${RT_PKG}.sha256"
curl -fsSL -o "${DL}/${RULES_PKG}" "${RULES_URL}/${RULES_PKG}"
curl -fsSL -o "${DL}/${RULES_PKG}.sha256" "${RULES_URL}/${RULES_PKG}.sha256"

echo "[2/5] Verifying SHA-256 checksums..."
(
  cd "$DL"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "${RT_PKG}.sha256" "${RULES_PKG}.sha256"
  else
    shasum -a 256 -c "${RT_PKG}.sha256" "${RULES_PKG}.sha256"
  fi
)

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
assert d.get("manifest", {}).get("status") == "OK", f"manifest not OK: {d.get('manifest')}"
by_name = {t.get("name"): t for t in d.get("tools", [])}
required = ["jre21", "pmd", "spotless_cli", "archunit_runner"]
if "rulesync" in manifest.get("tools", {}) or tuple(ver_parts) >= (0, 4, 0):
    required.append("rulesync")
for name in required:
    t = by_name.get(name)
    assert t and t.get("status") == "OK", f"{name} not OK: {t}"
print("doctor OK: manifest=OK, " + ", ".join(f"{n}=OK" for n in required))
PY
"${STAGE_REAL}/bin/xzhi" rules install \
  --archive "${DL}/${RULES_PKG}" \
  --sha256-file "${DL}/${RULES_PKG}.sha256" \
  --root "${BASE}/rules" \
  --dry-run \
  --json >/dev/null

echo "[5/5] Activating runtime (${VER}) and rules pack v${RULES_VER}..."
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
# Install rules without switching active pointer until runtime pointer succeeds.
run_clean_launcher "${STAGE_REAL}/bin/xzhi-launcher" rules install \
  --archive "${DL}/${RULES_PKG}" \
  --sha256-file "${DL}/${RULES_PKG}.sha256" \
  --root "${BASE}/rules" \
  --apply \
  --json >/dev/null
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
run_clean_launcher "${RT_REAL}/bin/xzhi-launcher" rules switch \
  --root "${BASE}/rules" \
  --version "$RULES_VER" \
  --json >/dev/null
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