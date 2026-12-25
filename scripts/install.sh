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
trap 'rm -rf "$DL"' EXIT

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

echo "[3/5] Installing runtime into ${BASE}/runtime/releases/${VER}..."
RT_DIR="${BASE}/runtime/releases/${VER}"
mkdir -p "${BASE}/runtime/releases" "${BASE}/rules"
rm -rf "$RT_DIR" && mkdir -p "$RT_DIR"
tar -xzf "${DL}/${RT_PKG}" -C "$RT_DIR" --strip-components=1

# Resolve canonical prefix so symlinked BASE paths match manifest validation.
RT_REAL="$(cd "$RT_DIR" && pwd -P)"
python3 - "${RT_DIR}/manifest.json" "$RT_REAL" <<'PY'
import json, re, sys
p, root = sys.argv[1], sys.argv[2].rstrip("/")
d = json.loads(open(p, encoding="utf-8").read())
for v in d["tools"].values():
    v["path"] = root + "/" + re.sub(r"^.*/releases/[^/]+/", "", v["path"])
open(p, "w", encoding="utf-8").write(json.dumps(d, indent=2) + "\n")
PY
ln -sfn "releases/${VER}" "${BASE}/runtime/current"

LAUNCHER="${BASE}/runtime/current/bin/xzhi-launcher"
echo "[4/5] Installing and activating rules pack v${RULES_VER}..."
"$LAUNCHER" rules install \
  --archive "${DL}/${RULES_PKG}" \
  --sha256-file "${DL}/${RULES_PKG}.sha256" \
  --root "${BASE}/rules" \
  --activate \
  --json >/dev/null

echo "[5/5] Running doctor self-check..."
"$LAUNCHER" version >/dev/null
DOC_OUT="$("${RT_REAL}/bin/xzhi" doctor --manifest "${RT_REAL}/manifest.json" --json)"
python3 - "$DOC_OUT" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
assert d.get("manifest", {}).get("status") == "OK", f"manifest not OK: {d.get('manifest')}"
by_name = {t.get("name"): t for t in d.get("tools", [])}
for name in ("jre21", "pmd", "spotless_cli", "archunit_runner", "rulesync"):
    t = by_name.get(name)
    assert t and t.get("status") == "OK", f"{name} not OK: {t}"
print("doctor OK: manifest=OK, jre21=OK, pmd=OK, spotless_cli=OK, archunit_runner=OK, rulesync=OK")
PY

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
