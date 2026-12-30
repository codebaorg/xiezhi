#!/bin/sh
# Build an offline, self-contained xzhi Runtime Bundle (.tar.gz + .sha256).
#
# Usage:
#   scripts/package-bundle.sh --version <ver> --out <dir> \
#     [--os <darwin|linux>] [--arch <arm64|amd64>] \
#     [--jre21-dir <dir>] [--pmd-dir <dir>] [--install-prefix <abs-dir>] \
#     [--skip-java-tools] [--build-java-tools]
#
# Produces ONLY the generic runtime bundle (never mixes private enterprise rules):
#   <out>/xzhi-runtime-<ver>-<os>-<arch>.tar.gz
#   <out>/xzhi-runtime-<ver>-<os>-<arch>.tar.gz.sha256
#
# Generates a strict schema_version=1 manifest.json compatible with
# internal/runtime.LoadManifest.
set -eu

VERSION=""
OUT_DIR=""
TARGET_OS=""
TARGET_ARCH=""
JRE21_DIR=""
PMD_DIR=""
INSTALL_PREFIX=""
SKIP_JAVA_TOOLS=0
BUILD_JAVA_TOOLS=0

usage() {
  cat <<'EOF' >&2
usage: package-bundle.sh --version <ver> --out <dir> [options]

Options:
  --version <ver>            Release version injected into main.Version (required)
  --out <dir>                Output directory for .tar.gz and .sha256 (required)
  --os <darwin|linux>        Target GOOS (default: host go env GOOS)
  --arch <arm64|amd64>       Target GOARCH (default: host go env GOARCH)
  --jre21-dir <dir>          Pre-built trimmed JRE 21 directory to include
  --pmd-dir <dir>            Extracted official PMD CLI directory (bin/, conf/, lib/)
  --install-prefix <abs-dir> Absolute path recorded in manifest.json tool entries
                             (default: /opt/xzhi/runtime/releases/<ver>)
  --skip-java-tools          Skip packaging spotless-cli.jar and archunit-runner.jar
  --build-java-tools         Build spotless-cli and archunit-runner JARs via mvn first
EOF
  exit 2
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || usage
      VERSION="$2"
      shift 2
      ;;
    --version=*)
      VERSION="${1#--version=}"
      shift
      ;;
    --out)
      [ "$#" -ge 2 ] || usage
      OUT_DIR="$2"
      shift 2
      ;;
    --out=*)
      OUT_DIR="${1#--out=}"
      shift
      ;;
    --os)
      [ "$#" -ge 2 ] || usage
      TARGET_OS="$2"
      shift 2
      ;;
    --os=*)
      TARGET_OS="${1#--os=}"
      shift
      ;;
    --arch)
      [ "$#" -ge 2 ] || usage
      TARGET_ARCH="$2"
      shift 2
      ;;
    --arch=*)
      TARGET_ARCH="${1#--arch=}"
      shift
      ;;
    --jre21-dir)
      [ "$#" -ge 2 ] || usage
      JRE21_DIR="$2"
      shift 2
      ;;
    --jre21-dir=*)
      JRE21_DIR="${1#--jre21-dir=}"
      shift
      ;;
    --pmd-dir)
      [ "$#" -ge 2 ] || usage
      PMD_DIR="$2"
      shift 2
      ;;
    --pmd-dir=*)
      PMD_DIR="${1#--pmd-dir=}"
      shift
      ;;
    --install-prefix)
      [ "$#" -ge 2 ] || usage
      INSTALL_PREFIX="$2"
      shift 2
      ;;
    --install-prefix=*)
      INSTALL_PREFIX="${1#--install-prefix=}"
      shift
      ;;
    --skip-java-tools)
      SKIP_JAVA_TOOLS=1
      shift
      ;;
    --build-java-tools)
      BUILD_JAVA_TOOLS=1
      shift
      ;;
    -h|--help)
      usage
      ;;
    *)
      printf 'error: unknown argument: %s\n' "$1" >&2
      usage
      ;;
  esac
done

[ -n "$VERSION" ] || usage
[ -n "$OUT_DIR" ] || usage

case "$VERSION" in
  *[!A-Za-z0-9._+-]*|*..*|.|-*)
    printf 'error: invalid --version: %s\n' "$VERSION" >&2
    exit 2
    ;;
esac

reject_unsafe_path() {
  _val="$1"
  _label="$2"
  case "$_val" in
    ""|*\\*|*/../*|*/..|../*|..|*/./*|*/.|./*|.)
      printf 'error: unsafe %s path\n' "$_label" >&2
      exit 2
      ;;
  esac
  if printf '%s' "$_val" | LC_ALL=C grep -q '[[:cntrl:]]'; then
    printf 'error: unsafe %s path with control characters\n' "$_label" >&2
    exit 2
  fi
}

reject_unsafe_path "$OUT_DIR" "--out"

if [ -z "$TARGET_OS" ]; then
  TARGET_OS="$(go env GOOS)"
fi
if [ -z "$TARGET_ARCH" ]; then
  TARGET_ARCH="$(go env GOARCH)"
fi

case "$TARGET_OS" in
  darwin|linux) ;;
  *)
    printf 'error: unsupported --os: %s (expected darwin|linux)\n' "$TARGET_OS" >&2
    exit 2
    ;;
esac
case "$TARGET_ARCH" in
  arm64|amd64) ;;
  *)
    printf 'error: unsupported --arch: %s (expected arm64|amd64)\n' "$TARGET_ARCH" >&2
    exit 2
    ;;
esac

if [ -z "$INSTALL_PREFIX" ]; then
  INSTALL_PREFIX="/opt/xzhi/runtime/releases/${VERSION}"
fi
while [ "${INSTALL_PREFIX%/}" != "$INSTALL_PREFIX" ] && [ "$INSTALL_PREFIX" != "/" ]; do
  INSTALL_PREFIX="${INSTALL_PREFIX%/}"
done
case "$INSTALL_PREFIX" in
  /*) ;;
  *)
    printf 'error: --install-prefix must be an absolute path\n' >&2
    exit 2
    ;;
esac
reject_unsafe_path "$INSTALL_PREFIX" "--install-prefix"
case "$INSTALL_PREFIX" in
  *//*)
    printf 'error: --install-prefix must be clean (no repeated slashes)\n' >&2
    exit 2
    ;;
esac

if [ "$SKIP_JAVA_TOOLS" -eq 1 ] && [ "$BUILD_JAVA_TOOLS" -eq 1 ]; then
  printf 'error: --skip-java-tools and --build-java-tools are mutually exclusive\n' >&2
  exit 2
fi

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"
REPO_ROOT="$(CDPATH= cd -- "$SCRIPT_DIR/.." && pwd -P)"

if [ -L "$OUT_DIR" ]; then
  printf 'error: refusing symlink --out path\n' >&2
  exit 2
fi
mkdir -p -- "$OUT_DIR"
OUT_ABS="$(CDPATH= cd -- "$OUT_DIR" && pwd -P)"

STAGE_BASE="$(mktemp -d "${TMPDIR:-/tmp}/xzhi-runtime-bundle.XXXXXX")"
trap 'rm -rf -- "$STAGE_BASE"' EXIT INT TERM

PKG_NAME="xzhi-runtime-${VERSION}-${TARGET_OS}-${TARGET_ARCH}"
STAGE_DIR="${STAGE_BASE}/${PKG_NAME}"
mkdir -p -- "${STAGE_DIR}/bin" "${STAGE_DIR}/templates"

# 1. Build static xzhi and xzhi-launcher binaries with injected version.
(
  cd "$REPO_ROOT"
  CGO_ENABLED=0 \
  GOOS="$TARGET_OS" \
  GOARCH="$TARGET_ARCH" \
  GOCACHE="${GOCACHE:-/tmp/xzhi-go-cache}" \
  GOTOOLCHAIN="${GOTOOLCHAIN:-local}" \
  GOPROXY="${GOPROXY:-off}" \
  GOWORK="${GOWORK:-off}" \
  go build -trimpath -ldflags "-X main.Version=${VERSION}" -o "${STAGE_DIR}/bin/xzhi" ./cmd/xzhi
  CGO_ENABLED=0 \
  GOOS="$TARGET_OS" \
  GOARCH="$TARGET_ARCH" \
  GOCACHE="${GOCACHE:-/tmp/xzhi-go-cache}" \
  GOTOOLCHAIN="${GOTOOLCHAIN:-local}" \
  GOPROXY="${GOPROXY:-off}" \
  GOWORK="${GOWORK:-off}" \
  go build -trimpath -ldflags "-X main.Version=${VERSION}" -o "${STAGE_DIR}/bin/xzhi-launcher" ./cmd/xzhi-launcher
)
chmod 0755 "${STAGE_DIR}/bin/xzhi" "${STAGE_DIR}/bin/xzhi-launcher"
python3 "$SCRIPT_DIR/fetch-git-tools.py" --os "$TARGET_OS" --arch "$TARGET_ARCH" --out "$STAGE_DIR"

# 2. Optional trimmed JRE 21 directory (materializing only internal legal/ symlinks
# generated by jlink while refusing any symlink outside legal/ or escaping it).
JRE_INCLUDED=0
if [ -n "$JRE21_DIR" ]; then
  reject_unsafe_path "$JRE21_DIR" "--jre21-dir"
  if [ -L "$JRE21_DIR" ] || [ ! -d "$JRE21_DIR" ]; then
    printf 'error: --jre21-dir must be a real non-symlink directory\n' >&2
    exit 2
  fi
  if [ -L "${JRE21_DIR}/bin/java" ] || [ ! -x "${JRE21_DIR}/bin/java" ]; then
    printf 'error: --jre21-dir/bin/java missing, symlink, or not executable\n' >&2
    exit 2
  fi
  python3 - "$JRE21_DIR" "${STAGE_DIR}/jre-21" <<'PY'
import os
import shutil
import stat
import sys

src_root = os.path.realpath(sys.argv[1])
dst_root = sys.argv[2]
legal_root = os.path.realpath(os.path.join(src_root, "legal"))

for cur_dir, dirnames, filenames in os.walk(src_root, followlinks=False):
    dirnames.sort()
    filenames.sort()
    rel_dir = os.path.relpath(cur_dir, src_root)
    dst_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
    os.makedirs(dst_dir, exist_ok=True)
    for d in dirnames:
        full_d = os.path.join(cur_dir, d)
        if os.path.islink(full_d):
            sys.exit(f"refusing symlink directory in jre-21: {os.path.relpath(full_d, src_root)}")
    for name in filenames:
        src_p = os.path.join(cur_dir, name)
        rel_p = os.path.relpath(src_p, src_root).replace(os.sep, "/")
        dst_p = os.path.join(dst_dir, name)
        st = os.lstat(src_p)
        if stat.S_ISLNK(st.st_mode):
            if not rel_p.startswith("legal/"):
                sys.exit(f"refusing symlink outside jre-21/legal: {rel_p}")
            real_target = os.path.realpath(src_p)
            if os.path.commonpath([legal_root, real_target]) != legal_root:
                sys.exit(f"refusing escaping symlink in jre-21/legal: {rel_p}")
            tst = os.lstat(real_target)
            if stat.S_ISLNK(tst.st_mode) or not stat.S_ISREG(tst.st_mode):
                sys.exit(f"refusing non-regular symlink target in jre-21/legal: {rel_p}")
            shutil.copy2(real_target, dst_p)
        elif stat.S_ISREG(st.st_mode):
            shutil.copy2(src_p, dst_p)
        else:
            sys.exit(f"refusing non-regular file in jre-21: {rel_p}")
PY
  JRE_INCLUDED=1
fi

# 3. Java rule tool JARs (spotless-cli and archunit-runner).
TOOLS_INCLUDED=0
if [ "$SKIP_JAVA_TOOLS" -eq 0 ]; then
  if [ "$BUILD_JAVA_TOOLS" -eq 1 ]; then
    command -v mvn >/dev/null 2>&1 || { printf 'error: mvn not found for --build-java-tools\n' >&2; exit 2; }
    mvn -f "${REPO_ROOT}/tools/spotless-cli/pom.xml" -DskipTests package
    mvn -f "${REPO_ROOT}/tools/archunit-runner/pom.xml" -DskipTests package
  fi
  SPOTLESS_JAR="${REPO_ROOT}/tools/spotless-cli/target/spotless-cli.jar"
  ARCHUNIT_JAR="${REPO_ROOT}/tools/archunit-runner/target/archunit-runner.jar"
  if [ -L "$SPOTLESS_JAR" ] || [ ! -f "$SPOTLESS_JAR" ]; then
    printf 'error: missing or symlink %s (pass --build-java-tools or --skip-java-tools)\n' "$SPOTLESS_JAR" >&2
    exit 2
  fi
  if [ -L "$ARCHUNIT_JAR" ] || [ ! -f "$ARCHUNIT_JAR" ]; then
    printf 'error: missing or symlink %s (pass --build-java-tools or --skip-java-tools)\n' "$ARCHUNIT_JAR" >&2
    exit 2
  fi
  mkdir -p -- "${STAGE_DIR}/tools"
  cp -- "$SPOTLESS_JAR" "${STAGE_DIR}/tools/spotless-cli.jar"
  cp -- "$ARCHUNIT_JAR" "${STAGE_DIR}/tools/archunit-runner.jar"
  chmod 0644 "${STAGE_DIR}/tools/spotless-cli.jar" "${STAGE_DIR}/tools/archunit-runner.jar"
  TOOLS_INCLUDED=1
fi

# 3b. Optional standalone PMD CLI directory (bin/, conf/, lib/).
# NOTE: manifest.json pins the SHA-256 of bin/pmd (matching rule_runner_jdk's
# bin/java model). It verifies the pinned archive at release time and the
# entrypoint script, not same-user post-install modification of lib/ or conf/.
PMD_INCLUDED=0
if [ -n "$PMD_DIR" ]; then
  reject_unsafe_path "$PMD_DIR" "--pmd-dir"
  if [ -L "$PMD_DIR" ] || [ ! -d "$PMD_DIR" ]; then
    printf 'error: --pmd-dir must be a real directory: %s\n' "$PMD_DIR" >&2
    exit 2
  fi
  if [ -L "${PMD_DIR}/bin/pmd" ] || [ ! -f "${PMD_DIR}/bin/pmd" ]; then
    printf 'error: --pmd-dir missing regular file bin/pmd\n' >&2
    exit 2
  fi
  for req in "conf" "lib"; do
    if [ -L "${PMD_DIR}/${req}" ] || [ ! -d "${PMD_DIR}/${req}" ]; then
      printf 'error: --pmd-dir missing directory %s\n' "$req" >&2
      exit 2
    fi
  done
  PMD_CORE_COUNT="$(find "${PMD_DIR}/lib" -maxdepth 1 -type f -name 'pmd-core-*.jar' | wc -l | tr -d ' ')"
  if [ "$PMD_CORE_COUNT" -ne 1 ]; then
    printf 'error: --pmd-dir/lib must contain exactly one pmd-core-<version>.jar (found %s)\n' "$PMD_CORE_COUNT" >&2
    exit 2
  fi
  mkdir -p -- "${STAGE_DIR}/tools/pmd"
  python3 - "$PMD_DIR" "${STAGE_DIR}/tools/pmd" <<'PY'
import os, shutil, stat, sys
src_root, dst_root = sys.argv[1:3]
for cur_dir, dirnames, filenames in os.walk(src_root, followlinks=False):
    rel_dir = os.path.relpath(cur_dir, src_root)
    dst_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
    os.makedirs(dst_dir, exist_ok=True)
    for d in dirnames:
        full_d = os.path.join(cur_dir, d)
        if os.path.islink(full_d):
            sys.exit(f"refusing symlink directory in pmd: {os.path.relpath(full_d, src_root)}")
    for name in filenames:
        src_p = os.path.join(cur_dir, name)
        st = os.lstat(src_p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            sys.exit(f"refusing symlink or non-regular file in pmd: {os.path.relpath(src_p, src_root)}")
        shutil.copy2(src_p, os.path.join(dst_dir, name))
PY
  chmod 0755 "${STAGE_DIR}/tools/pmd/bin/pmd"
  PMD_INCLUDED=1
fi

# 4. Copy templates recursively (regular non-symlink files and directories only).
if [ -L "${REPO_ROOT}/templates" ]; then
  printf 'error: refusing symlink templates directory: %s\n' "${REPO_ROOT}/templates" >&2
  exit 2
fi
if [ -d "${REPO_ROOT}/templates" ]; then
  python3 - "${REPO_ROOT}/templates" "${STAGE_DIR}/templates" <<'PY'
import os, shutil, stat, sys
src_root, dst_root = sys.argv[1:3]
for cur_dir, dirnames, filenames in os.walk(src_root, followlinks=False):
    dirnames.sort()
    filenames.sort()
    rel_dir = os.path.relpath(cur_dir, src_root)
    dst_dir = dst_root if rel_dir == "." else os.path.join(dst_root, rel_dir)
    os.makedirs(dst_dir, exist_ok=True)
    for d in dirnames:
        full_d = os.path.join(cur_dir, d)
        if os.path.islink(full_d):
            print(f"error: refusing symlink template directory: {full_d}", file=sys.stderr)
            sys.exit(2)
    for name in filenames:
        src_p = os.path.join(cur_dir, name)
        st = os.lstat(src_p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            print(f"error: refusing symlink or non-regular template: {src_p}", file=sys.stderr)
            sys.exit(2)
        dst_p = os.path.join(dst_dir, name)
        shutil.copyfile(src_p, dst_p)
        os.chmod(dst_p, 0o755 if name.endswith(".sh") else 0o644)
PY
fi

# 5. Generate strict schema_version=1 manifest.json (compatible with internal/runtime.LoadManifest).
XZHI_REPO_ROOT="$REPO_ROOT" python3 - "$STAGE_DIR" "$VERSION" "$INSTALL_PREFIX" "$JRE_INCLUDED" "$TOOLS_INCLUDED" "$PMD_INCLUDED" <<'PY'
import hashlib
import json
import os
import stat
import sys

stage_dir, version, install_prefix, jre_inc, tools_inc, pmd_inc = sys.argv[1:7]
jre_included = jre_inc == "1"
tools_included = tools_inc == "1"
pmd_included = pmd_inc == "1"

# Verify zero symlinks anywhere inside the staged bundle before packaging.
for cur_dir, dirnames, filenames in os.walk(stage_dir, followlinks=False):
    for d in dirnames:
        full_d = os.path.join(cur_dir, d)
        if os.path.islink(full_d):
            sys.exit(f"refusing symlink directory in bundle: {os.path.relpath(full_d, stage_dir)}")
    for name in filenames:
        full_p = os.path.join(cur_dir, name)
        st = os.lstat(full_p)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            sys.exit(f"refusing non-regular or symlink file in bundle: {os.path.relpath(full_p, stage_dir)}")

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def read_java_version(jre_dir):
    rel_file = os.path.join(jre_dir, "release")
    if os.path.isfile(rel_file):
        with open(rel_file, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if line.startswith("JAVA_VERSION="):
                    val = line.split("=", 1)[1].strip().strip('"')
                    if val:
                        return val
    return "21"

tools = {
    "xzhi": {
        "version": version,
        "path": f"{install_prefix}/bin/xzhi",
        "sha256": sha256_file(os.path.join(stage_dir, "bin", "xzhi")),
    }
}

if jre_included:
    jre_dir = os.path.join(stage_dir, "jre-21")
    tools["rule_runner_jdk"] = {
        "version": read_java_version(jre_dir),
        "path": f"{install_prefix}/jre-21/bin/java",
        "sha256": sha256_file(os.path.join(jre_dir, "bin", "java")),
    }

def read_pom_version(pom_path, fallback):
    import xml.etree.ElementTree as ET
    try:
        root = ET.parse(pom_path).getroot()
        for child in root:
            tag = child.tag.split("}", 1)[-1]
            if tag == "version" and child.text and child.text.strip():
                return child.text.strip()
    except Exception:
        pass
    return fallback

if tools_included:
    repo_root = os.environ.get("XZHI_REPO_ROOT", "")
    spotless_ver = read_pom_version(os.path.join(repo_root, "tools", "spotless-cli", "pom.xml"), "1.0.0")
    archunit_ver = read_pom_version(os.path.join(repo_root, "tools", "archunit-runner", "pom.xml"), "1.0.0")
    tools["spotless_cli"] = {
        "version": spotless_ver,
        "path": f"{install_prefix}/tools/spotless-cli.jar",
        "sha256": sha256_file(os.path.join(stage_dir, "tools", "spotless-cli.jar")),
    }
    tools["archunit_runner"] = {
        "version": archunit_ver,
        "path": f"{install_prefix}/tools/archunit-runner.jar",
        "sha256": sha256_file(os.path.join(stage_dir, "tools", "archunit-runner.jar")),
    }

if pmd_included:
    pmd_bin = os.path.join(stage_dir, "tools", "pmd", "bin", "pmd")
    lib_dir = os.path.join(stage_dir, "tools", "pmd", "lib")
    cores = sorted(
        f for f in os.listdir(lib_dir)
        if f.startswith("pmd-core-") and f.endswith(".jar") and os.path.isfile(os.path.join(lib_dir, f))
    )
    if len(cores) != 1:
        print(f"error: expected exactly one pmd-core-*.jar in tools/pmd/lib, found {len(cores)}", file=sys.stderr)
        sys.exit(2)
    pmd_ver = cores[0][len("pmd-core-"):-len(".jar")]
    import re
    if not pmd_ver or not re.fullmatch(r"[A-Za-z0-9._+-]+", pmd_ver):
        print(f"error: invalid PMD version parsed from {cores[0]!r}", file=sys.stderr)
        sys.exit(2)
    tools["pmd"] = {
        "version": pmd_ver,
        "path": f"{install_prefix}/tools/pmd/bin/pmd",
        "sha256": sha256_file(pmd_bin),
    }

with open(os.path.join(stage_dir, "tool-sources.json"), encoding="utf-8") as fh:
    for name, entry in json.load(fh)["tools"].items():
        tools[name] = {**entry, "path": install_prefix + "/" + entry["path"]}

manifest = {
    "schema_version": 1,
    "tools": tools,
}
manifest_path = os.path.join(stage_dir, "manifest.json")
with open(manifest_path, "w", encoding="utf-8", newline="\n") as fh:
    json.dump(manifest, fh, indent=2, ensure_ascii=False)
    fh.write("\n")
os.chmod(manifest_path, 0o644)
PY

TAR_PATH="${OUT_ABS}/${PKG_NAME}.tar.gz"
SHA_PATH="${TAR_PATH}.sha256"

COPYFILE_DISABLE=1 tar -C "$STAGE_BASE" -czf "$TAR_PATH" "$PKG_NAME"

if command -v sha256sum >/dev/null 2>&1; then
  (cd "$OUT_ABS" && sha256sum "${PKG_NAME}.tar.gz" > "$SHA_PATH")
else
  (cd "$OUT_ABS" && shasum -a 256 "${PKG_NAME}.tar.gz" > "$SHA_PATH")
fi

printf 'packaged: %s\n' "$TAR_PATH"
printf 'checksum: %s\n' "$SHA_PATH"
