#!/bin/sh
# xzhi-wrapper.sh — Stable, zero-hardcoded-path launcher for xzhi runtime + rules packs.
#
# Resolves controlled runtime and rules pack symlinks:
#   XZHI_RUNTIME_CURRENT  (default: /opt/xzhi/runtime/current)
#   XZHI_RULES_CURRENT    (default: /opt/xzhi/rules/current)
#
# Before exec'ing xzhi, validates that:
#   1. The runtime pointer does not traverse ".." or escape <runtime-root>/releases/.
#   2. manifest.json is strict schema_version=1 JSON (no duplicate keys).
#   3. bin/xzhi AND every manifest tool entry belonging to the active runtime
#      directory (e.g. rule_runner_jdk, spotless_cli, archunit_runner) are
#      regular non-symlink files matching their pinned SHA-256 digests.
#   4. Forces XZHI_MANIFEST to the verified manifest.json (overwriting any
#      caller-supplied value to prevent untrusted manifest injection).
#   5. Exports XZHI_RULES_PACK from XZHI_RULES_CURRENT when unset and present.
#
# Never prints to stdout on wrapper failure (stderr only, exit 2), protecting
# pure-JSON agent hook protocols (post-tool / stop) and pre-push stdin forwarding.
set -eu

fail() {
  printf 'xzhi-wrapper: %s\n' "$1" >&2
  exit 2
}

has_unsafe_path() {
  _p="$1"
  [ -n "$_p" ] || return 0
  case "$_p" in
    *\\*|*//*|*/../*|*/..|../*|..|*/./*|*/.|./*|.)
      return 0
      ;;
  esac
  if printf '%s' "$_p" | LC_ALL=C grep -q '[[:cntrl:]]'; then
    return 0
  fi
  return 1
}

# Literal prefix stripping (no shell glob expansion when paths contain [ or ]).
strip_literal_prefix() {
  _str="$1"
  _prefix="$2"
  _plen="${#_prefix}"
  _slen="${#_str}"
  [ "$_slen" -gt "$_plen" ] || return 1
  _head="$(printf '%s' "$_str" | cut -c "1-${_plen}")"
  [ "$_head" = "$_prefix" ] || return 1
  _start=$((_plen + 1))
  printf '%s' "$_str" | cut -c "${_start}-"
}

resolve_controlled_dir() {
  _link="$1"
  _label="$2"
  if has_unsafe_path "$_link"; then
    fail "${_label}_unsafe_path"
  fi
  case "$_link" in
    /*) ;;
    *) fail "${_label}_must_be_absolute" ;;
  esac
  if [ -L "$_link" ]; then
    _base="$(basename -- "$_link")"
    [ "$_base" = "current" ] || fail "${_label}_unexpected_symlink"
    _parent="$(dirname -- "$_link")"
    _releases="${_parent}/releases"
    [ ! -L "$_releases" ] || fail "${_label}_releases_symlink_forbidden"
    [ -d "$_releases" ] || fail "${_label}_releases_missing"
    _target="$(readlink "$_link")" || fail "${_label}_readlink_failed"
    if has_unsafe_path "$_target"; then
      fail "${_label}_symlink_target_unsafe"
    fi
    case "$_target" in
      /*) _cand="$_target" ;;
      *) _cand="${_parent}/${_target}" ;;
    esac
    _rel="$(strip_literal_prefix "$_cand" "${_releases}/")" || fail "${_label}_symlink_escapes_releases"
    case "$_rel" in
      ""|*/*) fail "${_label}_symlink_target_invalid" ;;
    esac
    [ ! -L "$_cand" ] || fail "${_label}_target_symlink_forbidden"
    [ -d "$_cand" ] || fail "${_label}_target_not_directory"
    printf '%s\n' "$_cand"
  elif [ -d "$_link" ]; then
    printf '%s\n' "$_link"
  else
    fail "${_label}_not_found"
  fi
}

command -v python3 >/dev/null 2>&1 || fail "python3_required"

RUNTIME_CURRENT="${XZHI_RUNTIME_CURRENT:-/opt/xzhi/runtime/current}"
RULES_CURRENT="${XZHI_RULES_CURRENT:-/opt/xzhi/rules/current}"

RUNTIME_DIR="$(resolve_controlled_dir "$RUNTIME_CURRENT" "runtime")"

MANIFEST_PATH="${RUNTIME_DIR}/manifest.json"
[ ! -L "$MANIFEST_PATH" ] || fail "manifest_symlink_forbidden"
[ -f "$MANIFEST_PATH" ] || fail "manifest_missing"

XZHI_BIN="${RUNTIME_DIR}/bin/xzhi"
[ ! -L "$XZHI_BIN" ] || fail "xzhi_binary_symlink_forbidden"
[ -f "$XZHI_BIN" ] || fail "xzhi_binary_missing"
[ -x "$XZHI_BIN" ] || fail "xzhi_binary_not_executable"

# Strictly validate manifest.json (schema_version=1, no duplicate keys) and verify
# SHA-256 + non-symlink regular file status for bin/xzhi and all runtime-local tools.
python3 - "$MANIFEST_PATH" "$RUNTIME_DIR" "$XZHI_BIN" <<'PY'
import hashlib
import hmac
import json
import os
import stat
import sys

manifest_path, runtime_dir, xzhi_bin = sys.argv[1:4]

def fail(code):
    sys.stderr.write(f"xzhi-wrapper: {code}\n")
    sys.exit(2)

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

def verify_regular_no_symlink(path, expected_sha, require_exec, err_prefix):
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        fail(f"{err_prefix}_missing")
    except OSError:
        fail(f"{err_prefix}_stat_failed")
    if stat.S_ISLNK(st.st_mode):
        fail(f"{err_prefix}_symlink_forbidden")
    if not stat.S_ISREG(st.st_mode):
        fail(f"{err_prefix}_not_regular")
    if require_exec and (st.st_mode & 0o111) == 0:
        fail(f"{err_prefix}_not_executable")
    actual = sha256_file(path)
    if not hmac.compare_digest(actual, expected_sha):
        fail(f"{err_prefix}_sha256_mismatch")

def valid_sha256(s):
    return isinstance(s, str) and len(s) == 64 and all(c in "0123456789abcdef" for c in s)

def map_to_runtime_local(tool_path):
    if not isinstance(tool_path, str) or not tool_path.startswith("/") or "\\" in tool_path:
        fail("manifest_tool_path_invalid")
    segs = tool_path.split("/")
    if any(s in (".", "..") for s in segs) or "//" in tool_path:
        fail("manifest_tool_path_invalid")
    if tool_path.startswith(runtime_dir + "/"):
        return tool_path
    # Handle relocatable runtime copies (e.g. /opt/xzhi/runtime/releases/<ver>/tools/...)
    marker = "/releases/"
    idx = tool_path.rfind(marker)
    if idx >= 0:
        after = tool_path[idx + len(marker):]
        parts = after.split("/", 1)
        if len(parts) == 2 and parts[1]:
            cand = os.path.join(runtime_dir, parts[1])
            if os.path.lexists(cand):
                return cand
    return None

try:
    with open(manifest_path, "rb") as fh:
        raw = fh.read(262145)
    if len(raw) > 262144:
        fail("manifest_too_large")
    def no_dup(pairs):
        d = {}
        for k, v in pairs:
            if k in d:
                raise ValueError("duplicate_key")
            d[k] = v
        return d
    doc = json.loads(raw.decode("utf-8"), object_pairs_hook=no_dup)
except SystemExit:
    raise
except Exception:
    fail("manifest_invalid")

if not isinstance(doc, dict) or set(doc.keys()) != {"schema_version", "tools"}:
    fail("manifest_schema_invalid")
if doc.get("schema_version") != 1:
    fail("manifest_unsupported_schema_version")
tools = doc.get("tools")
if not isinstance(tools, dict) or not tools:
    fail("manifest_tools_invalid")

xzhi_entry = tools.get("xzhi")
if not isinstance(xzhi_entry, dict) or not valid_sha256(xzhi_entry.get("sha256")):
    fail("manifest_xzhi_invalid")

verify_regular_no_symlink(xzhi_bin, xzhi_entry["sha256"], True, "xzhi")

for name, entry in tools.items():
    if not isinstance(name, str) or not isinstance(entry, dict):
        fail("manifest_tool_invalid")
    sha = entry.get("sha256")
    if not valid_sha256(sha):
        fail("manifest_tool_sha256_invalid")
    if name == "xzhi":
        continue
    local_path = map_to_runtime_local(entry.get("path"))
    if local_path is None:
        continue
    require_exec = not local_path.lower().endswith(".jar")
    verify_regular_no_symlink(local_path, sha, require_exec, name)
PY

# Force XZHI_MANIFEST to the verified manifest.json (never honor caller-preset overrides).
XZHI_MANIFEST="$MANIFEST_PATH"
export XZHI_MANIFEST

if [ -z "${XZHI_RULES_PACK:-}" ] && { [ -e "$RULES_CURRENT" ] || [ -L "$RULES_CURRENT" ]; }; then
  RULES_DIR="$(resolve_controlled_dir "$RULES_CURRENT" "rules")"
  XZHI_RULES_PACK="$RULES_DIR"
  export XZHI_RULES_PACK
fi

exec "$XZHI_BIN" "$@"
