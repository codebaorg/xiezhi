#!/usr/bin/env bash
set -euo pipefail

# Shared helper invoked by .github/workflows/ci-gate.yml from the pinned
# codebaorg/xiezhi checkout so secret-scan and java-check share one validated
# implementation for event parsing, runner isolation, verified archive install,
# and trusted central policy staging.

subcmd="${1:-}"
shift || true

is_valid_oid() {
  [[ "${1:-}" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]] && [[ ! "${1:-}" =~ ^0+$ ]]
}

is_valid_sha256() {
  [[ "${1:-}" =~ ^[0-9a-f]{64}$ ]]
}

cmd_resolve_event() {
  local event_name="${EVENT_NAME:-}"
  local base_sha=""
  local target_sha=""
  case "$event_name" in
    pull_request)
      base_sha="${PR_BASE_SHA:-}"
      target_sha="${PR_HEAD_SHA:-}"
      ;;
    merge_group)
      base_sha="${MG_BASE_SHA:-}"
      target_sha="${MG_HEAD_SHA:-}"
      ;;
    *)
      echo "error: unsupported event '${event_name}' (expected pull_request or merge_group)" >&2
      exit 1
      ;;
  esac
  if ! is_valid_oid "$base_sha"; then
    echo "error: invalid base commit SHA '${base_sha}'" >&2
    exit 1
  fi
  if ! is_valid_oid "$target_sha"; then
    echo "error: invalid target commit SHA '${target_sha}'" >&2
    exit 1
  fi

  # Enforce Phase 1 ephemeral runner isolation boundary and supported Unix platforms.
  local runs_on="${RUNS_ON:-ubuntu-latest}"
  local allow_self_hosted="${ALLOW_SELF_HOSTED_EPHEMERAL:-false}"
  case "$runs_on" in
    windows-*|Windows-*|*windows*)
      echo "error: runs_on='${runs_on}' is unsupported; ci-gate.yml / scripts/install.sh only supports linux-amd64, linux-arm64, and darwin-arm64" >&2
      exit 1
      ;;
    ubuntu-latest|ubuntu-24.04|ubuntu-22.04|ubuntu-24.04-arm|ubuntu-22.04-arm|macos-latest|macos-15|macos-14)
      ;;
    *)
      if [[ "$allow_self_hosted" != "true" ]]; then
        echo "error: runs_on='${runs_on}' is not a supported GitHub-hosted ephemeral Unix runner; Phase 1 isolation requires clean single-use runners (set allow_self_hosted_ephemeral=true ONLY for guaranteed ephemeral Linux/macOS self-hosted runners)" >&2
        exit 1
      fi
      echo "warning: allow_self_hosted_ephemeral=true enabled for runs_on='${runs_on}'; caller is responsible for guaranteeing single-use runner isolation" >&2
      ;;
  esac

  local java_checks="java"
  if [[ -n "${INPUT_CHECKS+x}" ]]; then
    java_checks="$(python3 - "${INPUT_CHECKS}" <<'PY'
import sys
allowed = {"gitleaks", "java", "pmd", "spotless", "archunit", "enforcer"}
raw = [x.strip() for x in sys.argv[1].split(",") if x.strip()]
if not raw:
    raise SystemExit("error: empty checks input")
out = []
for tok in raw:
    if tok not in allowed:
        raise SystemExit(f"error: unsupported check token {tok!r}")
    if tok != "gitleaks" and tok not in out:
        out.append(tok)
print(",".join(out) if out else "java")
PY
)"
  fi

  local out_file="${GITHUB_OUTPUT:-/dev/stdout}"
  {
    echo "base_sha=${base_sha}"
    echo "target_sha=${target_sha}"
    echo "java_checks=${java_checks}"
  } >> "$out_file"
}

cmd_install_verified() {
  local trusted_dir="${TRUSTED_DIR:-$PWD/_xzhi_trusted}"
  local compat_file="${trusted_dir}/scripts/compat-manifest.json"
  local compat_sha="${COMPAT_SHA:-}"
  local rt_ver_override="${RUNTIME_VER:-}"
  local rules_ver_override="${RULES_VER:-}"
  local rt_archive_sha_in="${RUNTIME_ARCHIVE_SHA:-}"
  local rules_archive_sha_in="${RULES_ARCHIVE_SHA:-}"
  local offline_dir="${OFFLINE_DIR:-}"
  local runner_temp="${RUNNER_TEMP:-$(mktemp -d)}"

  if [[ ! -f "$compat_file" || -L "$compat_file" ]]; then
    echo "error: trusted compat-manifest.json missing at ${compat_file}" >&2
    exit 1
  fi
  if [[ -n "$compat_sha" ]]; then
    if ! is_valid_sha256 "$compat_sha"; then
      echo "error: compat_manifest_sha256 must be 64 lowercase hex characters" >&2
      exit 1
    fi
    python3 - "$compat_file" "$compat_sha" <<'PY'
import hashlib, pathlib, sys
got = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()
if got != sys.argv[2]:
    raise SystemExit(f"error: compat-manifest.json sha256 {got} != expected {sys.argv[2]}")
PY
  fi

  local os_name raw_arch arch platform
  os_name="$(uname -s | tr '[:upper:]' '[:lower:]')"
  raw_arch="$(uname -m)"
  case "$raw_arch" in
    x86_64|amd64) arch="amd64" ;;
    arm64|aarch64) arch="arm64" ;;
    *) echo "error: unsupported runner arch: ${raw_arch}" >&2; exit 1 ;;
  esac
  platform="${os_name}-${arch}"
  case "$platform" in
    darwin-arm64|linux-amd64|linux-arm64) ;;
    *)
      echo "error: unsupported runner platform '${platform}' (ci-gate.yml / scripts/install.sh supports darwin-arm64, linux-amd64, linux-arm64)" >&2
      exit 1
      ;;
  esac

  local parsed
  parsed="$(python3 - "$compat_file" "$platform" "$rt_ver_override" "$rules_ver_override" "$rt_archive_sha_in" "$rules_archive_sha_in" <<'PY'
import json, re, shlex, sys

compat_path, plat, rt_ov, ru_ov, rt_sha_in, ru_sha_in = sys.argv[1:]
d = json.load(open(compat_path, encoding="utf-8"))
if not isinstance(d, dict) or d.get("schema_version") != 1:
    raise SystemExit("error: unsupported compat-manifest.json schema_version")

rt_ver = rt_ov or str(d.get("runtime_version", ""))
ru_ver = ru_ov or str(d.get("rules_version", ""))
if not rt_ver or not ru_ver:
    raise SystemExit("error: compat-manifest.json missing runtime_version or rules_version")

# Unified CI gate requires xzhi >= 0.4.0 (introduces `xzhi plan` and protected CI guards).
m = re.match(r"^v?(\d+)\.(\d+)\.(\d+)", rt_ver)
if not m:
    raise SystemExit(f"error: invalid runtime_version {rt_ver!r}")
ver_tuple = tuple(int(x) for x in m.groups())
if ver_tuple < (0, 4, 0):
    raise SystemExit(
        f"error: runtime_version {rt_ver!r} does not support 'xzhi plan' required by unified CI gate; "
        "publish a runtime >= 0.4.0 and pin compat_manifest_ref (or supply runtime_version with "
        "pinned runtime_archive_sha256 and rules_archive_sha256)"
    )

rt_url = str(d.get("runtime_base_url", ""))
ru_url = str(d.get("rules_base_url", ""))
if rt_ov and rt_ov != str(d.get("runtime_version", "")):
    rt_url = f"https://github.com/codebaorg/xiezhi/releases/download/v{rt_ver}"
if ru_ov and ru_ov != str(d.get("rules_version", "")):
    ru_url = f"https://github.com/codebaorg/xzhi-rules/releases/download/v{ru_ver}"
if not rt_url:
    rt_url = f"https://github.com/codebaorg/xiezhi/releases/download/v{rt_ver}"
if not ru_url:
    ru_url = f"https://github.com/codebaorg/xzhi-rules/releases/download/v{ru_ver}"

cm_rt_sha = ""
if rt_ver == str(d.get("runtime_version", "")):
    cm_rt_sha = str((d.get("runtime_sha256") or {}).get(plat, ""))
cm_ru_sha = ""
if ru_ver == str(d.get("rules_version", "")):
    cm_ru_sha = str(d.get("rules_sha256") or "")

hex64 = re.compile(r"^[0-9a-f]{64}$")
def resolve_pin(label, supplied, manifest_pin):
    if supplied and not hex64.match(supplied):
        raise SystemExit(f"error: {label} must be 64 lowercase hex characters")
    if manifest_pin and not hex64.match(manifest_pin):
        raise SystemExit(f"error: compat-manifest {label} is invalid")
    if supplied and manifest_pin and supplied != manifest_pin:
        raise SystemExit(f"error: {label} ({supplied}) conflicts with compat-manifest ({manifest_pin})")
    eff = supplied or manifest_pin
    if not eff:
        raise SystemExit(
            f"error: pinned {label} is required (provide in compat-manifest.json or via workflow input) "
            "before executing downloaded archives"
        )
    return eff

eff_rt_sha = resolve_pin("runtime_archive_sha256", rt_sha_in, cm_rt_sha)
eff_ru_sha = resolve_pin("rules_archive_sha256", ru_sha_in, cm_ru_sha)

for k, v in (
    ("EFF_RT_VER", rt_ver),
    ("EFF_RU_VER", ru_ver),
    ("EFF_RT_URL", rt_url),
    ("EFF_RU_URL", ru_url),
    ("EFF_RT_SHA", eff_rt_sha),
    ("EFF_RU_SHA", eff_ru_sha),
):
    print(f"{k}={shlex.quote(v)}")
PY
)"
  eval "$parsed"

  local rt_pkg="xzhi-runtime-${EFF_RT_VER}-${platform}.tar.gz"
  local ru_pkg="xzhi-rules-${EFF_RU_VER}.tar.gz"
  local verified_dl="${runner_temp}/xzhi-verified-dl"
  rm -rf "$verified_dl"
  mkdir -p "$verified_dl"

  if [[ -n "$offline_dir" ]]; then
    cp -f "${offline_dir}/${rt_pkg}" "${verified_dl}/${rt_pkg}"
    cp -f "${offline_dir}/${rt_pkg}.sha256" "${verified_dl}/${rt_pkg}.sha256"
    cp -f "${offline_dir}/${ru_pkg}" "${verified_dl}/${ru_pkg}"
    cp -f "${offline_dir}/${ru_pkg}.sha256" "${verified_dl}/${ru_pkg}.sha256"
  else
    curl -fsSL --retry 3 --retry-delay 2 -o "${verified_dl}/${rt_pkg}" "${EFF_RT_URL}/${rt_pkg}"
    curl -fsSL --retry 3 --retry-delay 2 -o "${verified_dl}/${rt_pkg}.sha256" "${EFF_RT_URL}/${rt_pkg}.sha256"
    curl -fsSL --retry 3 --retry-delay 2 -o "${verified_dl}/${ru_pkg}" "${EFF_RU_URL}/${ru_pkg}"
    curl -fsSL --retry 3 --retry-delay 2 -o "${verified_dl}/${ru_pkg}.sha256" "${EFF_RU_URL}/${ru_pkg}.sha256"
  fi

  # Independently verify BOTH archives against pinned digests BEFORE invoking install.sh or any binary.
  python3 - "$verified_dl" "$rt_pkg" "$EFF_RT_SHA" "$ru_pkg" "$EFF_RU_SHA" <<'PY'
import hashlib, pathlib, sys
dl, rt_name, rt_pin, ru_name, ru_pin = sys.argv[1:]
for name, pin in ((rt_name, rt_pin), (ru_name, ru_pin)):
    arc = pathlib.Path(dl) / name
    got = hashlib.sha256(arc.read_bytes()).hexdigest()
    if got != pin:
        raise SystemExit(f"error: {name} sha256 {got} != pinned {pin}")
    sha_file = pathlib.Path(dl) / f"{name}.sha256"
    expected_line = f"{pin}  {name}"
    if sha_file.read_text(encoding="utf-8").strip() != expected_line:
        raise SystemExit(f"error: {name}.sha256 does not match pinned digest {pin}")
PY

  local xzhi_base="${runner_temp}/xzhi-home"
  rm -rf "$xzhi_base"
  XZHI_BASE="$xzhi_base" \
  XZHI_COMPAT_MANIFEST="$compat_file" \
  XZHI_VERSION="$EFF_RT_VER" \
  XZHI_RULES_VERSION="$EFF_RU_VER" \
  XZHI_OFFLINE_DIR="$verified_dl" \
  bash "${trusted_dir}/scripts/install.sh"

  local rt_dir rules_dir xzhi_bin
  rt_dir="$(cd "${xzhi_base}/runtime/current" && pwd -P)"
  rules_dir="$(cd "${xzhi_base}/rules/current" && pwd -P)"
  xzhi_bin="${rt_dir}/bin/xzhi"

  # Explicitly verify installed CLI supports `xzhi plan`.
  if ! "$xzhi_bin" plan --help >/dev/null 2>&1; then
    echo "error: installed xzhi runtime (${EFF_RT_VER}) does not support 'xzhi plan'" >&2
    exit 1
  fi

  local out_file="${GITHUB_OUTPUT:-/dev/stdout}"
  {
    echo "xzhi_bin=${xzhi_bin}"
    echo "manifest_path=${rt_dir}/manifest.json"
    echo "rules_pack=${rules_dir}"
  } >> "$out_file"
}

cmd_prepare_policy() {
  local trusted_dir="${TRUSTED_DIR:-$PWD/_xzhi_trusted}"
  local policy_rel="${POLICY_REL:-}"
  local runner_temp="${RUNNER_TEMP:-$(mktemp -d)}"
  local policy_out=""

  if [[ -n "$policy_rel" ]]; then
    policy_out="$(python3 - "$trusted_dir" "$policy_rel" "$runner_temp" <<'PY'
import os, pathlib, shutil, sys
trusted_root = pathlib.Path(sys.argv[1]).resolve(strict=True)
rel = sys.argv[2]
out_dir = pathlib.Path(sys.argv[3])
if rel.startswith("/") or "\\" in rel or ".." in pathlib.PurePosixPath(rel).parts:
    raise SystemExit("error: unsafe policy_config_path")
cand = trusted_root / rel
if not cand.exists() or cand.is_symlink() or not cand.is_file():
    raise SystemExit("error: policy_config_path must be a regular file inside trusted repo")
resolved = cand.resolve(strict=True)
if not resolved.is_relative_to(trusted_root):
    raise SystemExit("error: policy_config_path escapes trusted root")
ext = cand.suffix.lower()
if ext not in (".yaml", ".yml", ".json"):
    raise SystemExit(f"error: unsupported policy_config_path extension {ext!r} (expected .yaml, .yml, or .json)")
dest = out_dir / f"xzhi-policy{ext}"
shutil.copyfile(resolved, dest)
os.chmod(dest, 0o600)
print(dest)
PY
)"
  else
    policy_out="${runner_temp}/xzhi-policy.yaml"
    cat > "$policy_out" <<'YAML'
schema_version: 1
rules:
  gitleaks: block
  pmd: block
  spotless: block
  archunit: block
  enforcer: warn
YAML
    chmod 600 "$policy_out"
  fi

  local out_file="${GITHUB_OUTPUT:-/dev/stdout}"
  echo "policy_config=${policy_out}" >> "$out_file"
}

case "$subcmd" in
  resolve-event)    cmd_resolve_event "$@" ;;
  install-verified) cmd_install_verified "$@" ;;
  prepare-policy)   cmd_prepare_policy "$@" ;;
  *)
    echo "usage: $0 <resolve-event|install-verified|prepare-policy>" >&2
    exit 2
    ;;
esac
