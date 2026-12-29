#!/usr/bin/env python3
"""Offline tests for scripts/install.sh (shim, --check, --rollback) and scripts/install.ps1 invariants."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import tarfile
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parents[2]
INSTALL_SH = REPO_ROOT / "scripts" / "install.sh"
INSTALL_PS1 = REPO_ROOT / "scripts" / "install.ps1"


def host_platform():
    sys_name = platform.system().lower()
    machine = platform.machine().lower()
    arch = "arm64" if machine in ("arm64", "aarch64") else "amd64"
    return f"{sys_name}-{arch}"


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def build_tar_gz(dest: Path, root_name: str, files: dict[str, tuple[bytes, int]]) -> str:
    with tarfile.open(dest, "w:gz") as tf:
        for rel, (content, mode) in sorted(files.items()):
            info = tarfile.TarInfo(f"{root_name}/{rel}")
            info.size = len(content)
            info.mode = mode
            tf.addfile(info, io.BytesIO(content))
    digest = sha256_bytes(dest.read_bytes())
    Path(str(dest) + ".sha256").write_text(f"{digest}  {dest.name}\n", encoding="utf-8")
    return digest


def build_offline_runtime(offline_dir: Path, ver: str, plat: str, xzhi_bin: bytes, launcher_bin: bytes) -> str:
    pkg_name = f"xzhi-runtime-{ver}-{plat}"
    fake_base = f"/opt/placeholder/runtime/releases/{ver}"
    files: dict[str, tuple[bytes, int]] = {
        "bin/xzhi": (xzhi_bin, 0o755),
        "bin/xzhi-launcher": (launcher_bin, 0o755),
        "bin/gitleaks": (b"#!/bin/sh\nexit 0\n", 0o755),
        "bin/lefthook": (b"#!/bin/sh\nexit 0\n", 0o755),
        "bin/rulesync": (b"#!/bin/sh\nexit 0\n", 0o755),
        "jre21/bin/java": (b"#!/bin/sh\nexit 0\n", 0o755),
        "pmd/bin/pmd": (b"#!/bin/sh\nexit 0\n", 0o755),
        "lib/spotless-cli.jar": (b"jar-spotless-" + ver.encode(), 0o644),
        "lib/archunit-runner.jar": (b"jar-archunit-" + ver.encode(), 0o644),
    }
    tool_map = {
        "xzhi": ("bin/xzhi", ver),
        "gitleaks": ("bin/gitleaks", "8.24.0"),
        "lefthook": ("bin/lefthook", "1.11.0"),
        "rulesync": ("bin/rulesync", "1.0.0"),
        "rule_runner_jdk": ("jre21/bin/java", "21.0.6"),
        "pmd": ("pmd/bin/pmd", "7.7.0"),
        "spotless_cli": ("lib/spotless-cli.jar", "1.0.0"),
        "archunit_runner": ("lib/archunit-runner.jar", "1.0.0"),
    }
    tools = {}
    for name, (rel, tver) in tool_map.items():
        tools[name] = {
            "version": tver,
            "path": f"{fake_base}/{rel}",
            "sha256": sha256_bytes(files[rel][0]),
        }
    manifest = json.dumps({"schema_version": 1, "tools": tools}, indent=2).encode("utf-8") + b"\n"
    files["manifest.json"] = (manifest, 0o644)
    return build_tar_gz(offline_dir / f"{pkg_name}.tar.gz", pkg_name, files)


def build_offline_rules(offline_dir: Path, ver: str) -> str:
    pkg_name = f"xzhi-rules-{ver}"
    payloads = {
        "gitleaks/default.toml": b"[extend]\nuseDefault = true\n",
        "gitleaks/approved.ignore": b"",
        "rulesync.jsonc": b'{"targets":{"claudecode":{"rules":true,"mcp":true,"skills":true,"hooks":false,"permissions":false}}}\n',
        "rules/overview.md": f"# Rules {ver}\n".encode("utf-8"),
        "archunit/binding-policy.json": b'{"schema_version":1,"prefixes":{"org.template":"base_packages","org.template.domain":"domain_packages","org.template.infra":"infra_packages"}}\n',
        "archunit/default-rules.json": b'{"schema_version":1,"base_package":"org.template","domain_packages":["org.template.domain"],"service_packages":[],"infra_packages":["org.template.infra"],"forbidden_domain_imports":["org.template.infra"],"check_cycles":true}\n',
    }
    manifest_files = []
    files: dict[str, tuple[bytes, int]] = {}
    for rel, body in sorted(payloads.items()):
        files[rel] = (body, 0o644)
        manifest_files.append({"path": rel, "sha256": sha256_bytes(body), "size_bytes": len(body)})
    rules_manifest = json.dumps({
        "schema_version": 1,
        "rules_version": ver,
        "min_xzhi_version": "0.4.0",
        "files": manifest_files,
    }, indent=2).encode("utf-8") + b"\n"
    files["rules-manifest.json"] = (rules_manifest, 0o644)
    return build_tar_gz(offline_dir / f"{pkg_name}.tar.gz", pkg_name, files)


@unittest.skipUnless(os.name == "posix", "Unix install.sh tests require POSIX")
class InstallShUpgradeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.plat = host_platform()
        if cls.plat not in ("darwin-arm64", "linux-amd64", "linux-arm64"):
            raise unittest.SkipTest(f"unsupported host platform for install.sh: {cls.plat}")
        cls._tmp = tempfile.TemporaryDirectory(prefix="xzhi-install-test-", dir="/tmp")
        cls.work = Path(cls._tmp.name).resolve()
        cls.tmpdir = cls.work / "tmp"
        cls.tmpdir.mkdir()
        cls.offline = cls.work / "offline"
        cls.offline.mkdir()

        launcher_path = cls.work / "xzhi-launcher"
        subprocess.run(
            ["go", "build", "-o", str(launcher_path), "./cmd/xzhi-launcher"],
            cwd=REPO_ROOT, check=True, capture_output=True, text=True,
        )
        launcher_bytes = launcher_path.read_bytes()

        cls.rt_shas = {}
        cls.ru_shas = {}
        for rt_ver, ru_ver in (("0.4.1", "2026.12.2"), ("0.4.2", "2026.12.3")):
            xzhi_path = cls.work / f"xzhi-{rt_ver}"
            subprocess.run(
                ["go", "build", "-ldflags", f"-X main.Version={rt_ver}", "-o", str(xzhi_path), "./cmd/xzhi"],
                cwd=REPO_ROOT, check=True, capture_output=True, text=True,
            )
            cls.rt_shas[rt_ver] = build_offline_runtime(cls.offline, rt_ver, cls.plat, xzhi_path.read_bytes(), launcher_bytes)
            cls.ru_shas[ru_ver] = build_offline_rules(cls.offline, ru_ver)

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "_tmp"):
            cls._tmp.cleanup()

    def run_install(self, base: Path, *args: str, extra_env: dict[str, str] | None = None, check: bool = True):
        env = {k: v for k, v in os.environ.items()
               if k not in ("XZHI_HOME", "XZHI_BASE", "XZHI_VERSION", "XZHI_RULES_VERSION",
                            "XZHI_COMPAT_MANIFEST", "XZHI_OFFLINE_DIR", "XZHI_RUNTIME_CURRENT",
                            "XZHI_RULES_CURRENT", "XZHI_RULES_PACK")}
        env["XZHI_BASE"] = str(base)
        env["TMPDIR"] = str(self.tmpdir)
        if extra_env:
            env.update(extra_env)
        res = subprocess.run(
            ["bash", str(INSTALL_SH), *args],
            cwd=REPO_ROOT, env=env, capture_output=True, text=True, timeout=60,
        )
        if check and res.returncode != 0:
            self.fail(f"install.sh {args} failed rc={res.returncode}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}")
        return res

    def test_shim_check_upgrade_and_rollback_with_corrupted_current(self):
        base = self.work / "install-main"

        # 0. Mutual exclusion of --check and --rollback.
        bad = self.run_install(base, "--check", "--rollback", check=False)
        self.assertEqual(bad.returncode, 2)

        # 1. Read-only --check before any install leaves zero files behind.
        chk0 = self.run_install(
            base, "--check",
            extra_env={"XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2"},
        )
        self.assertIn("status: not-installed", chk0.stdout)
        self.assertFalse(base.exists(), "--check must perform zero writes")

        # 2. Install 0.4.1 + 2026.12.2 offline; verify stable shim works with only PATH=<base>/bin.
        cm1 = self.work / "cm-0.4.1.json"
        cm1.write_text(json.dumps({
            "schema_version": 1,
            "runtime_version": "0.4.1",
            "rules_version": "2026.12.2",
            "runtime_sha256": {self.plat: self.rt_shas["0.4.1"]},
            "rules_sha256": self.ru_shas["2026.12.2"],
        }), encoding="utf-8")
        inst1 = self.run_install(base, extra_env={"XZHI_COMPAT_MANIFEST": str(cm1), "XZHI_OFFLINE_DIR": str(self.offline)})
        self.assertIn(f'export PATH="{base}/bin:$PATH"', inst1.stdout)
        shim = base / "bin" / "xzhi"
        self.assertTrue(shim.is_file() and not shim.is_symlink())
        self.assertTrue(shim.stat().st_mode & stat.S_IXUSR)

        clean_env = {"PATH": f"{base / 'bin'}:{os.environ['PATH']}", "HOME": os.environ.get("HOME", "/tmp")}
        v1 = subprocess.run(["xzhi", "version"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(v1.stdout.strip(), "xzhi 0.4.1")
        doc1 = subprocess.run(["xzhi", "doctor", "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(doc1.stdout)["manifest"]["status"], "OK")
        # rules subcommand must not fail due to injected XZHI_RULES_PACK.
        rlist = subprocess.run(["xzhi", "rules", "list", "--root", str(base / "rules"), "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(rlist.stdout)["current_version"], "2026.12.2")

        # 3. --check reports up-to-date for same combo, update-available for 0.4.2, and downgrade note for 0.3.8.
        chk_same = self.run_install(base, "--check", extra_env={"XZHI_COMPAT_MANIFEST": str(cm1)})
        self.assertIn("status: up-to-date", chk_same.stdout)
        self.assertIn("sha256_pin: runtime=pinned rules=pinned", chk_same.stdout)
        chk_up = self.run_install(base, "--check", extra_env={"XZHI_VERSION": "0.4.2", "XZHI_RULES_VERSION": "2026.12.3"})
        self.assertIn("status: update-available", chk_up.stdout)
        self.assertIn("Next:", chk_up.stdout)
        chk_down = self.run_install(base, "--check", extra_env={"XZHI_VERSION": "0.3.8", "XZHI_RULES_VERSION": "2026.12.1"})
        self.assertIn("downgrade from combo mode", chk_down.stdout)

        # 4. Upgrade to 0.4.2 + 2026.12.3 offline.
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.2", "XZHI_RULES_VERSION": "2026.12.3", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        v2 = subprocess.run(["xzhi", "version"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(v2.stdout.strip(), "xzhi 0.4.2")
        active_data = json.loads((base / "active.json").read_text(encoding="utf-8"))
        self.assertEqual(active_data["runtime_version"], "0.4.2")
        self.assertEqual(active_data["previous"]["runtime_version"], "0.4.1")

        # 5. Corrupt current 0.4.2 xzhi binary; verify shim fails closed, and --rollback STILL recovers to 0.4.1!
        cur_xzhi = base / "runtime" / "releases" / "0.4.2" / "bin" / "xzhi"
        cur_xzhi.write_bytes(b"corrupted-binary")
        broken_call = subprocess.run(["xzhi", "version"], env=clean_env, capture_output=True, text=True)
        self.assertNotEqual(broken_call.returncode, 0)

        # Lock held must block rollback.
        lock_dir = base / ".install.lock"
        lock_dir.mkdir()
        blocked_rb = self.run_install(base, "--rollback", check=False)
        self.assertEqual(blocked_rb.returncode, 2)
        lock_dir.rmdir()

        rb = self.run_install(base, "--rollback")
        self.assertIn("Rollback complete! Active combo: runtime=0.4.1, rules=2026.12.2", rb.stdout)
        v_back = subprocess.run(["xzhi", "version"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(v_back.stdout.strip(), "xzhi 0.4.1")
        self.assertEqual(os.readlink(base / "runtime" / "current"), "releases/0.4.1")
        self.assertEqual(os.readlink(base / "rules" / "current"), "releases/2026.12.2")

        # 6. Rolling back again toward the corrupted 0.4.2 must be rejected BEFORE mutating active.json!
        rb_corrupt = self.run_install(base, "--rollback", check=False)
        self.assertNotEqual(rb_corrupt.returncode, 0)
        self.assertEqual(json.loads((base / "active.json").read_text(encoding="utf-8"))["runtime_version"], "0.4.1")

        # 7. Symlink along previous runtime path must be rejected by --rollback before mutating active.json.
        prev_bin = base / "runtime" / "releases" / "0.4.2" / "bin" / "xzhi"
        prev_bin.unlink()
        prev_bin.symlink_to(base / "runtime" / "releases" / "0.4.1" / "bin" / "xzhi")
        rb_symlink = self.run_install(base, "--rollback", check=False)
        self.assertNotEqual(rb_symlink.returncode, 0)
        self.assertIn("must not contain symlink", rb_symlink.stderr)
        self.assertEqual(json.loads((base / "active.json").read_text(encoding="utf-8"))["runtime_version"], "0.4.1")

    def test_shim_rejects_symlink_and_mismatched_active_json(self):
        base = self.work / "install-sec"
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        shim = base / "bin" / "xzhi"
        clean_env = {"PATH": f"{base / 'bin'}:{os.environ['PATH']}", "HOME": os.environ.get("HOME", "/tmp")}

        # Mismatched runtime_dir vs runtime_version fails closed.
        active = base / "active.json"
        orig = active.read_text(encoding="utf-8")
        bad = json.loads(orig)
        bad["runtime_dir"] = "runtime/releases/0.9.9"
        active.write_text(json.dumps(bad), encoding="utf-8")
        res = subprocess.run([str(shim), "version"], env=clean_env, capture_output=True, text=True)
        self.assertNotEqual(res.returncode, 0)
        self.assertIn("invalid active.json", res.stderr)
        active.write_text(orig, encoding="utf-8")

        # Symlinked active.json fails closed.
        real_copy = self.work / "real-active.json"
        real_copy.write_text(orig, encoding="utf-8")
        active.unlink()
        active.symlink_to(real_copy)
        res = subprocess.run([str(shim), "version"], env=clean_env, capture_output=True, text=True)
        self.assertEqual(res.returncode, 2)
        active.unlink()

        # Legacy fallback when active.json is absent still works via runtime/current.
        res = subprocess.run([str(shim), "version"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.strip(), "xzhi 0.4.1")


class InstallPs1StaticInvariantsTest(unittest.TestCase):
    def test_windows_installer_invariants(self):
        src = INSTALL_PS1.read_text(encoding="utf-8")
        # Must use [NullString]::Value for File.Replace under PowerShell 7.5.4.
        self.assertIn("[System.IO.File]::Replace($TmpPath, $DstPath, [NullString]::Value)", src)
        # Must expose -Check and -Rollback switches.
        self.assertIn("[switch]$Check", src)
        self.assertIn("[switch]$Rollback", src)
        # Must generate xzhi.cmd + xzhi-entry.ps1 and NEVER xzhi.ps1.
        self.assertIn('Join-Path $binDir "xzhi.cmd"', src)
        self.assertIn('Join-Path $binDir "xzhi-entry.ps1"', src)
        self.assertNotIn('"xzhi.ps1"', src)
        self.assertNotIn("'xzhi.ps1'", src)
        # Must check reparse points segment-by-segment and acquire .install.lock during rollback.
        self.assertIn("function Assert-NoReparseChain", src)
        self.assertIn("ReparsePoint", src)
        self.assertIn('Join-Path $Base ".install.lock"', src)
        # Balanced curly braces check outside single-quoted literals/here-strings is approximate,
        # so verify here-string terminator is intact at column 0.
        self.assertIn("\n'@\n", src)


if __name__ == "__main__":
    unittest.main()
