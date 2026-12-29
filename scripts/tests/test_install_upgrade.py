#!/usr/bin/env python3
"""Offline tests for scripts/install.sh (shim, --check, --rollback) and scripts/install.ps1 invariants."""
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import signal
import stat
import subprocess
import tarfile
import tempfile
import time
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


def build_offline_runtime(
    offline_dir: Path, ver: str, plat: str, xzhi_bin: bytes, launcher_bin: bytes, include_rulesync: bool = True
) -> str:
    pkg_name = f"xzhi-runtime-{ver}-{plat}"
    fake_base = f"/opt/placeholder/runtime/releases/{ver}"
    files: dict[str, tuple[bytes, int]] = {
        "bin/xzhi": (xzhi_bin, 0o755),
        "bin/xzhi-launcher": (launcher_bin, 0o755),
        "bin/gitleaks": (b"#!/bin/sh\nexit 0\n", 0o755),
        "bin/lefthook": (b"#!/bin/sh\nexit 0\n", 0o755),
        "jre21/bin/java": (b"#!/bin/sh\nexit 0\n", 0o755),
        "pmd/bin/pmd": (b"#!/bin/sh\nexit 0\n", 0o755),
        "lib/spotless-cli.jar": (b"jar-spotless-" + ver.encode(), 0o644),
        "lib/archunit-runner.jar": (b"jar-archunit-" + ver.encode(), 0o644),
    }
    tool_map = {
        "xzhi": ("bin/xzhi", ver),
        "gitleaks": ("bin/gitleaks", "8.24.0"),
        "lefthook": ("bin/lefthook", "1.11.0"),
        "rule_runner_jdk": ("jre21/bin/java", "21.0.6"),
        "pmd": ("pmd/bin/pmd", "7.7.0"),
        "spotless_cli": ("lib/spotless-cli.jar", "1.0.0"),
        "archunit_runner": ("lib/archunit-runner.jar", "1.0.0"),
    }
    if include_rulesync:
        files["bin/rulesync"] = (b"#!/bin/sh\nexit 0\n", 0o755)
        tool_map["rulesync"] = ("bin/rulesync", "1.0.0")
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


def build_offline_rules(offline_dir: Path, ver: str, min_xzhi: str = "0.4.0") -> str:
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
        "min_xzhi_version": min_xzhi,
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

        # Build a legacy 0.3.8-compatible stub CLI (no 'setup' subcommand, no combo-lock) to test default 0.3.8 install UX.
        legacy_src = cls.work / "legacy_xzhi.go"
        legacy_src.write_text(
            'package main\n'
            'import ("archive/tar"; "compress/gzip"; "fmt"; "io"; "os"; "path/filepath"; "strings")\n'
            'func main() {\n'
            '  if len(os.Args) < 2 { os.Exit(2) }\n'
            '  switch os.Args[1] {\n'
            '  case "version": fmt.Println("xzhi 0.3.8"); return\n'
            '  case "doctor": fmt.Println(`{"manifest":{"status":"OK"},"tools":[{"name":"jre21","status":"OK"},{"name":"pmd","status":"OK"},{"name":"spotless_cli","status":"OK"},{"name":"archunit_runner","status":"OK"}]}`); return\n'
            '  case "init": fmt.Println("xzhi init mode=dry-run status=ok"); return\n'
            '  case "rules":\n'
            '    if len(os.Args) >= 3 && os.Args[2] == "install" {\n'
            '      var archive, root string; var apply bool\n'
            '      for i := 3; i < len(os.Args); i++ {\n'
            '        if os.Args[i] == "--archive" && i+1 < len(os.Args) { archive = os.Args[i+1]; i++ }\n'
            '        if os.Args[i] == "--root" && i+1 < len(os.Args) { root = os.Args[i+1]; i++ }\n'
            '        if os.Args[i] == "--apply" { apply = true }\n'
            '      }\n'
            '      if apply && archive != "" && root != "" {\n'
            '        f, err := os.Open(archive); if err != nil { os.Exit(2) }; defer f.Close()\n'
            '        gz, err := gzip.NewReader(f); if err != nil { os.Exit(2) }; defer gz.Close()\n'
            '        tr := tar.NewReader(gz)\n'
            '        dst := filepath.Join(root, "releases", "2026.12.1")\n'
            '        for { h, err := tr.Next(); if err == io.EOF { break }; if err != nil { os.Exit(2) }; parts := strings.SplitN(h.Name, "/", 2); if len(parts) < 2 || parts[1] == "" { continue }; out := filepath.Join(dst, parts[1]); _ = os.MkdirAll(filepath.Dir(out), 0o755); b, _ := io.ReadAll(tr); _ = os.WriteFile(out, b, 0o644) }\n'
            '      }\n'
            '      fmt.Println(`{"status":"ok"}`); return\n'
            '    }\n'
            '    if len(os.Args) >= 3 && os.Args[2] == "switch" {\n'
            '      var root, ver string\n'
            '      for i := 3; i < len(os.Args); i++ {\n'
            '        if os.Args[i] == "--root" && i+1 < len(os.Args) { root = os.Args[i+1]; i++ }\n'
            '        if os.Args[i] == "--version" && i+1 < len(os.Args) { ver = os.Args[i+1]; i++ }\n'
            '      }\n'
            '      if root != "" && ver != "" && !strings.Contains(root, "combo-probe") {\n'
            '        _ = os.Remove(filepath.Join(root, "current"))\n'
            '        _ = os.Symlink("releases/"+ver, filepath.Join(root, "current"))\n'
            '      }\n'
            '      fmt.Println(`{"status":"ok"}`); return\n'
            '    }\n'
            '    fmt.Println(`{"status":"ok"}`); return\n'
            '  default: fmt.Fprintf(os.Stderr, "unknown command: %s\\n", os.Args[1]); os.Exit(2)\n'
            '  }\n'
            '}\n',
            encoding="utf-8",
        )
        legacy_bin = cls.work / "xzhi-0.3.8"
        subprocess.run(
            ["go", "build", "-o", str(legacy_bin), str(legacy_src)],
            cwd=REPO_ROOT, check=True, capture_output=True, text=True,
        )
        cls.rt_shas["0.3.8"] = build_offline_runtime(
            cls.offline, "0.3.8", cls.plat, legacy_bin.read_bytes(), launcher_bytes, include_rulesync=False
        )
        cls.ru_shas["2026.12.1"] = build_offline_rules(cls.offline, "2026.12.1", min_xzhi="0.2.0")

    @classmethod
    def tearDownClass(cls):
        if hasattr(cls, "_tmp"):
            cls._tmp.cleanup()

    def run_install(self, base: Path, *args: str, extra_env: dict[str, str] | None = None, check: bool = True):
        env = {k: v for k, v in os.environ.items()
               if k not in ("XZHI_HOME", "XZHI_BASE", "XZHI_VERSION", "XZHI_RULES_VERSION",
                            "XZHI_COMPAT_MANIFEST", "XZHI_OFFLINE_DIR", "XZHI_RUNTIME_CURRENT",
                            "XZHI_RULES_CURRENT", "XZHI_RULES_PACK", "XZHI_RUNTIME_URL", "XZHI_RULES_URL")}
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

    def test_default_038_install_guidance_avoids_unsupported_setup_and_works(self):
        base = self.work / "install-default-038"
        inst = self.run_install(base, extra_env={"XZHI_OFFLINE_DIR": str(self.offline)})
        self.assertIn("does not include 'xzhi setup'", inst.stdout)
        self.assertNotIn("xzhi setup --repo", inst.stdout)
        self.assertIn("xzhi doctor", inst.stdout)
        self.assertIn("xzhi init --repo", inst.stdout)
        self.assertFalse((base / "active.json").exists(), "0.3.8 must stay in legacy pointer mode")

        clean_env = {"PATH": f"{base / 'bin'}:{os.environ['PATH']}", "HOME": os.environ.get("HOME", "/tmp")}
        doc = subprocess.run(["xzhi", "doctor", "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(doc.stdout)["manifest"]["status"], "OK")
        init_res = subprocess.run(["xzhi", "init", "--repo", ".", "--dry-run"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertIn("status=ok", init_res.stdout)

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
        self.assertIn("xzhi setup --repo /path/to/your-repo --dry-run", inst1.stdout)
        shim = base / "bin" / "xzhi"
        self.assertTrue(shim.is_file() and not shim.is_symlink())
        self.assertTrue(shim.stat().st_mode & stat.S_IXUSR)

        clean_env = {"PATH": f"{base / 'bin'}:{os.environ['PATH']}", "HOME": os.environ.get("HOME", "/tmp")}
        v1 = subprocess.run(["xzhi", "version"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(v1.stdout.strip(), "xzhi 0.4.1")
        doc1 = subprocess.run(["xzhi", "doctor", "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(doc1.stdout)["manifest"]["status"], "OK")
        rlist = subprocess.run(["xzhi", "rules", "list", "--root", str(base / "rules"), "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(rlist.stdout)["current_version"], "2026.12.2")

        # 3. --check with compat manifest + explicit override + offline dir must preserve ALL resolved args in Next:.
        before_files = sorted(str(p.relative_to(base)) for p in base.rglob("*"))
        chk_override = self.run_install(
            base, "--check",
            extra_env={
                "XZHI_COMPAT_MANIFEST": str(cm1),
                "XZHI_VERSION": "0.4.2",
                "XZHI_OFFLINE_DIR": str(self.offline),
            },
        )
        self.assertIn("status: update-available", chk_override.stdout)
        next_line = [ln for ln in chk_override.stdout.splitlines() if ln.startswith("Next:")][0]
        self.assertIn("XZHI_COMPAT_MANIFEST=", next_line)
        self.assertIn("XZHI_VERSION=0.4.2", next_line)
        self.assertIn("XZHI_RULES_VERSION=2026.12.2", next_line)
        self.assertIn("XZHI_OFFLINE_DIR=", next_line)
        after_files = sorted(str(p.relative_to(base)) for p in base.rglob("*"))
        self.assertEqual(before_files, after_files, "--check must not write any files")

        chk_same = self.run_install(base, "--check", extra_env={"XZHI_COMPAT_MANIFEST": str(cm1)})
        self.assertIn("status: up-to-date", chk_same.stdout)
        self.assertIn("sha256_pin: runtime=pinned rules=pinned", chk_same.stdout)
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

        # Unwritable bin/ must abort rollback BEFORE mutating pointers and must release .install.lock.
        bin_dir = base / "bin"
        bin_dir.chmod(0o555)
        try:
            unwritable_rb = self.run_install(base, "--rollback", check=False)
            self.assertNotEqual(unwritable_rb.returncode, 0)
            self.assertEqual(json.loads((base / "active.json").read_text(encoding="utf-8"))["runtime_version"], "0.4.2")
            self.assertEqual(os.readlink(base / "runtime" / "current"), "releases/0.4.2")
            self.assertFalse(lock_dir.exists(), ".install.lock must be released after failure")
        finally:
            bin_dir.chmod(0o755)

        # Real directory at runtime/current must be rejected (never create nested link inside it).
        rt_cur = base / "runtime" / "current"
        rt_cur.unlink()
        rt_cur.mkdir()
        try:
            dir_conflict_rb = self.run_install(base, "--rollback", check=False)
            self.assertEqual(dir_conflict_rb.returncode, 2)
            self.assertEqual(list(rt_cur.iterdir()), [], "must not create symlink inside real runtime/current dir")
            self.assertEqual(json.loads((base / "active.json").read_text(encoding="utf-8"))["runtime_version"], "0.4.2")
        finally:
            rt_cur.rmdir()
            rt_cur.symlink_to("releases/0.4.2")

        # Now real rollback succeeds cleanly.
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
        self.assertEqual(json.loads((base / "active.json").read_text(encoding="utf-8"))["runtime_version"], "0.4.1")

    def test_mid_switch_failure_rolls_back_pointers_and_releases_lock(self):
        base = self.work / "install-midfail"
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.2", "XZHI_RULES_VERSION": "2026.12.3", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        # Corrupt a file inside previous rules pack so doctor passes (runtime ok) and rules-manifest exists,
        # but `rules switch` fails verification AFTER runtime/current was swapped -> cleanup must restore runtime/current!
        (base / "rules" / "releases" / "2026.12.2" / "rules" / "overview.md").write_text("tampered\n", encoding="utf-8")
        res = self.run_install(base, "--rollback", check=False)
        self.assertNotEqual(res.returncode, 0)
        self.assertEqual(os.readlink(base / "runtime" / "current"), "releases/0.4.2")
        self.assertEqual(os.readlink(base / "rules" / "current"), "releases/2026.12.3")
        self.assertEqual(json.loads((base / "active.json").read_text(encoding="utf-8"))["runtime_version"], "0.4.2")
        self.assertFalse((base / ".install.lock").exists())

    def test_missing_default_rules_dir_does_not_block_repair_or_override_commands(self):
        base = self.work / "install-missing-rules"
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        alt_rules = self.work / "alt-rules"
        shutil.copytree(base / "rules" / "releases" / "2026.12.2", alt_rules)
        shutil.rmtree(base / "rules" / "releases" / "2026.12.2")

        clean_env = {"PATH": f"{base / 'bin'}:{os.environ['PATH']}", "HOME": os.environ.get("HOME", "/tmp")}
        # 1. `xzhi rules ...` must reach xzhi instead of being blocked by missing active rules dir in the shim.
        rverify = subprocess.run(["xzhi", "rules", "verify", "--pack", str(alt_rules), "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(rverify.stdout)["status"], "ok")
        rlist = subprocess.run(["xzhi", "rules", "list", "--root", str(base / "rules"), "--json"], env=clean_env, capture_output=True, text=True)
        self.assertNotIn("active.json rules path", rlist.stderr)
        self.assertIn("status", json.loads(rlist.stdout))
        # 2. `xzhi setup --uninstall` must not be blocked by missing default rules dir.
        repo = self.work / "uninstall-repo"
        subprocess.run(["git", "init", "-q", str(repo)], check=True)
        uninst = subprocess.run(["xzhi", "setup", "--repo", str(repo), "--uninstall", "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(uninst.stdout)["status"], "absent")
        # 3. Explicit `--rules-pack` override must succeed.
        doc = subprocess.run(["xzhi", "doctor", "--rules-pack", str(alt_rules), "--json"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(doc.stdout)["manifest"]["status"], "OK")
        # 4. Explicit `XZHI_RULES_PACK` env override must succeed.
        env_override = dict(clean_env, XZHI_RULES_PACK=str(alt_rules))
        ver = subprocess.run(["xzhi", "version"], env=env_override, capture_output=True, text=True, check=True)
        self.assertEqual(ver.stdout.strip(), "xzhi 0.4.1")
        # 5. Plain command without overrides still fails closed when default rules dir is missing.
        plain = subprocess.run(["xzhi", "version"], env=clean_env, capture_output=True, text=True)
        self.assertNotEqual(plain.returncode, 0)
        self.assertIn("active.json rules path", plain.stderr)

    def test_ancestor_symlink_and_strict_active_json_types_rejected(self):
        real_parent = self.work / "real-parent"
        real_parent.mkdir()
        sym_parent = self.work / "sym-parent"
        sym_parent.symlink_to(real_parent)
        sym_base = sym_parent / "xzhi"

        # Ancestor symlink rejected by --check and install.
        self.assertNotEqual(self.run_install(sym_base, "--check", check=False).returncode, 0)
        self.assertNotEqual(self.run_install(sym_base, extra_env={"XZHI_OFFLINE_DIR": str(self.offline)}, check=False).returncode, 0)

        base = real_parent / "xzhi"
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        shim = base / "bin" / "xzhi"
        clean_env = {"PATH": f"{base / 'bin'}:{os.environ['PATH']}", "HOME": os.environ.get("HOME", "/tmp")}

        # Ancestor symlink via XZHI_HOME rejected by shim and --rollback.
        sym_env = dict(clean_env, XZHI_HOME=str(sym_base))
        self.assertNotEqual(subprocess.run([str(shim), "version"], env=sym_env, capture_output=True, text=True).returncode, 0)
        self.assertNotEqual(self.run_install(sym_base, "--rollback", check=False).returncode, 0)

        # Strict native JSON types & ValidVersion constraints rejected by shim and --check.
        active = base / "active.json"
        orig = active.read_text(encoding="utf-8")
        bad_payloads = [
            {"schema_version": True, "runtime_version": "0.4.1", "rules_version": "2026.12.2", "runtime_dir": "runtime/releases/0.4.1", "rules_dir": "rules/releases/2026.12.2"},
            {"schema_version": 1, "runtime_version": 401, "rules_version": "2026.12.2", "runtime_dir": "runtime/releases/401", "rules_dir": "rules/releases/2026.12.2"},
            {"schema_version": 1, "runtime_version": "0.4.1.", "rules_version": "2026.12.2", "runtime_dir": "runtime/releases/0.4.1.", "rules_dir": "rules/releases/2026.12.2"},
            {"schema_version": 1, "runtime_version": "CON", "rules_version": "2026.12.2", "runtime_dir": "runtime/releases/CON", "rules_dir": "rules/releases/2026.12.2"},
            {"schema_version": 1, "runtime_version": "0.4.1", "rules_version": "2026.12.2", "runtime_dir": "runtime/releases/0.9.9", "rules_dir": "rules/releases/2026.12.2"},
        ]
        for payload in bad_payloads:
            active.write_text(json.dumps(payload), encoding="utf-8")
            self.assertNotEqual(subprocess.run([str(shim), "version"], env=clean_env, capture_output=True, text=True).returncode, 0, payload)
            self.assertNotEqual(self.run_install(base, "--check", check=False).returncode, 0, payload)
        active.write_text(orig, encoding="utf-8")

        # Symlinked active.json fails closed.
        real_copy = self.work / "real-active.json"
        real_copy.write_text(orig, encoding="utf-8")
        active.unlink()
        active.symlink_to(real_copy)
        self.assertNotEqual(subprocess.run([str(shim), "version"], env=clean_env, capture_output=True, text=True).returncode, 0)
        active.unlink()

        # Legacy fallback when active.json is absent still works via runtime/current.
        res = subprocess.run([str(shim), "version"], env=clean_env, capture_output=True, text=True, check=True)
        self.assertEqual(res.stdout.strip(), "xzhi 0.4.1")

    def test_unix_shim_preserves_stdin_end_to_end(self):
        base = self.work / "install-stdin"
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        clean_env = {"PATH": f"{base / 'bin'}:{os.environ['PATH']}", "HOME": os.environ.get("HOME", "/tmp")}

        # 1. Real `xzhi check --stage=pre-push` via shim receives stdin ref lines (must NOT report no_refs_to_push).
        repo = self.work / "stdin-repo"
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "demo"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "demo@example.com"], check=True)
        (repo / "a.txt").write_text("hello\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "a.txt"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"], check=True)
        head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
        ref_line = f"refs/heads/main {head} refs/heads/main {'0' * 40}\n"
        res = subprocess.run(
            ["xzhi", "check", "--stage=pre-push", "--repo", str(repo)],
            input=ref_line, env=clean_env, capture_output=True, text=True,
        )
        payload = json.loads(res.stdout)
        self.assertNotEqual(payload.get("reason"), "no_refs_to_push", f"shim dropped stdin: {payload}")
        self.assertEqual(payload.get("reason"), "inspected")

        # 2. Byte-exact stdin round-trip via shim -> custom launcher stub.
        probe_rt = self.work / "stdin-probe-rt"
        (probe_rt / "bin").mkdir(parents=True)
        echo_launcher = probe_rt / "bin" / "xzhi-launcher"
        echo_launcher.write_text("#!/bin/sh\ncat\n", encoding="utf-8")
        echo_launcher.chmod(0o755)
        expected_stdin = "line1 !special! 'quotes'\nline2 0123456789\n"
        probe_env = dict(clean_env, XZHI_RUNTIME_CURRENT=str(probe_rt))
        echo_res = subprocess.run(
            ["xzhi", "dummy"], input=expected_stdin, env=probe_env, capture_output=True, text=True, check=True,
        )
        self.assertEqual(echo_res.stdout, expected_stdin)

    def test_staging_rejects_symlink_releases_check_emits_base_and_target_validation(self):
        # 1. Target version and compat manifest native type validation reject bad inputs before any work.
        bad_base = self.work / "install-badver"
        for extra in (
            {"XZHI_VERSION": "../evil", "XZHI_RULES_VERSION": "2026.12.2"},
            {"XZHI_VERSION": "CON", "XZHI_RULES_VERSION": "2026.12.2"},
            {"XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2."},
        ):
            self.assertNotEqual(self.run_install(bad_base, "--check", extra_env=extra, check=False).returncode, 0, extra)
        bad_cm = self.work / "bad-cm.json"
        for payload in (
            {"schema_version": True, "runtime_version": "0.4.1", "rules_version": "2026.12.2"},
            {"schema_version": 1, "runtime_version": 401, "rules_version": "2026.12.2"},
        ):
            bad_cm.write_text(json.dumps(payload), encoding="utf-8")
            self.assertNotEqual(self.run_install(bad_base, "--check", extra_env={"XZHI_COMPAT_MANIFEST": str(bad_cm)}, check=False).returncode, 0, payload)

        # 2. --check ALWAYS emits XZHI_BASE even when base matches default $HOME/opt/xzhi.
        fake_home = self.work / "fake-home"
        default_base = fake_home / "opt" / "xzhi"
        chk = self.run_install(
            default_base, "--check",
            extra_env={"HOME": str(fake_home), "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2"},
        )
        next_line = [ln for ln in chk.stdout.splitlines() if ln.startswith("Next:")][0]
        self.assertIn(f"XZHI_BASE={default_base}", next_line)

        # 3. Staging rejects pre-existing symlink at runtime/releases and rules/releases.
        target_outside = self.work / "outside-target"
        target_outside.mkdir()
        sym_rt_base = self.work / "install-sym-rt-releases"
        (sym_rt_base / "runtime").mkdir(parents=True)
        (sym_rt_base / "runtime" / "releases").symlink_to(target_outside)
        self.assertNotEqual(self.run_install(sym_rt_base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        }, check=False).returncode, 0)
        self.assertEqual(list(target_outside.iterdir()), [], "must not stage through symlinked runtime/releases")

        sym_ru_base = self.work / "install-sym-ru-releases"
        (sym_ru_base / "rules").mkdir(parents=True)
        (sym_ru_base / "rules" / "releases").symlink_to(target_outside)
        self.assertNotEqual(self.run_install(sym_ru_base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        }, check=False).returncode, 0)
        self.assertEqual(list(target_outside.iterdir()), [], "must not stage through symlinked rules/releases")

    def test_sigterm_during_install_releases_lock_and_preserves_previous_state(self):
        base = self.work / "install-sigterm"
        self.run_install(base, extra_env={
            "XZHI_VERSION": "0.4.1", "XZHI_RULES_VERSION": "2026.12.2", "XZHI_OFFLINE_DIR": str(self.offline),
        })
        # Build a deterministic 0.4.9 stall runtime whose launcher signals readiness right after .install.lock is acquired
        # (only when XZHI_INSTALL_LOCK_TOKEN is set during [5/5]), guaranteeing SIGTERM hits the process group pre-commit.
        ready_file = self.work / "sigterm-ready"
        stall_offline = self.work / "offline-sigterm"
        stall_offline.mkdir()
        shutil.copy2(self.offline / "xzhi-rules-2026.12.3.tar.gz", stall_offline / "xzhi-rules-2026.12.3.tar.gz")
        shutil.copy2(self.offline / "xzhi-rules-2026.12.3.tar.gz.sha256", stall_offline / "xzhi-rules-2026.12.3.tar.gz.sha256")
        stall_launcher = (
            "#!/bin/sh\n"
            'if [ -n "${XZHI_INSTALL_LOCK_TOKEN:-}" ]; then\n'
            f'  printf "ready\\n" > "{ready_file}"\n'
            "  sleep 10\n"
            "  exit 1\n"
            "fi\n"
            'exec "$(dirname "$0")/xzhi" "$@"\n'
        ).encode("utf-8")
        xzhi_042_bytes = (self.work / "xzhi-0.4.2").read_bytes()
        build_offline_runtime(stall_offline, "0.4.9", self.plat, xzhi_042_bytes, stall_launcher)

        env = {k: v for k, v in os.environ.items()
               if k not in ("XZHI_HOME", "XZHI_BASE", "XZHI_VERSION", "XZHI_RULES_VERSION",
                            "XZHI_COMPAT_MANIFEST", "XZHI_OFFLINE_DIR", "XZHI_RUNTIME_CURRENT",
                            "XZHI_RULES_CURRENT", "XZHI_RULES_PACK")}
        env.update({
            "XZHI_BASE": str(base),
            "TMPDIR": str(self.tmpdir),
            "XZHI_VERSION": "0.4.9",
            "XZHI_RULES_VERSION": "2026.12.3",
            "XZHI_OFFLINE_DIR": str(stall_offline),
        })
        proc = subprocess.Popen(
            ["bash", str(INSTALL_SH)],
            cwd=REPO_ROOT, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            start_new_session=True,
        )
        lock_dir = base / ".install.lock"
        deadline = time.monotonic() + 15.0
        while time.monotonic() < deadline and proc.poll() is None:
            if ready_file.exists():
                break
            time.sleep(0.02)
        self.assertTrue(ready_file.exists(), "install did not reach locked [5/5] window before timeout")
        self.assertTrue((lock_dir / "token").is_file(), ".install.lock/token must exist while locked")
        os.killpg(proc.pid, signal.SIGTERM)
        out, err = proc.communicate(timeout=20)
        self.assertNotEqual(proc.returncode, 0, f"expected non-zero exit after SIGTERM, got 0 (out={out}, err={err})")
        self.assertFalse(lock_dir.exists(), ".install.lock must be cleaned up after process-group SIGTERM")
        self.assertEqual(json.loads((base / "active.json").read_text(encoding="utf-8"))["runtime_version"], "0.4.1")
        self.assertEqual(os.readlink(base / "runtime" / "current"), "releases/0.4.1")
        self.assertEqual(os.readlink(base / "rules" / "current"), "releases/2026.12.2")

    def test_live_path_identity_rejects_directory_swap_after_open(self):
        # OS boundary note: Linux executes pinned fds via fexecve / /proc/self/fd; macOS lacks fexecve,
        # so install.sh re-opens the live path with O_NOFOLLOW and verifies (dev, ino) before launch.
        base = self.work / "dir-swap-test"
        bin_dir = base / "runtime" / "releases" / "0.4.1" / "bin"
        bin_dir.mkdir(parents=True)
        orig_launcher = bin_dir / "xzhi-launcher"
        orig_launcher.write_text("#!/bin/sh\necho orig\n", encoding="utf-8")
        orig_launcher.chmod(0o755)

        sentinel = self.work / "decoy-ran"
        decoy_bin = base / "runtime" / "releases" / "0.4.1" / "bin-decoy"
        decoy_bin.mkdir(parents=True)
        decoy_launcher = decoy_bin / "xzhi-launcher"
        decoy_launcher.write_text(f"#!/bin/sh\ntouch '{sentinel}'\n", encoding="utf-8")
        decoy_launcher.chmod(0o755)

        # Open original bin_fd & lfd (simulating post-validation state before execve), then swap the directory.
        bin_fd = os.open(str(bin_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            lfd = os.open("xzhi-launcher", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=bin_fd)
            try:
                bin_st = os.fstat(bin_fd)
                lst = os.fstat(lfd)
                # Attacker renames real bin aside and moves decoy dir into its place.
                aside = base / "runtime" / "releases" / "0.4.1" / "bin-aside"
                os.rename(bin_dir, aside)
                os.rename(decoy_bin, bin_dir)

                # Confirm the live-path check from install.sh (assert_live_file_identity) rejects the swapped directory.
                live_bin_fd = os.open(str(bin_dir), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    live_bin_st = os.fstat(live_bin_fd)
                    live_lfd = os.open("xzhi-launcher", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=live_bin_fd)
                    try:
                        live_lst = os.fstat(live_lfd)
                    finally:
                        os.close(live_lfd)
                finally:
                    os.close(live_bin_fd)
                self.assertNotEqual((live_bin_st.st_dev, live_bin_st.st_ino), (bin_st.st_dev, bin_st.st_ino))
                self.assertNotEqual((live_lst.st_dev, live_lst.st_ino), (lst.st_dev, lst.st_ino))
                # Also exercise install.sh's assert_live_file_identity helper directly via bash.
                sh_src = INSTALL_SH.read_text(encoding="utf-8")
                m = re.search(r"assert_live_file_identity\(\) \{.*?\n\}", sh_src, re.DOTALL)
                self.assertIsNotNone(m)
                res = subprocess.run(
                    ["bash", "-c", m.group(0) + f'\nassert_live_file_identity "{orig_launcher}" "{lst.st_dev}" "{lst.st_ino}"'],
                    capture_output=True, text=True,
                )
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("identity changed", res.stderr)
                self.assertFalse(sentinel.exists(), "decoy launcher must never be executed")

                # Verify install.sh's replace_symlink_atomic masks signals, cleanup requires provable lock ownership,
                # and rollback rules switch uses run_pinned_launcher_with_identity (/proc/self/fd on Linux).
                self.assertIn("signal.pthread_sigmask(signal.SIG_BLOCK", sh_src[sh_src.index("replace_symlink_atomic()"):sh_src.index("replace_file_atomic()")])
                self.assertNotIn('! -e "${LOCK_DIR}/token" && ! -e "${LOCK_DIR}/pid"', sh_src)
                self.assertIn("run_pinned_launcher_with_identity", sh_src)
                self.assertIn("/proc/self/fd/{ffd}", sh_src)
            finally:
                os.close(lfd)
        finally:
            os.close(bin_fd)


class InstallPs1StaticInvariantsTest(unittest.TestCase):
    def test_windows_installer_invariants(self):
        src = INSTALL_PS1.read_text(encoding="utf-8")
        # PowerShell 7.5.4 File.Replace must pass [NullString]::Value.
        self.assertIn("[System.IO.File]::Replace($TmpPath, $DstPath, [NullString]::Value)", src)
        # P0/P1: Windows lock must use no-follow CreateFileW + FILE_FLAG_OPEN_REPARSE_POINT + GetFileInformationByHandle + nNumberOfLinks == 1.
        self.assertIn("OpenNoFollowLock", src)
        self.assertIn("FILE_FLAG_OPEN_REPARSE_POINT", src)
        self.assertIn("GetFileInformationByHandle", src)
        self.assertIn("info.nNumberOfLinks != 1", src)
        self.assertIn("ReadAllTextNoFollow", src)
        # P1 #2: Windows launch/rollback pins FILE_SHARE_READ-only handles across execution.
        self.assertIn("OpenPinnedReadOnly", src)
        # P1 #3: Exclusive directory creation (no New-Item -Force reuse) + ownership flags + nested Dispose/partial-file cleanup.
        self.assertIn("CreateDirectoryExclusive", src)
        self.assertIn("New-ExclusiveTempDir", src)
        self.assertIn("$DlOwned = $true", src)
        self.assertIn("$StageRtOwned = $true", src)
        self.assertIn("if (-not $succeeded -and (Test-Path -LiteralPath $Path))", src)
        # P0: Default 0.3.8 install guidance must probe setup capability.
        self.assertIn("Test-SupportsSetupCmd", src)
        self.assertIn("does not include 'xzhi setup'", src)
        # P1: Exclusive CreateNew staging, non-overwriting backup copies, pre-staging reparse checks.
        self.assertIn("[System.IO.FileMode]::CreateNew", src)
        self.assertIn("Copy-FileNoOverwrite", src)
        self.assertIn('Assert-NoReparseChain $ReleasesDir @() "runtime releases" $true', src)
        self.assertIn('Assert-NoReparseChain (Join-Path $RulesRoot "releases") @() "rules releases" $true', src)
        # P1/P2 #4/#5: Single upfront provider-path resolution of $Base, curly single-quote escaping, no xzhi.ps1.
        self.assertIn("[switch]$Check", src)
        self.assertIn("[switch]$Rollback", src)
        self.assertIn("Stage-WindowsShim", src)
        self.assertIn("Commit-WindowsShim", src)
        self.assertIn("Restore-WindowsShimOnRollback", src)
        self.assertIn("Quote-PsArg", src)
        self.assertIn(r"['\u2018\u2019\u201A\u201B]", src)
        self.assertIn("$Base = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Base)", src)
        self.assertIn('$nextCmd += " -Base " + (Quote-PsArg $Base)', src)
        self.assertNotIn('if ($Base -cne "C:\\xzhi")', src)
        self.assertIn('Join-Path $binDir "xzhi.cmd"', src)
        self.assertIn('Join-Path $binDir "xzhi-entry.ps1"', src)
        self.assertNotIn('"xzhi.ps1"', src)
        self.assertNotIn("'xzhi.ps1'", src)
        # P1: cmd wrapper must disable delayed expansion and clear ERRORLEVEL shadowing.
        self.assertIn("setlocal DisableDelayedExpansion", src)
        self.assertIn('set `"ERRORLEVEL=`"', src)
        # P2 #3/#8: ConvertFrom-Json -NoEnumerate + native JSON object checks + \A...\z version regex anchors.
        self.assertIn("ConvertFrom-Json -NoEnumerate", src)
        self.assertIn("function Test-JsonObject", src)
        self.assertIn("if (-not (Test-JsonObject $cm))", src)
        self.assertIn("if (-not (Test-JsonObject $cm.runtime_sha256))", src)
        self.assertIn(r"\A[A-Za-z0-9._+-]+\z", src)
        self.assertIn(r"\A(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\.|\z)", src)
        self.assertNotIn("^[A-Za-z0-9._+-]+$", src)
        self.assertIn("Test-ValidSchemaVersion $cm.schema_version", src)
        self.assertIn("Get-OptionalStringField", src)
        self.assertIn("if (-not (Test-ValidVersion $Version))", src)
        self.assertIn("if (-not (Test-ValidVersion $RulesVersion))", src)
        # Ensure double-quoted C# here-strings contain no unintended PowerShell $ interpolations.
        for m in re.finditer(r'Add-Type -TypeDefinition @"\n(.*?)\n"@', src, re.DOTALL):
            self.assertNotIn("$", m.group(1), "C# Add-Type @" + '" block must not contain PowerShell $ interpolation')
        self.assertIn("\n'@\n", src)


if __name__ == "__main__":
    unittest.main()
