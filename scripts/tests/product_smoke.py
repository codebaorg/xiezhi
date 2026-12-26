#!/usr/bin/env python3
"""Exercise installed artifacts with real Git, Lefthook, Gitleaks and Java tools."""
import argparse
import hashlib
import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import tempfile
import tarfile
import zipfile
import secrets
import string

STAGES = []


def unpack(archive):
    expected = Path(str(archive) + ".sha256").read_text(encoding="utf-8").split()[0]
    with archive.open("rb") as f:
        actual = hashlib.file_digest(f, "sha256").hexdigest()
    assert actual == expected, "archive checksum mismatch"
    stage = tempfile.TemporaryDirectory(prefix="xzhi artifact smoke ")
    STAGES.append(stage)
    root = Path(stage.name)
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            zf.extractall(root)
        return root / archive.name[:-4]
    with tarfile.open(archive, "r:gz") as tf:
        tf.extractall(root, filter="data")
    return root / archive.name[:-7]


def run(args, cwd=None, codes=(0,), stdin=None, env=None):
    result = subprocess.run([str(a) for a in args], cwd=cwd, input=stdin,
                            capture_output=True, encoding="utf-8", env=env, timeout=240)
    if result.returncode not in codes:
        raise AssertionError(f"{args[0:3]}: rc={result.returncode}\n{result.stdout[-4000:]}\n{result.stderr[-4000:]}")
    return result


def digest(data):
    return hashlib.sha256(data).hexdigest()


def gate_report(result, stage):
    output = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", result.stdout + "\n" + result.stderr)
    for match in re.finditer(r"\{", output):
        try:
            value, _ = json.JSONDecoder().raw_decode(output[match.start():])
        except ValueError:
            continue
        if value.get("stage") == stage and "gate_status" in value:
            return value
    raise AssertionError(f"Missing {stage} gate report: {output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--rules", type=Path)
    parser.add_argument("--rules-archive", type=Path)
    args = parser.parse_args()
    if bool(args.bundle) == bool(args.archive) or bool(args.rules) == bool(args.rules_archive):
        parser.error("choose bundle/archive and rules/rules-archive")
    bundle = (args.bundle or unpack(args.archive)).resolve()
    rules = (args.rules or unpack(args.rules_archive)).resolve()
    manifest_path = bundle / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    for entry in manifest["tools"].values():
        normalized = entry["path"].replace("\\", "/")
        suffix = (normalized.split("/releases/", 1)[1].split("/", 1)[1]
                  if "/releases/" in normalized else str(Path(entry["path"]).relative_to(bundle)))
        entry["path"] = str(bundle / suffix)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    exe = ".exe" if os.name == "nt" else ""
    launcher = bundle / "bin" / ("xzhi-launcher" + exe)
    cli = lambda *argv, codes=(0,): run([launcher, *argv], codes=codes)

    with tempfile.TemporaryDirectory(prefix="xzhi product smoke ") as tmp:
        base = Path(tmp).resolve()
        repo = base / "sample repo"
        run(["git", "init", "-q", "-b", "main", repo])
        git = lambda *argv, codes=(0,), stdin=None: run(["git", "-C", repo, *argv], codes=codes, stdin=stdin)
        git("config", "user.name", "smoke")
        git("config", "user.email", "smoke@example.com")
        source = repo / "src/main/java/org/demo"
        sources = {
            "domain/Order.java": "package org.demo.domain; public class Order { org.demo.service.AppService service; boolean same(String a,String b){return a==b;} }\n",
            "service/AppService.java": "package org.demo.service; public class AppService {}\n",
            "infra/Store.java": "package org.demo.infra; public class Store {}\n",
        }
        for rel, text in sources.items():
            path = source / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
        bindings = {"schema_version": 1, "base_packages": ["org.demo"],
                    "domain_packages": ["org.demo.domain"],
                    "service_packages": ["org.demo.service"],
                    "infra_packages": ["org.demo.infra"]}
        confirmed = base / "confirmed.json"
        confirmed.write_text(json.dumps(bindings, indent=2) + "\n", encoding="utf-8")
        setup = ["setup", "--repo", repo, "--rules-pack", rules, "--apply", "--architecture", confirmed, "--json"]
        first = json.loads(cli(*setup).stdout)
        assert first["readiness"]["git_hooks"] == "READY"
        assert not json.loads(cli(*setup).stdout)["changed"]
        assert "<trusted-" not in (repo / "lefthook.yml").read_text(encoding="utf-8")
        for stage in ("pre-commit", "ci"):
            cli("doctor", "--repo", repo, "--stage", stage, "--strict", "--json")
        agent = json.loads(cli("doctor", "--repo", repo, "--stage", "agent", "--strict", "--json", codes=(1,)).stdout)
        assert agent["readiness"]["claude"]["status"] == "UNVERIFIED"
        git("add", ".")
        git("commit", "-qm", "feat: add generic fixture")
        print("PASS: setup, idempotency, readiness and real clean Git commit")

        leak = repo / "leak.txt"
        token = "ghp_" + "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
        leak.write_text("token = " + token + "\n", encoding="utf-8")
        git("add", "leak.txt")
        blocked = git("commit", "-qm", "test: synthetic detection fixture", codes=(1,))
        assert gate_report(blocked, "pre-commit")["gate_status"] == "VIOLATION"
        git("reset", "-q", "--", "leak.txt")
        leak.unlink()
        print("PASS: bundled Gitleaks blocks a synthetic token through real pre-commit")

        typed = repo / "type.txt"
        typed.write_text("plain\n", encoding="utf-8")
        git("add", "type.txt")
        git("commit", "-qm", "test: add type fixture")
        oid = git("hash-object", "-w", "--stdin", stdin="target.txt").stdout.strip()
        git("update-index", "--cacheinfo", f"120000,{oid},type.txt")
        typed_commit = git("commit", "-qm", "test: type change", codes=(0, 1, 2, 3))
        gate_report(typed_commit, "pre-commit")
        git("reset", "--hard", "HEAD")
        remote = base / "remote.git"
        run(["git", "init", "--bare", "-q", remote])
        git("remote", "add", "origin", str(remote))
        pushed = gate_report(git("push", "-q", "origin", "HEAD:refs/heads/main"), "pre-push")
        assert pushed["reason"] == "inspected"
        assert any(ref["remote_ref"] == "refs/heads/main" and ref["executed_count"] > 0
                   for ref in pushed["checks"]), pushed
        print("PASS: pure type-change hook executes and real pre-push preserves stdin")

        classes = repo / "target/classes"
        classes.mkdir(parents=True)
        run(["javac", "--release", "21", "-d", classes, *[source / rel for rel in sources]])
        head = git("rev-parse", "HEAD").stdout.strip()
        plan = {"schema_version": 1, "run_id": "product-smoke", "stage": "ci",
                "subject": {"kind": "commit_range", "object_format": "sha1", "target_sha": head},
                "policy_digest": first["policy_digest"], "tool_digest": digest(manifest_path.read_bytes()),
                "approved_empty_reason": "",
                "expectations": [{"check_id": name, "module": "", "required": True, "level": "block",
                                  "applicable": True, "applicability_reason": "compiled Java fixture",
                                  "require_nonzero_executed": True, "allow_defer": False}
                                 for name in ("pmd", "archunit")]}
        plan_path, results_path = base / "plan.json", base / "results.json"
        plan_path.write_text(json.dumps(plan), encoding="utf-8")
        check = ["check", "--stage=ci", "--repo", repo, "--plan", plan_path, "--results-out", results_path,
                 "--rules-pack", rules, "--compile-ok", "--archunit-bindings-sha256", first["binding_sha256"]]
        report = json.loads(cli(*check, codes=(1,)).stdout)
        assert {item["status"] for item in report["items"]} == {"VIOLATION"}, report
        details = json.loads(Path(str(results_path) + ".evidence.json").read_text(encoding="utf-8"))
        assert any(v["coverage_verified"] and all(n > 0 for n in v["rule_coverage"].values())
                   for v in details["evidence"].values())
        rejected = cli(*check[:-2], codes=(2,))
        assert "archunit_bindings_digest_required" in rejected.stdout
        print("PASS: PMD auto-discovery, bound ArchUnit violations, nonzero rule coverage and CI digest guard")
        cli("setup", "--repo", repo, "--uninstall", "--json")
        assert not (repo / ".git/hooks/pre-commit").exists()
        print("PASS: managed Git hooks uninstall")
        wrapper_env = dict(os.environ, XZHI_RUNTIME_CURRENT=str(bundle), XZHI_RULES_CURRENT=str(rules))
        scripts = Path(__file__).parents[1]
        if os.name == "nt":
            wrapper = ["pwsh", "-NoProfile", "-File", scripts / "setup.ps1", "-Repo", repo, "-Architecture", confirmed]
        else:
            rules_root = base / "rules"
            installed_rules = rules_root / "releases" / json.loads((rules / "rules-manifest.json").read_bytes())["rules_version"]
            shutil.copytree(rules, installed_rules)
            current = rules_root / "current"
            current.symlink_to(installed_rules.relative_to(rules_root), target_is_directory=True)
            wrapper_env["XZHI_RULES_CURRENT"] = str(current)
            wrapper = ["bash", scripts / "setup.sh", repo, "--architecture", confirmed]
        run([*wrapper, "-DryRun" if os.name == "nt" else "--dry-run"], codes=(1,), env=wrapper_env)
        assert not (repo / ".git/hooks/pre-commit").exists()
        run(wrapper, env=wrapper_env)
        cli("setup", "--repo", repo, "--uninstall", "--json")
        print("PASS: native shell onboarding wrapper")


if __name__ == "__main__":
    main()
