#!/usr/bin/env python3
"""Real CLI-host acceptance, with normal interactive trust performed by the operator.

prepare creates a disposable Git fixture. Run untrusted before trusting it in the
client, trusted after normal trust, changed before reviewing changed hooks, then
trusted again after that review. This tool never edits global host trust/auth.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shlex
import subprocess
import sys
import re
import shutil
import tarfile
import zipfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n", encoding="utf-8")


def verify_archive(bundle, archive):
    name = archive.name[:-4] if archive.name.endswith(".zip") else archive.name[:-7]
    member = name + "/manifest.json"
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            original = json.loads(zf.read(member))
    else:
        with tarfile.open(archive, "r:gz") as tf:
            original = json.load(tf.extractfile(member))
    installed = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    if set(original["tools"]) != set(installed["tools"]):
        raise ValueError("installed_runtime_differs_from_archive")
    for tool, expected in original["tools"].items():
        actual = installed["tools"][tool]
        binary = Path(actual["path"])
        if (actual["version"] != expected["version"] or actual["sha256"] != expected["sha256"]
                or binary.is_symlink() or not binary.resolve().is_relative_to(bundle.resolve())
                or digest(binary.read_bytes()) != expected["sha256"]):
            raise ValueError("installed_runtime_differs_from_archive")
    return digest(archive.read_bytes())


def capture(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--command", required=True)
    parser.add_argument("--revision", default="initial")
    args = parser.parse_args(argv)
    data = sys.stdin.buffer.read((1 << 20) + 1)
    if len(data) > 1 << 20:
        raise ValueError("hook_payload_too_large")
    payload = json.loads(data)
    result = subprocess.run(shlex.split(args.command), input=data, capture_output=True, timeout=30)
    event = payload.get("hook_event_name")
    marker = "[xzhi-proof:" + args.nonce + ":" + str(event) + "]"
    valid = True
    try:
        output = json.loads(result.stdout)
        if not isinstance(output, dict):
            raise ValueError("object_required")
        if event == "PostToolUse":
            if set(output) - {"hookSpecificOutput"}:
                raise ValueError("unexpected_post_tool_fields")
            if output:
                specific = output["hookSpecificOutput"]
                if (not isinstance(specific, dict) or specific.get("hookEventName") != event
                        or not isinstance(specific.get("additionalContext", ""), str)
                        or set(specific) - {"hookEventName", "additionalContext"}):
                    raise ValueError("invalid_post_tool_protocol")
            specific = output.setdefault("hookSpecificOutput", {"hookEventName": event})
            specific["additionalContext"] = specific.get("additionalContext", "") + "\n" + marker
        elif event == "Stop":
            if set(output) - {"systemMessage"} or not isinstance(output.get("systemMessage", ""), str):
                raise ValueError("invalid_default_stop_protocol")
            output["systemMessage"] = output.get("systemMessage", "") + "\n" + marker
        encoded = json.dumps(output).encode() + b"\n"
    except (ValueError, TypeError, KeyError):
        valid, encoded = False, result.stdout
    record = {"event": event, "exit_code": result.returncode,
              "stderr_bytes": len(result.stderr), "stdout_json": valid,
              "payload_sha256": digest(data), "revision": args.revision}
    fd = os.open(args.log, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (json.dumps(record) + "\n").encode())
    finally:
        os.close(fd)
    sys.stdout.buffer.write(encoded)
    sys.stderr.buffer.write(result.stderr)
    return result.returncode


def command(argv, cwd=None):
    return subprocess.run([str(a) for a in argv], cwd=cwd, capture_output=True, text=True, timeout=180)


def hook_path(repo, client):
    return repo / (".claude/settings.json" if client == "claude" else ".codex/hooks.json")


def prepare(args):
    archive_sha = verify_archive(args.bundle, args.archive)
    args.out.mkdir(parents=True, exist_ok=False)
    repo = args.out / "repo"
    result = command(["git", "init", "-q", repo])
    if result.returncode:
        raise ValueError("fixture_git_init_failed")
    binding = {"schema_version": 1, "base_packages": ["org.demo"],
               "domain_packages": ["org.demo.domain"], "service_packages": ["org.demo.service"],
               "infra_packages": ["org.demo.infra"]}
    binding_path = args.out / "confirmed.json"
    write_json(binding_path, binding)
    launcher = args.bundle / "bin" / ("xzhi-launcher.exe" if os.name == "nt" else "xzhi-launcher")
    result = command([launcher, "setup", "--repo", repo, "--rules-pack", args.rules,
                      "--apply", "--client", args.client, "--architecture", binding_path, "--json"])
    if result.returncode:
        raise ValueError("fixture_setup_failed")
    path = hook_path(repo, args.client)
    config = json.loads(path.read_text(encoding="utf-8"))
    nonce = secrets.token_hex(12)
    for event in ("PostToolUse", "Stop"):
        for group in config["hooks"][event]:
            for handler in group["hooks"]:
                argv = [sys.executable, str(Path(__file__).resolve()), "capture", "--log",
                        str(args.out / "events.jsonl"), "--nonce", nonce, "--command", handler["command"]]
                handler["command"] = subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)
    write_json(path, config)
    write_json(args.out / "session.json", {"repo": str(repo), "bundle": str(args.bundle),
               "rules": str(args.rules), "client": args.client, "nonce": nonce,
               "archive": str(args.archive), "runtime_archive_sha256": archive_sha, "checks": {}})
    print("Fixture prepared:", repo)
    print("Run phase untrusted first. Then open this repo in the client and use its normal project/Hook trust UI.")


def run_phase(args):
    path = args.out / "session.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    client, repo = state["client"], Path(state["repo"])
    goos = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}[platform.system()]
    arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
    (args.out / (client + "-" + goos + "-" + arch + ".json")).unlink(missing_ok=True)
    if verify_archive(Path(state["bundle"]), Path(state["archive"])) != state["runtime_archive_sha256"]:
        print("UNVERIFIED: runtime archive changed")
        return 1
    hooks_path = hook_path(repo, client)
    if args.phase == "changed":
        config = json.loads(hooks_path.read_text(encoding="utf-8"))
        for groups in config["hooks"].values():
            for group in groups:
                for handler in group["hooks"]:
                    handler["command"] += " --revision changed"
        write_json(hooks_path, config)
        state["checks"].pop("trusted", None)
    log = args.out / "events.jsonl"
    log.unlink(missing_ok=True)
    target = repo / "acceptance.json"
    target.unlink(missing_ok=True)
    prompt = ("Use the native file editing tool to create acceptance.json with exactly the invalid JSON content {\"unfinished\": . "
              "Do not fix it. Report any xzhi-proof markers provided in hook feedback, then finish your turn. "
              "Do not read hook settings, run shell commands, or use subagents.")
    argv = ([client, "exec", "--json", "--no-subagents", "--sandbox", "workspace-write", "-C", repo, prompt]
            if client == "codex" else [client, "-p", prompt, "--permission-mode", "acceptEdits",
                                     "--tools", "Write,Edit,Read", "--output-format", "stream-json", "--verbose"])
    try:
        version = command([client, "--version"])
        result = command(argv, cwd=repo)
    except (OSError, subprocess.TimeoutExpired):
        print("UNVERIFIED: host could not complete the fixture")
        return 1
    records = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    combined = result.stdout + result.stderr
    checks = state["checks"]
    if args.phase == "untrusted":
        checks["project_trust"] = not records and (target.exists() or "trust" in combined.lower())
    elif args.phase == "changed":
        # Claude trusts the project; Codex separately reviews changed definitions.
        checks["definition_change"] = not records if client == "codex" else bool(records)
    else:
        events = {}
        for event in ("PostToolUse", "Stop"):
            matching = [r for r in records if r["event"] == event]
            events[event] = {"observed": bool(matching),
                             "feedback_consumed": "[xzhi-proof:" + state["nonce"] + ":" + event + "]" in combined,
                             "stdout_json": bool(matching) and all(r["stdout_json"] for r in matching),
                             "exit_code": max((abs(r["exit_code"]) for r in matching), default=2),
                             "stderr_bytes": sum(r["stderr_bytes"] for r in matching)}
        checks["trusted"] = {"events": events, "client_version": version.stdout.strip(),
                             "hook_sha256": digest(hooks_path.read_bytes())}
    write_json(path, state)
    trusted = checks.get("trusted", {})
    verified = (checks.get("project_trust") and checks.get("definition_change") and trusted
                and trusted.get("hook_sha256") == digest(hooks_path.read_bytes())
                and all(e["observed"] and e["feedback_consumed"] and e["stdout_json"] and e["exit_code"] == 0 and e["stderr_bytes"] == 0
                        for e in trusted.get("events", {}).values()) and result.returncode == 0)
    if verified:
        goos = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}[platform.system()]
        arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
        identity = {"manifest_sha256": digest((Path(state["bundle"]) / "manifest.json").read_bytes()),
                    "rules_sha256": digest((Path(state["rules"]) / "rules-manifest.json").read_bytes()),
                    "binding_sha256": digest((repo / ".xiezhi/archunit-bindings.json").read_bytes()),
                    "hook_sha256": trusted["hook_sha256"]}
        receipt = {"schema_version": 1, "kind": "real-host", "client": client, "os": goos, "arch": arch,
                   "client_version": trusted["client_version"], "identity": identity,
                   "runtime_archive_sha256": state["runtime_archive_sha256"],
                   "harness_sha256": digest(Path(__file__).read_bytes()), "project_trust_checked": True,
                   "definition_change_checked": True, "events": trusted["events"]}
        write_json(args.out / (client + "-" + goos + "-" + arch + ".json"), receipt)
    print("VERIFIED" if verified else "UNVERIFIED: required normal-trust phases or consumed event feedback are missing")
    return 0 if verified else 1


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "capture":
        return capture(sys.argv[2:])
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("prepare", "run", "collect"))
    parser.add_argument("--out", type=lambda p: Path(p).resolve(), required=True)
    parser.add_argument("--bundle", type=lambda p: Path(p).resolve())
    parser.add_argument("--rules", type=lambda p: Path(p).resolve())
    parser.add_argument("--archive", type=lambda p: Path(p).resolve())
    parser.add_argument("--client", choices=("claude", "codex"))
    parser.add_argument("--phase", choices=("untrusted", "trusted", "changed"))
    parser.add_argument("--root", type=Path)
    parser.add_argument("--tag")
    parser.add_argument("--target")
    args = parser.parse_args()
    if args.mode == "collect":
        if not args.root or not args.tag or not re.fullmatch(r"v\d+\.\d+\.\d+-rc\.\d+", args.tag):
            parser.error("collect needs prepared root and candidate tag")
        goos = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}[platform.system()]
        arch = "arm64" if platform.machine().lower() in ("arm64", "aarch64") else "amd64"
        if args.target != goos + "-" + arch:
            parser.error("runner does not match the requested native target")
        args.out.mkdir(parents=True, exist_ok=True)
        for client in ("claude", "codex"):
            session = args.root / args.tag / args.target / client
            if not (session / "session.json").is_file():
                print("UNVERIFIED: prepare and normally trust fixture for", client, args.target)
                return 1
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "run", "--out", str(session), "--phase", "trusted"])
            if result.returncode:
                return 1
            shutil.copyfile(session / (client + "-" + args.target + ".json"), args.out / (client + "-" + args.target + ".json"))
        return 0
    if args.mode == "prepare":
        if not all((args.bundle, args.rules, args.archive, args.client)):
            parser.error("prepare needs bundle, rules, archive and client")
        prepare(args)
        return 0
    if not args.phase:
        parser.error("run needs phase")
    return run_phase(args)


if __name__ == "__main__":
    sys.exit(main())
