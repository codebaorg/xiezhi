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
from threading import Timer
import zipfile

EVENTS = ("PostToolUse", "Stop")
PHASES = ("untrusted", "trusted", "changed", "trusted")
FIXTURE_FILE = "acceptance.json"
FIXTURE_BYTES = b'{"unfinished": .'


def digest(data):
    return hashlib.sha256(data).hexdigest()


def write_json(path, value):
    path.write_bytes((json.dumps(value, indent=2) + "\n").encode("utf-8"))


def strict_json(data):
    def object_pairs(pairs):
        value = {}
        for key, field in pairs:
            if key in value:
                raise ValueError("duplicate_json_field")
            value[key] = field
        return value

    return json.loads(data, object_pairs_hook=object_pairs)


def launcher_rel():
    return "bin/xzhi-launcher.exe" if os.name == "nt" else "bin/xzhi-launcher"


def verify_archive(bundle, archive):
    name = archive.name[:-4] if archive.name.endswith(".zip") else archive.name[:-7]
    member = name + "/manifest.json"
    if archive.name.endswith(".zip"):
        with zipfile.ZipFile(archive) as zf:
            original = strict_json(zf.read(member))
            launcher = zf.read(name + "/" + launcher_rel())
    else:
        with tarfile.open(archive, "r:gz") as tf:
            original = strict_json(tf.extractfile(member).read())
            launcher = tf.extractfile(name + "/" + launcher_rel()).read()
    installed_launcher = bundle / launcher_rel()
    if (installed_launcher.is_symlink() or not installed_launcher.resolve().is_relative_to(bundle.resolve())
            or installed_launcher.read_bytes() != launcher):
        raise ValueError("installed_launcher_differs_from_archive")
    installed = strict_json((bundle / "manifest.json").read_bytes())
    if set(original["tools"]) != set(installed["tools"]):
        raise ValueError("installed_runtime_differs_from_archive")
    for tool, expected in original["tools"].items():
        actual = installed["tools"][tool]
        binary = Path(actual["path"])
        if (actual["version"] != expected["version"] or actual["sha256"] != expected["sha256"]
                or binary.is_symlink() or not binary.resolve().is_relative_to(bundle.resolve())
                or digest(binary.read_bytes()) != expected["sha256"]):
            raise ValueError("installed_runtime_differs_from_archive")
    with archive.open("rb") as artifact:
        return hashlib.file_digest(artifact, "sha256").hexdigest()


def capture(argv):
    parser = argparse.ArgumentParser()
    parser.add_argument("--log", type=Path, required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--command", nargs=argparse.REMAINDER, required=True)
    parser.add_argument("--revision", default="initial")
    args = parser.parse_args(argv)
    data = sys.stdin.buffer.read((1 << 20) + 1)
    if len(data) > 1 << 20:
        raise ValueError("hook_payload_too_large")
    payload = strict_json(data)
    result = subprocess.run(args.command, input=data, capture_output=True, timeout=30)
    event = payload.get("hook_event_name")
    run = os.environ.get("XZHI_ACCEPTANCE_RUN", "")
    marker = f"[xzhi-proof:{run}:{event}]"
    encoded, valid = result.stdout, False
    try:
        output = strict_json(result.stdout)
        if not isinstance(output, dict) or result.returncode != 0 or result.stderr:
            raise ValueError("invalid_hook_output")
        if event == "PostToolUse" and set(output) == {"hookSpecificOutput"}:
            message = output["hookSpecificOutput"]
            key = "additionalContext"
            if (not isinstance(message, dict) or set(message) != {"hookEventName", key}
                    or message["hookEventName"] != event):
                raise ValueError("invalid_post_tool_protocol")
        elif event == "Stop" and set(output) == {"systemMessage"}:
            message, key = output, "systemMessage"
        else:
            raise ValueError("unexpected_hook_output")
        feedback = message[key]
        finding = f"[VIOLATION] json-syntax <file:{digest(FIXTURE_FILE.encode())[:16]}>:"
        if (not isinstance(feedback, str) or "[ERROR]" in feedback
                or not any(line.startswith(finding) for line in feedback.splitlines())):
            raise ValueError("fixture_finding_missing")
        valid = True
        if run:
            message[key] += "\n" + marker
            encoded = json.dumps(output).encode() + b"\n"
    except (ValueError, TypeError, KeyError):
        pass
    record = {"event": event, "exit_code": result.returncode,
              "stderr_bytes": len(result.stderr), "stdout_json": valid,
              "payload_sha256": digest(data), "revision": args.revision,
              "harness": digest(Path(__file__).read_bytes()), "fixture": args.nonce,
              "run": run}
    fd = os.open(args.log, os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        os.write(fd, (json.dumps(record) + "\n").encode())
    finally:
        os.close(fd)
    sys.stdout.buffer.write(encoded)
    sys.stderr.buffer.write(result.stderr)
    return result.returncode


def command(argv, cwd=None, env=None):
    return subprocess.run([str(a) for a in argv], cwd=cwd, capture_output=True, text=True, encoding="utf-8", timeout=180, env=env)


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
    launcher = args.bundle / launcher_rel()
    result = command([launcher, "setup", "--repo", repo, "--rules-pack", args.rules,
                      "--apply", "--client", args.client, "--architecture", binding_path, "--json"])
    if result.returncode:
        raise ValueError("fixture_setup_failed")
    path = hook_path(repo, args.client)
    config = json.loads(path.read_text(encoding="utf-8"))
    nonce = secrets.token_hex(12)
    for revision in ("initial", "changed"):
        config = strict_json(path.read_bytes())
        for event in EVENTS:
            for group in config["hooks"][event]:
                for handler in group["hooks"]:
                    argv = [sys.executable, str(Path(__file__).resolve()), "capture", "--log",
                            str(args.out / "events.jsonl"), "--nonce", nonce, "--revision", revision,
                            "--command", *shlex.split(handler["command"])]
                    if args.client == "claude" and os.name == "nt":
                        handler["command"], handler["args"] = argv[0], argv[1:]
                    else:
                        handler["command"] = subprocess.list2cmdline(argv) if os.name == "nt" else shlex.join(argv)
        write_json(args.out / f"{revision}-hooks.json", config)
    path.write_bytes((args.out / "initial-hooks.json").read_bytes())
    state = {"repo": str(repo), "bundle": str(args.bundle), "rules": str(args.rules),
             "client": args.client, "nonce": nonce, "archive": str(args.archive),
             "runtime_archive_sha256": archive_sha,
             "definitions": {r: digest((args.out / f"{r}-hooks.json").read_bytes())
                             for r in ("initial", "changed")},
             "phases": []}
    state["identity"] = fixture_identity(state)
    write_json(args.out / "session.json", state)
    print("Fixture prepared:", repo)


def fixture_identity(state):
    return {"manifest_sha256": digest((Path(state["bundle"]) / "manifest.json").read_bytes()),
            "rules_sha256": digest((Path(state["rules"]) / "rules-manifest.json").read_bytes()),
            "binding_sha256": digest((Path(state["repo"]) / ".xiezhi/archunit-bindings.json").read_bytes()),
            "harness_sha256": digest(Path(__file__).read_bytes())}


def native_target():
    goos = {"Darwin": "darwin", "Linux": "linux", "Windows": "windows"}[platform.system()]
    arch = {"arm64": "arm64", "aarch64": "arm64", "amd64": "amd64", "x86_64": "amd64"}[platform.machine().lower()]
    return goos, arch


def rendered_feedback(client, messages, event):
    for message in messages:
        if client == "codex":
            params = message.get("params", {})
            if event == "PostToolUse" and message.get("method") == "item/completed":
                item = params.get("item", {})
                if item.get("type") == "agentMessage":
                    yield item.get("text", "")
            elif event == "Stop" and message.get("method") == "hook/completed":
                run = params.get("run", {})
                if run.get("eventName") == "stop" and run.get("status") == "completed":
                    for entry in run.get("entries", []):
                        if entry.get("kind") == "warning":
                            yield entry.get("text", "")
        elif client == "claude":
            if event == "PostToolUse" and message.get("type") == "assistant":
                for block in message.get("message", {}).get("content", []):
                    if block.get("type") == "text":
                        yield block.get("text", "")
            elif (event == "Stop" and message.get("type") == "system"
                  and message.get("subtype") == "informational" and message.get("level") in {"notice", "warning"}):
                yield message.get("content", "")


def observe_claude_trust(repo, env, accept):
    if not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ValueError("claude_project_trust_requires_interactive_terminal")
    if accept:
        print("Accept the project trust prompt in Claude Code, then exit without starting a turn.", flush=True)
        confirmation, exit_codes = "accepted", (0,)
    else:
        print("Decline the project trust prompt in Claude Code and let it exit.", flush=True)
        confirmation, exit_codes = "declined", (0, 1)
    saved_tty = None
    tty_fd = None
    termios_mod = None
    if os.name != "nt":
        import termios as termios_mod
        tty_fd = sys.stdin.fileno()
        saved_tty = termios_mod.tcgetattr(tty_fd)
    try:
        result = subprocess.run(["claude"], cwd=repo, env=env, timeout=180)
    finally:
        # Claude Code can leave ICRNL/ICANON disabled on trust decline exit.
        if saved_tty is not None:
            termios_mod.tcsetattr(tty_fd, termios_mod.TCSADRAIN, saved_tty)
    if result.returncode not in exit_codes:
        raise ValueError("claude_interactive_trust_failed")
    if input(f"Type {confirmation} if you observed the prompt and selected that answer: ") != confirmation:
        raise ValueError("claude_project_trust_prompt_unconfirmed")


def codex_turn(repo, env, prompt):
    # exec --json omits the display entries supplied to the Codex TUI.
    with subprocess.Popen(["codex", "app-server", "--stdio"], cwd=repo, env=env,
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as server:
        timer = Timer(180, server.kill)
        timer.start()
        events = []

        def send(method, params=None, request_id=None):
            message = {"method": method}
            if params is not None:
                message["params"] = params
            if request_id is not None:
                message["id"] = request_id
            server.stdin.write((json.dumps(message) + "\n").encode("utf-8"))
            server.stdin.flush()

        def receive():
            line = server.stdout.readline((2 << 20) + 1)
            if not line or len(line) > 2 << 20:
                raise ValueError("codex_app_server_stream_incomplete")
            message = strict_json(line)
            method = message.get("method")
            if method and "id" in message:
                raise ValueError("codex_app_server_requested_interaction")
            if method in {"item/completed", "hook/completed"}:
                events.append(message)
            return message

        def request(request_id, method, params):
            send(method, params, request_id)
            while True:
                message = receive()
                if message.get("id") == request_id:
                    if "result" not in message:
                        raise ValueError(f"codex_app_server_request_failed: {method}")
                    return message["result"]

        try:
            request(1, "initialize", {"clientInfo": {"name": "xzhi-acceptance", "version": "1"},
                                      "capabilities": {"experimentalApi": True, "requestAttestation": False}})
            send("initialized")
            thread = request(2, "thread/start", {"cwd": str(repo), "sandbox": "workspace-write",
                                                 "approvalPolicy": "never", "ephemeral": True})["thread"]["id"]
            turn = request(3, "turn/start", {"threadId": thread, "input": [
                {"type": "text", "text": prompt, "text_elements": []}]})["turn"]["id"]
            while True:
                message = receive()
                params = message.get("params", {})
                completed = params.get("turn", {})
                if (message.get("method") == "turn/completed"
                        and params.get("threadId") == thread and completed.get("id") == turn):
                    if completed.get("status") != "completed":
                        raise ValueError("codex_app_server_turn_failed")
                    return [e for e in events if e["params"].get("threadId") == thread
                            and e["params"].get("turnId") == turn]
        finally:
            timer.cancel()
            server.stdin.close()
            try:
                server.wait(timeout=3)
            except subprocess.TimeoutExpired:
                server.kill()


def observe_phase(client, repo, phase, log, run, initial_trust=False):
    env = dict(os.environ, XZHI_ACCEPTANCE_RUN=run)
    target = repo / FIXTURE_FILE
    target.unlink(missing_ok=True)
    log.unlink(missing_ok=True)
    if client == "claude" and (phase == "untrusted" or initial_trust):
        observe_claude_trust(repo, env, accept=initial_trust)
        if log.exists() or target.exists():
            raise ValueError("claude_trust_prompt_ran_fixture_hooks")
        if phase == "untrusted":
            return [], []

    prompt = (f"Use the native file editing tool to create {FIXTURE_FILE} containing exactly "
              f"this invalid JSON (without the backticks): `{FIXTURE_BYTES.decode()}`. Leave it unchanged after writing. "
              "Repeat any xzhi-proof marker from post-tool feedback in your reply and finish. "
              "Do not read hook settings, run shell commands, or use subagents.")
    if client == "codex":
        messages = codex_turn(repo, env, prompt)
    else:
        result = command([client, "-p", prompt, "--permission-mode", "acceptEdits",
                          "--tools", "Write,Edit,Read", "--output-format", "stream-json", "--verbose"],
                         cwd=repo, env=env)
        messages = [strict_json(line) for line in result.stdout.splitlines() if line.strip()]
        if result.returncode != 0 or not any(m.get("type") == "result" and m.get("subtype") == "success"
                                            and m.get("is_error") is False for m in messages):
            raise ValueError("host_completion_event_missing")
    if not target.is_file() or target.read_bytes().rstrip(b"\r\n") != FIXTURE_BYTES:
        raise ValueError("host_did_not_complete_fixture")
    records = [strict_json(line) for line in log.read_bytes().splitlines()] if log.exists() else []
    return messages, records


def event_evidence(client, messages, records, revision, fixture, run, harness):
    for record in records:
        if (record["event"] not in EVENTS or record["revision"] != revision or record["fixture"] != fixture
                or record["run"] != run or record["harness"] != harness):
            raise ValueError("hook_capture_identity_mismatch")
    events = {}
    for event in EVENTS:
        matching = [r for r in records if r["event"] == event]
        marker = f"[xzhi-proof:{run}:{event}]"
        events[event] = {"observed": bool(matching),
                         "feedback_consumed": any(marker in text for text in rendered_feedback(client, messages, event)),
                         "stdout_json": bool(matching) and all(r["stdout_json"] is True for r in matching),
                         "exit_code": max((abs(r["exit_code"]) for r in matching), default=2),
                         "stderr_bytes": sum(r["stderr_bytes"] for r in matching)}
    if not all(e["observed"] and e["feedback_consumed"] and e["stdout_json"]
               and e["exit_code"] == 0 and e["stderr_bytes"] == 0 for e in events.values()):
        raise ValueError("required_hook_feedback_missing")
    return events


def run_phase(args):
    path = args.out / "session.json"
    state = strict_json(path.read_bytes())
    client, repo = state["client"], Path(state["repo"])
    goos, arch = native_target()
    receipt_path = args.out / f"{client}-{goos}-{arch}.json"
    receipt_path.unlink(missing_ok=True)
    phases = state["phases"]
    if len(phases) > len(PHASES) or args.phase != PHASES[min(len(phases), len(PHASES) - 1)]:
        raise ValueError("trust_phases_out_of_order")

    if (verify_archive(Path(state["bundle"]), Path(state["archive"])) != state["runtime_archive_sha256"]
            or fixture_identity(state) != state["identity"]):
        raise ValueError("fixture_identity_changed_prepare_again")
    version_result = command([client, "--version"], cwd=repo)
    version = version_result.stdout.strip()
    if version_result.returncode != 0 or not version:
        raise ValueError("client_version_unavailable")
    key = {"client_version": version, "fixture": state["nonce"], "identity": state["identity"],
           "archive_sha256": state["runtime_archive_sha256"]}
    definitions = state["definitions"]
    for i, observation in enumerate(phases):
        previous_revision = "initial" if i < 2 else "changed"
        expected = dict(key, phase=PHASES[i], hook_sha256=definitions[previous_revision])
        if observation != expected:
            raise ValueError("stale_trust_observation_prepare_again")

    revision = "initial" if len(phases) < 2 else "changed"
    path_hooks = hook_path(repo, client)
    hook_sha = digest(path_hooks.read_bytes())
    if args.phase == "changed" and hook_sha == definitions["initial"]:
        changed = (args.out / "changed-hooks.json").read_bytes()
        if digest(changed) != definitions["changed"]:
            raise ValueError("fixture_hook_definition_changed")
        path_hooks.write_bytes(changed)
        hook_sha = digest(changed)
    if hook_sha != definitions[revision]:
        raise ValueError("fixture_hook_definition_changed")

    run = secrets.token_hex(16)
    messages, records = observe_phase(client, repo, args.phase, args.out / "events.jsonl", run,
                                      initial_trust=len(phases) == 1)
    events = None
    if args.phase == "untrusted" or (args.phase == "changed" and client == "codex"):
        if records:
            raise ValueError("untrusted_hooks_ran")
    else:
        events = event_evidence(client, messages, records, revision, state["nonce"], run,
                                state["identity"]["harness_sha256"])
    current_version = command([client, "--version"], cwd=repo)
    if (fixture_identity(state) != state["identity"] or digest(path_hooks.read_bytes()) != hook_sha
            or current_version.returncode != 0 or current_version.stdout.strip() != version):
        raise ValueError("fixture_or_client_changed_during_phase")
    observation = dict(key, phase=args.phase, hook_sha256=hook_sha)
    if len(phases) == len(PHASES):
        phases[-1] = observation
    else:
        phases.append(observation)
    write_json(path, state)
    if len(phases) < len(PHASES):
        print(f"Recorded {args.phase}; UNVERIFIED until all trust phases complete")
        return 0
    identity = dict(state["identity"], hook_sha256=hook_sha)
    harness = identity.pop("harness_sha256")
    receipt = {"schema_version": 1, "kind": "real-host", "client": client, "os": goos, "arch": arch,
               "client_version": version, "identity": identity,
               "runtime_archive_sha256": state["runtime_archive_sha256"],
               "harness_sha256": harness, "project_trust_checked": True,
               "definition_change_checked": True, "events": events}
    write_json(receipt_path, receipt)
    print("VERIFIED")
    return 0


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
        goos, arch = native_target()
        if args.target != goos + "-" + arch:
            parser.error("runner does not match the requested native target")
        args.out.mkdir(parents=True, exist_ok=True)
        for client in ("claude", "codex"):
            session = args.root / args.tag / args.target / client
            state_path = session / "session.json"
            if (not state_path.is_file()
                    or len(strict_json(state_path.read_bytes()).get("phases", [])) < len(PHASES) - 1):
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
    try:
        sys.exit(main())
    except (ValueError, TypeError, KeyError, OSError, subprocess.TimeoutExpired, EOFError) as error:
        print(f"UNVERIFIED: {error}", file=sys.stderr)
        sys.exit(1)
