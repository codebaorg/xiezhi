import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch
import importlib.util
import hashlib
import io
import tarfile

SCRIPT = Path(__file__).parents[1] / "host-acceptance.py"
spec = importlib.util.spec_from_file_location("host", SCRIPT)
host = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host)
FINDING = f"[VIOLATION] json-syntax <file:{host.digest(host.FIXTURE_FILE.encode())[:16]}>:0 invalid JSON"



class CaptureTest(unittest.TestCase):
    def test_host_fixture_must_match_original_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / "installed"
            bundle.mkdir()
            launcher = bundle / host.launcher_rel()
            launcher.parent.mkdir()
            launcher.write_bytes(b"trusted launcher")
            binary = bundle / "xzhi"
            binary.write_bytes(b"trusted")
            manifest = {"schema_version": 1, "tools": {"xzhi": {"version": "0.4.0", "path": str(binary),
                        "sha256": hashlib.sha256(b"trusted").hexdigest()}}}
            (bundle / "manifest.json").write_text(json.dumps(manifest))
            archive = root / "xzhi-runtime-0.4.0-darwin-arm64.tar.gz"
            data = json.dumps(manifest).encode()
            with tarfile.open(archive, "w:gz") as tf:
                for rel, content in (("manifest.json", data), (host.launcher_rel(), launcher.read_bytes())):
                    item = tarfile.TarInfo("xzhi-runtime-0.4.0-darwin-arm64/" + rel)
                    item.size = len(content)
                    tf.addfile(item, io.BytesIO(content))
            host.verify_archive(bundle, archive)
            launcher.write_bytes(b"changed")
            with self.assertRaisesRegex(ValueError, "installed_launcher_differs_from_archive"):
                host.verify_archive(bundle, archive)
            launcher.write_bytes(b"trusted launcher")
            binary.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                host.verify_archive(bundle, archive)

    def capture(self, output):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "events.jsonl"
            cmd = [sys.executable, "-c", "import sys;sys.stdout.write(" + repr(output) + ")"]
            result = subprocess.run([sys.executable, str(SCRIPT), "capture", "--log", str(log),
                                     "--nonce", "fixture-nonce", "--command", *cmd],
                                    input=json.dumps({"hook_event_name": "PostToolUse", "private": "source-marker"}),
                                    text=True, capture_output=True,
                                    env=dict(os.environ, XZHI_ACCEPTANCE_RUN="fresh-run"))
            self.assertEqual(result.returncode, 0)
            return result.stdout, log.read_text(encoding="utf-8")

    def test_capture_preserves_protocol_and_does_not_store_payload(self):
        output, log = self.capture(json.dumps(
            {"hookSpecificOutput": {"hookEventName": "PostToolUse", "additionalContext": FINDING}}))
        self.assertIn("[xzhi-proof:fresh-run:PostToolUse]",
                      json.loads(output)["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn("source-marker", log)
        record = json.loads(log)
        self.assertTrue(record["stdout_json"])
        self.assertEqual(record["fixture"], "fixture-nonce")
        self.assertEqual(record["harness"], host.digest(SCRIPT.read_bytes()))

    def test_capture_does_not_repair_missing_or_invalid_feedback(self):
        for payload in ('{}', '{"unexpected":"field"}',
                        '{"hookSpecificOutput":{"hookEventName":"PostToolUse"}}',
                        '{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"[ERROR] check_failed"}}',
                        '{"hookSpecificOutput":{"hookEventName":"Stop","hookEventName":"PostToolUse",'
                        f'"additionalContext":{json.dumps(FINDING)}' + '}}'):
            with self.subTest(payload=payload):
                output, log = self.capture(payload)
                self.assertEqual(output, payload)
                self.assertFalse(json.loads(log)["stdout_json"])

    def test_order_and_client_version_are_checked_before_host_execution(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            key = {"client_version": "old", "fixture": "fixture", "identity": {"runtime": "runtime"},
                   "archive_sha256": "archive"}
            state = {"client": "codex", "repo": tmp, "bundle": tmp, "archive": str(root / "archive"),
                     "runtime_archive_sha256": key["archive_sha256"], "identity": key["identity"],
                     "nonce": key["fixture"], "definitions": {"initial": "a", "changed": "b"},
                     "phases": [dict(key, phase="untrusted", hook_sha256="a")]}
            host.write_json(root / "session.json", state)
            with self.assertRaisesRegex(ValueError, "trust_phases_out_of_order"):
                host.run_phase(SimpleNamespace(out=root, phase="changed"))
            with (patch.object(host, "verify_archive", return_value="archive"),
                  patch.object(host, "fixture_identity", return_value=key["identity"]),
                  patch.object(host, "command", return_value=SimpleNamespace(returncode=0, stdout="new")),
                  patch.object(host, "observe_phase") as observe):
                with self.assertRaisesRegex(ValueError, "stale_trust_observation"):
                    host.run_phase(SimpleNamespace(out=root, phase="trusted"))
                observe.assert_not_called()

    def test_codex_display_entries_are_event_specific(self):
        entry = {"kind": "warning", "text": "stop proof"}
        run = {"eventName": "stop", "status": "completed", "entries": [entry]}
        warning = {"method": "hook/completed", "params": {"run": run}}
        response = {"method": "item/completed", "params": {"item": {"type": "agentMessage", "text": "post proof"}}}
        raw_echo = {"method": "rawResponseItem/completed", "params": {"stdout": "stop proof"}}
        other_hook = {"method": "hook/completed", "params": {"run": dict(run, eventName="postToolUse")}}
        messages = [response, warning, raw_echo, other_hook]
        self.assertEqual(list(host.rendered_feedback("codex", messages, "PostToolUse")), ["post proof"])
        self.assertEqual(list(host.rendered_feedback("codex", messages, "Stop")), ["stop proof"])

    def test_hook_echo_and_stale_capture_are_not_evidence(self):
        run = "fresh"
        records = [{"event": event, "revision": "changed", "fixture": "fixture", "run": run,
                    "harness": "harness", "stdout_json": True, "exit_code": 0, "stderr_bytes": 0}
                   for event in host.EVENTS]
        assistant = {"type": "assistant", "message": {"content":
                     [{"type": "text", "text": "[xzhi-proof:fresh:PostToolUse]"}]}}
        warning = {"type": "system", "subtype": "informational", "level": "notice",
                   "content": "[xzhi-proof:fresh:Stop]"}
        hook_echo = dict(warning, subtype="hook_response")
        with self.assertRaisesRegex(ValueError, "required_hook_feedback_missing"):
            host.event_evidence("claude", [assistant, hook_echo], records, "changed", "fixture", run, "harness")
        self.assertEqual(set(host.event_evidence("claude", [assistant, warning], records,
                                               "changed", "fixture", run, "harness")), set(host.EVENTS))
        records[0]["run"] = "old"
        with self.assertRaisesRegex(ValueError, "hook_capture_identity_mismatch"):
            host.event_evidence("claude", [assistant, warning], records, "changed", "fixture", run, "harness")


if __name__ == "__main__":
    unittest.main()
