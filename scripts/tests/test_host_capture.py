import json
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
import unittest
import importlib.util
import hashlib
import io
import tarfile

SCRIPT = Path(__file__).parents[1] / "host-acceptance.py"


class CaptureTest(unittest.TestCase):
    def test_host_fixture_must_match_original_archive(self):
        spec = importlib.util.spec_from_file_location("host", SCRIPT)
        host = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(host)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            bundle = root / "installed"
            bundle.mkdir()
            binary = bundle / "xzhi"
            binary.write_bytes(b"trusted")
            manifest = {"schema_version": 1, "tools": {"xzhi": {"version": "0.4.0", "path": str(binary),
                        "sha256": hashlib.sha256(b"trusted").hexdigest()}}}
            (bundle / "manifest.json").write_text(json.dumps(manifest))
            archive = root / "xzhi-runtime-0.4.0-darwin-arm64.tar.gz"
            data = json.dumps(manifest).encode()
            with tarfile.open(archive, "w:gz") as tf:
                item = tarfile.TarInfo("xzhi-runtime-0.4.0-darwin-arm64/manifest.json")
                item.size = len(data)
                tf.addfile(item, io.BytesIO(data))
            host.verify_archive(bundle, archive)
            binary.write_bytes(b"changed")
            with self.assertRaises(ValueError):
                host.verify_archive(bundle, archive)

    def capture(self, output):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "events.jsonl"
            cmd = shlex.join([sys.executable, "-c", "import sys;sys.stdout.write(" + repr(output) + ")"])
            result = subprocess.run([sys.executable, str(SCRIPT), "capture", "--log", str(log),
                                     "--nonce", "fixture-nonce", "--command", cmd],
                                    input=json.dumps({"hook_event_name": "PostToolUse", "private": "source-marker"}),
                                    text=True, capture_output=True)
            self.assertEqual(result.returncode, 0)
            return result.stdout, log.read_text(encoding="utf-8")

    def test_capture_preserves_protocol_and_does_not_store_payload(self):
        output, log = self.capture('{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"finding"}}')
        self.assertIn("fixture-nonce", json.loads(output)["hookSpecificOutput"]["additionalContext"])
        self.assertNotIn("source-marker", log)
        self.assertTrue(json.loads(log)["stdout_json"])

    def test_capture_does_not_repair_invalid_hook_protocol(self):
        output, log = self.capture('{"unexpected":"field"}')
        self.assertEqual(json.loads(output), {"unexpected": "field"})
        self.assertFalse(json.loads(log)["stdout_json"])


if __name__ == "__main__":
    unittest.main()
