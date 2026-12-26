import hashlib
import http.client
import importlib.util
import io
from pathlib import Path
import ssl
import tarfile
import unittest
from unittest import mock
import urllib.error

spec = importlib.util.spec_from_file_location("git_tools", Path(__file__).parents[1] / "fetch-git-tools.py")
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


class GitToolsTest(unittest.TestCase):
    def test_digest_mismatch_rejects_download(self):
        with self.assertRaisesRegex(ValueError, "digest_mismatch"):
            module.verify(b"changed", hashlib.sha256(b"trusted").hexdigest())

    def test_archive_extracts_only_regular_expected_binary(self):
        def archive(link):
            buf = io.BytesIO()
            with tarfile.open(fileobj=buf, mode="w:gz") as tf:
                item = tarfile.TarInfo("gitleaks")
                if link:
                    item.type = tarfile.SYMTYPE
                    item.linkname = "../../outside"
                else:
                    item.size = 4
                tf.addfile(item, None if link else io.BytesIO(b"tool"))
            return buf.getvalue()
        self.assertEqual(module.binary_from_archive(archive(False), "gitleaks.tar.gz", "gitleaks"), b"tool")
        with self.assertRaisesRegex(ValueError, "binary_not_regular"):
            module.binary_from_archive(archive(True), "gitleaks.tar.gz", "gitleaks")

    def test_fetch_retries_short_response_and_rejects_tls_and_digest_without_retry(self):
        class FakeResp:
            def __init__(self, body, headers=None):
                self._body = body
                self.headers = headers or {}

            def read(self, _limit):
                return self._body

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

        good = b"trusted"
        digest = hashlib.sha256(good).hexdigest()
        # Short body with Content-Length retries and succeeds on next attempt.
        seq = [
            FakeResp(b"tru", {"Content-Length": "7"}),
            FakeResp(good, {"Content-Length": "7"}),
        ]
        with mock.patch.object(module.urllib.request, "urlopen", side_effect=seq) as urlopen, \
                mock.patch.object(module.time, "sleep") as sleep:
            self.assertEqual(module.fetch("https://example.com/tool", digest), good)
        self.assertEqual(urlopen.call_count, 2)
        self.assertEqual(sleep.call_count, 1)

        # Persistent short body raises IncompleteRead, not digest_mismatch.
        short = lambda *_a, **_kw: FakeResp(b"tru", {"Content-Length": "7"})
        with mock.patch.object(module.urllib.request, "urlopen", side_effect=short) as urlopen, \
                mock.patch.object(module.time, "sleep"):
            with self.assertRaises(http.client.IncompleteRead):
                module.fetch("https://example.com/tool", digest)
        self.assertEqual(urlopen.call_count, 3)

        # Full-length wrong digest fails immediately without retry.
        with mock.patch.object(module.urllib.request, "urlopen", return_value=FakeResp(b"changed", {"Content-Length": "7"})) as urlopen, \
                mock.patch.object(module.time, "sleep") as sleep:
            with self.assertRaisesRegex(ValueError, "digest_mismatch"):
                module.fetch("https://example.com/tool", digest)
        self.assertEqual(urlopen.call_count, 1)
        self.assertEqual(sleep.call_count, 0)

        # Ordinary TLS handshake failure (not only CERTIFICATE_VERIFY_FAILED) never retries.
        tls_err = urllib.error.URLError(ssl.SSLError("handshake failure"))
        with mock.patch.object(module.urllib.request, "urlopen", side_effect=tls_err) as urlopen, \
                mock.patch.object(module.time, "sleep") as sleep:
            with self.assertRaises(urllib.error.URLError):
                module.fetch("https://example.com/tool", digest)
        self.assertEqual(urlopen.call_count, 1)
        self.assertEqual(sleep.call_count, 0)


if __name__ == "__main__":
    unittest.main()
