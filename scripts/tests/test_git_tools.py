import hashlib
import importlib.util
import io
from pathlib import Path
import tarfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
