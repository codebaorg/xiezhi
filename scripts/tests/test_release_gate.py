import importlib.util
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location("gate", Path(__file__).parents[1] / "release-gate.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class ReleaseGateTest(unittest.TestCase):
    def test_only_matching_protected_workflow_can_promote(self):
        candidate = {"tag_name": "v0.4.0-rc.1", "prerelease": True, "draft": False}
        run = {"path": ".github/workflows/host-acceptance.yml", "event": "workflow_dispatch",
               "head_branch": "main", "head_sha": "fixture-sha", "conclusion": "success"}
        self.assertEqual(gate.validate(candidate, run, "fixture-sha", "fixture-sha"), "v0.4.0")
        for key, value in (("head_branch", "feature"), ("event", "pull_request"),
                           ("head_sha", "old"), ("conclusion", "failure")):
            with self.assertRaises(ValueError):
                gate.validate(candidate, {**run, key: value}, "fixture-sha", "fixture-sha")
        with self.assertRaises(ValueError):
            gate.validate(candidate, run, "new-main", "fixture-sha")


if __name__ == "__main__":
    unittest.main()
