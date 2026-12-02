"""Static native-selection and timeout checks; never starts an SDK."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import subprocess
import run

HERE = Path(__file__).resolve().parent


class Profile(unittest.TestCase):
    def test_only_native_module_selection_changes(self):
        original = json.loads((HERE / "configuration.json").read_text())
        captured = json.loads((HERE / "fixtures/configuration.json").read_text())
        self.assertTrue(original == captured)
        profile = json.loads((HERE / "candidate-2/profile.json").read_text())
        self.assertEqual(profile["disable_builtin"], "opencode.tools")
        self.assertEqual(profile["base_configuration"], "../configuration.json")
        self.assertEqual(sorted(profile["expected_tools"]), ["edit", "read", "shell", "write"])
        plan = json.loads((HERE / "candidate-2/plan.json").read_text())
        self.assertEqual(plan["tools"], profile["expected_tools"])
        self.assertEqual(plan["expected_posts"], 10)
        self.assertEqual(plan["post_cap"], 10)
        self.assertEqual([c["id"] for c in plan["cases"]], ["repair-2", "create-2"])
        self.assertEqual([[r["name"] for r in c["rounds"]] for c in plan["cases"]],
                         [["read", "edit", "shell"], ["read", "write", "shell"]])

    def test_first_capture_and_harness_unchanged(self):
        manifest = json.loads((HERE / "fixtures/manifest.json").read_text())
        for name, digest in manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((HERE / "fixtures" / name).read_bytes()).hexdigest(), digest)
        for name, digest in manifest["harness_sha256"].items():
            self.assertEqual(hashlib.sha256((HERE / name).read_bytes()).hexdigest(), digest)

    def test_mandatory_separate_budgets(self):
        self.assertEqual((run.SOURCE_VERIFICATION_TIMEOUT_SECONDS, run.SDK_TIMEOUT_SECONDS,
                          run.ORACLE_TIMEOUT_SECONDS), (120, 180, 10))
        profile = json.loads((HERE / "candidate-2/profile.json").read_text())
        self.assertEqual(profile["budgets_seconds"],
                         {"source_verification": 120, "sdk": 180, "oracle": 10, "parent_outer": 320})
        for stage, budget in [("source-verification", 120), ("sdk", 180), ("oracle", 10)]:
            process = Mock(pid=123, returncode=-9)
            process.communicate.side_effect = [subprocess.TimeoutExpired("fixture", budget), (b"", b"")]
            with patch.object(run.subprocess, "Popen", return_value=process), \
                 patch.object(run.os, "killpg") as kill, patch("builtins.print"):
                result, _ = run.bounded(["fixture"], stage=stage, timeout=budget)
            self.assertTrue(result["timed_out"])
            self.assertNotEqual(result["exit_code"], 0)
            self.assertEqual(process.communicate.call_args_list[0].kwargs["timeout"], budget)
            kill.assert_called_once_with(123, run.signal.SIGKILL)


if __name__ == "__main__":
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(Profile).run(result)
    print(json.dumps({"tests": result.testsRun, "failed_methods": [
        test.id().split(".")[-1] for test, _ in result.failures + result.errors],
        "status": "pass" if result.wasSuccessful() else "fail"}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
