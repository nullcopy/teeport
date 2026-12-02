"""Static native-selection and timeout checks; never starts an SDK."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import subprocess
import run
import outer
import check_contract_evidence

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
        for stage, budget in [("source-verification", 120), ("sdk", 180), ("oracle", 10), ("parent-outer", 320)]:
            process = Mock(pid=123, returncode=-9)
            process.communicate.side_effect = [subprocess.TimeoutExpired("fixture", budget), (b"", b"")]
            with patch.object(run.subprocess, "Popen", return_value=process), \
                 patch.object(run.os, "killpg") as kill, patch("builtins.print"):
                result, _ = run.bounded(["fixture"], stage=stage, timeout=budget)
            self.assertTrue(result["timed_out"])
            self.assertNotEqual(result["exit_code"], 0)
            self.assertEqual(process.communicate.call_args_list[0].kwargs["timeout"], budget)
            kill.assert_called_once_with(123, run.signal.SIGKILL)

    def test_third_candidate_permissions_match_preregistered_paths(self):
        profile = json.loads((HERE / "candidate-3/profile.json").read_text())
        plan = json.loads((HERE / "candidate-3/plan.json").read_text())
        self.assertEqual(profile["disable_builtin"], "opencode.tools")
        self.assertEqual(sorted(profile["expected_tools"]), ["edit", "read", "shell", "write"])
        self.assertEqual(profile["expected_tools"], plan["tools"])
        self.assertEqual(plan["expected_posts"], 10)
        self.assertEqual(plan["post_cap"], 10)
        rules = profile["permissions"]
        self.assertEqual(rules[0], {"action": "*", "resource": "*", "effect": "deny"})
        expected = {
            ("read", "repair-3/sum.sh"), ("read", "create-3/spec.txt"),
            ("edit", "repair-3/sum.sh"), ("edit", "create-3/greet.sh"),
            ("shell", "bash /tmp/teeport-test/project/repair-3/verify.sh"),
            ("shell", "bash /tmp/teeport-test/project/create-3/verify.sh"),
        }
        self.assertEqual({(r["action"], r["resource"]) for r in rules[1:]}, expected)
        self.assertTrue(all(r["effect"] == "allow" and "*" not in r["resource"] for r in rules[1:]))
        for case in plan["cases"]:
            for round_ in case["rounds"]:
                action = "edit" if round_["name"] == "write" else round_["name"]
                resource = round_["arguments"]["command"] if action == "shell" else round_["arguments"]["path"]
                self.assertIn((action, resource), expected)
        evidence = json.loads((HERE / "candidate-3/dry-policy-evidence.json").read_text())
        self.assertEqual(evidence["status"], "pass")
        self.assertEqual(evidence["native_policy_checks"], 31)
        self.assertEqual(evidence["source_file_count"], 15759)
        self.assertEqual((evidence["sdk_sessions"], evidence["http_sends"]), (0, 0))
        for name, digest in evidence["sha256"].items():
            self.assertEqual(hashlib.sha256((HERE / "candidate-3" / name).read_bytes()).hexdigest(), digest)
        self.assertEqual(profile["budgets_seconds"],
                         {"source_verification": 120, "sdk": 180, "oracle": 10, "parent_outer": 320})
        self.assertEqual(outer.OUTER_TIMEOUT_SECONDS, 320)

    def test_second_candidate_capture_and_harness_unchanged(self):
        harness = HERE / "candidate-2"
        manifest = json.loads((harness / "fixtures/manifest.json").read_text())
        for name, digest in manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((harness / "fixtures" / name).read_bytes()).hexdigest(), digest)
        for name, digest in manifest["harness_sha256"].items():
            self.assertEqual(hashlib.sha256((harness / name).read_bytes()).hexdigest(), digest)

    def test_third_candidate_capture_and_harness_unchanged(self):
        harness = HERE / "candidate-3"
        manifest = json.loads((harness / "fixtures/manifest.json").read_text())
        for name, digest in manifest["sha256"].items():
            self.assertEqual(hashlib.sha256((harness / "fixtures" / name).read_bytes()).hexdigest(), digest)
        for name, digest in manifest["harness_sha256"].items():
            self.assertEqual(hashlib.sha256((harness / name).read_bytes()).hexdigest(), digest)

    def test_fourth_candidate_full_offline_contract_proof(self):
        report = check_contract_evidence.verify()
        self.assertEqual(report["candidate3_previous_fixture_mismatches"], ["function.strict:false omitted"])


if __name__ == "__main__":
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(Profile).run(result)
    print(json.dumps({"tests": result.testsRun, "failed_methods": [
        test.id().split(".")[-1] for test, _ in result.failures + result.errors],
        "status": "pass" if result.wasSuccessful() else "fail"}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
