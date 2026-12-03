"""Static native-selection and timeout checks; never starts an SDK."""
import hashlib
import json
from pathlib import Path
import unittest
from unittest.mock import Mock, patch
import subprocess
import os
import shutil
import sys
import tempfile
import runpy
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

    def test_independent_oracle_requires_explicit_bash_path(self):
        command = [sys.executable, str(HERE / "test_coding.py"), "--candidate-5", "--oracles-only"]
        env = {**os.environ, "PATH": ""}
        missing = subprocess.run(command, env=env, capture_output=True, timeout=10)
        self.assertEqual(missing.returncode, 1)
        self.assertEqual(json.loads(missing.stdout)["failed_methods"], [
            "test_preregistered_verifiers_detect_defect_and_accept_expected_artifacts"])
        bash = shutil.which("bash")
        self.assertIsNotNone(bash)
        env["PATH"] = str(Path(bash).parent)
        present = subprocess.run(command, env=env, capture_output=True, timeout=10)
        self.assertEqual(present.returncode, 0)
        self.assertEqual(json.loads(present.stdout)["failed_methods"], [])

    def test_oracle_scratch_is_inside_writable_capture_not_sdk_tmpfs(self):
        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "capture"
            output.mkdir()
            env = run.oracle_environment(output, "/synthetic-tools")
            self.assertEqual(env, {
                "TMPDIR": str(output.resolve()), "PATH": "/synthetic-tools", "PYTHONUTF8": "1"})
            probe = subprocess.run([sys.executable, "-c", """
import pathlib, tempfile
with tempfile.TemporaryDirectory() as directory:
    assert pathlib.Path(directory).parent == pathlib.Path(tempfile.gettempdir())
    (pathlib.Path(directory) / "probe").write_bytes(b"synthetic")
print(tempfile.gettempdir())
"""], env=env, capture_output=True, timeout=5)
            self.assertEqual(probe.returncode, 0)
            self.assertEqual(probe.stdout.decode().strip(), str(output.resolve()))
            self.assertEqual(list(output.iterdir()), [])

    def test_diagnostic_attempts_keep_original_bytes_and_harnesses(self):
        oracle_exits = {"diagnostic-1": 1, "diagnostic-2": 1, "diagnostic-3": 0}
        for attempt in sorted((HERE / "candidate-5/attempts").iterdir()):
            manifest = json.loads((attempt / "manifest.json").read_text())
            self.assertEqual(manifest["missing_files"], [])
            self.assertEqual(manifest["normalizations"], [])
            for name, digest in manifest["sha256"].items():
                self.assertEqual(hashlib.sha256((attempt / name).read_bytes()).hexdigest(), digest)
            for name, digest in manifest["harness_sha256"].items():
                source = attempt / "harness" / name if not name.startswith("../") else HERE / "candidate-5" / name
                self.assertEqual(hashlib.sha256(source.read_bytes()).hexdigest(), digest)
            result = json.loads((attempt / "result.json").read_text())
            self.assertEqual(result["oracle"]["exit_code"], oracle_exits[attempt.name])
            self.assertFalse(result["catalog_failure_reproduced"])
            self.assertFalse(result["release_qualified"])

    def test_oracle_report_never_forwards_unknown_diagnostics(self):
        good = {"tests": 10, "failed_methods": [], "mode": "success_oracles", "status": "pass"}
        self.assertEqual(run.oracle_report(json.dumps(good).encode()), good)
        for bad in [b"TEEPORT_PRIVATE_BODY", b"[]", b"null",
                    json.dumps({**good, "detail": "TEEPORT_PRIVATE_BODY"}).encode(),
                    json.dumps({**good, "failed_methods": ["TEEPORT_PRIVATE_BODY"]}).encode(),
                    json.dumps({**good, "tests": True}).encode(), b"x" * 8193]:
            self.assertIsNone(run.oracle_report(bad))

    def test_failed_vm_is_exported_before_driver_rejects_execution(self):
        machine = Mock()
        machine.execute.return_value = (1, "")
        summary = {"status": "failed", "setup": {"checkpoint": "catalog-list"},
                   "phase": "catalog", "requests": 0}
        machine.succeed.side_effect = [
            '{"stage":"sdk","event":"end","exit_code":1}',
            json.dumps(summary), "0\n",
        ]
        with tempfile.TemporaryDirectory() as root, patch.dict(os.environ, {"out": root}), \
                patch("builtins.print"):
            with self.assertRaises(AssertionError):
                runpy.run_path(str(HERE / "candidate-5/diagnose-vm.py"),
                               init_globals={"machine": machine})
            self.assertEqual(json.loads((Path(root) / "stages.json").read_text()),
                             [{"stage": "sdk", "event": "end", "exit_code": 1}])
        machine.copy_from_machine.assert_called_once_with(
            "/var/lib/teeport-opencode-coding/capture", "capture")
        wiring = (HERE.parents[2] / "nix/check-opencode-coding-profile-codec.nix").read_text()
        self.assertLess(wiring.index('machine.copy_from_machine('),
                        wiring.index("assert capture_status == 0"))

    def test_vm_export_rejects_stale_shared_capture_and_checks_guest_identity(self):
        wiring = (HERE.parents[2] / "nix/check-opencode-coding-profile-codec.nix").read_text()
        self.assertLess(wiring.index('machine.succeed("test ! -e /tmp/shared/capture/capture")'),
                        wiring.index('machine.copy_from_machine('))
        self.assertIn("assert json.load(handle) == summary", wiring)
        self.assertIn("assert hashlib.sha256(handle.read()).hexdigest() == request_digest", wiring)
        self.assertIn('"cat /proc/sys/kernel/random/boot_id"', wiring)

    def test_successor_does_not_regrade_old_provider_probes_or_change_artifact_oracles(self):
        command = [sys.executable, str(HERE / "test_coding.py"), "--candidate-6",
                   "--capture-dir", str(HERE / "candidate-5/fixtures")]
        result = subprocess.run(command, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads(result.stdout)["failed_methods"], [
            "test_nonfixture_discovery_denied_before_send_without_sensitive_data",
            "test_profile_and_four_unmodified_source_schemas",
        ])
        independent = subprocess.run([sys.executable, str(HERE / "test_coding.py"),
                                      "--candidate-6", "--oracles-only"],
                                     capture_output=True, timeout=10)
        self.assertEqual(independent.returncode, 0)


if __name__ == "__main__":
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(Profile).run(result)
    print(json.dumps({"tests": result.testsRun, "failed_methods": [
        test.id().split(".")[-1] for test, _ in result.failures + result.errors],
        "status": "pass" if result.wasSuccessful() else "fail"}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
