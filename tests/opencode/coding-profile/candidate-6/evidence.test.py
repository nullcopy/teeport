"""Verify retained captures and fixed-run accounting without executing an SDK."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import unittest

HERE = Path(__file__).resolve().parent


def load(path):
    return json.loads(path.read_text())


class Evidence(unittest.TestCase):
    def test_independent_oracles_replay_every_retained_oracle_outcome(self):
        for path in sorted((HERE / "attempts").glob("*/oracle-report.json")):
            with self.subTest(attempt=path.parent.name):
                configuration = load(path.parent / "configuration.json")
                successor = "-opencode.provider.lmstudio" in configuration["plugins"]
                candidate = "--candidate-6" if successor else "--candidate-5"
                result = subprocess.run([sys.executable, str(HERE.parent / "test_coding.py"),
                                         candidate, "--capture-dir", str(path.parent)],
                                        capture_output=True, timeout=10)
                expected = load(path)
                self.assertEqual(result.returncode, 0 if expected["status"] == "pass" else 1)
                self.assertEqual(json.loads(result.stdout), expected)

    def test_every_original_capture_and_harness_file_is_digest_bound(self):
        manifests = sorted((HERE / "attempts").glob("*/manifest.json"))
        expected = {"baseline-1", "baseline-2", "catalog-1", "catalog-2", "catalog-3",
                    "quota40-control", "quota20-control", "fixed-quota20",
                    *(f"activation-{number}" for number in range(1, 6)),
                    *(f"shared-{number}" for number in range(1, 6)),
                    *(f"fresh-{number}" for number in range(1, 6))}
        self.assertEqual({path.parent.name for path in manifests}, expected)
        for path in manifests:
            with self.subTest(attempt=path.parent.name):
                manifest = load(path)
                self.assertEqual(manifest["normalizations"], [])
                self.assertTrue(manifest["synthetic"])
                actual = {
                    file.relative_to(path.parent).as_posix(): hashlib.sha256(file.read_bytes()).hexdigest()
                    for file in path.parent.rglob("*") if file.is_file() and file != path
                }
                self.assertEqual(actual, manifest["sha256"])
                identity = load(path.parent / "execution.json").get("source_identity", {
                    "revision": "81e5d488bcc24575cf27c8fd5754b70f598ff27b",
                    "runtime_nar_hash": "sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=",
                })
                self.assertEqual(manifest["opencode_revision"], identity["revision"])
                self.assertEqual(manifest["runtime_nar_hash"], identity["runtime_nar_hash"])

    def test_reproduced_failure_is_an_empty_catalog_deadline_not_sdk_timeout(self):
        attempt = HERE / "attempts/catalog-3"
        execution, summary = load(attempt / "execution.json"), load(attempt / "summary.json")
        setup = summary["setup"]
        self.assertEqual(execution["exit_code"], 1)
        self.assertFalse(execution["timed_out"])
        self.assertEqual(summary["requests"], 0)
        self.assertEqual(load(attempt / "cases.json"), {})
        self.assertEqual(load(attempt / "requests.json"), [])
        self.assertEqual(setup["failure"]["kind"], "catalog-deadline")
        self.assertEqual(setup["failure"]["checkpoint"], "catalog-check")
        self.assertEqual(setup["catalogCalls"], 4)
        self.assertEqual(setup["catalogCompleted"], 4)
        self.assertEqual(setup["catalogModels"], 0)
        elapsed = setup["failure"]["elapsed_ms"] - setup["timings"]["catalog-list"]
        self.assertEqual(elapsed, 10002)
        self.assertNotIn("credential-create", setup["timings"])

    def test_diagnostic_set_keeps_both_passes_and_the_failure(self):
        run_set = load(HERE / "attempts/catalog-diagnostics.json")
        self.assertEqual(run_set["planned_runs"], 3)
        self.assertEqual([run["exit_code"] for run in run_set["runs"]], [0, 0, 1])
        self.assertEqual([run["codec_pass"] for run in run_set["runs"]], [True, True, False])
        for number, result in enumerate(run_set["runs"], 1):
            attempt = HERE / f"attempts/catalog-{number}"
            self.assertEqual(load(attempt / "driver-result.json"), result)
            self.assertEqual(load(attempt / "boot.json")["boot_id"], result["boot_id"])
        correction = load(HERE / "attempts/catalog-metadata-correction.json")
        self.assertEqual(run_set["source_revision"], correction["original_source_revision_field"])
        self.assertEqual(correction["actual_source_revision"], "82cc05b948c5c4de1a42bc73ea49b83cc522e7a4")
        self.assertTrue(correction["original_manifest_preserved"])

    def test_five_fixed_boots_all_execute_original_workflows_and_codec_replay(self):
        run_set = load(HERE / "attempts/fresh-five.json")
        self.assertEqual(run_set["source_revision"], "eb21917e10f7ed87cccd8f8865dc53c5894f3d14")
        self.assertEqual(run_set["planned_runs"], 5)
        self.assertEqual(len(run_set["runs"]), 5)
        boot_ids = [run["boot_id"] for run in run_set["runs"]]
        self.assertEqual(len(set(boot_ids)), 5)
        self.assertNotIn(None, boot_ids)
        for number, result in enumerate(run_set["runs"], 1):
            with self.subTest(run=number):
                attempt = HERE / f"attempts/fresh-{number}"
                self.assertEqual(result["exit_code"], 0)
                self.assertFalse(result["timed_out"])
                self.assertTrue(result["codec_pass"])
                self.assertTrue(result["isolated_runtime_directory"])
                self.assertEqual(load(attempt / "driver-result.json"), result)
                self.assertEqual(load(attempt / "boot.json")["boot_id"], result["boot_id"])
                execution, summary = load(attempt / "execution.json"), load(attempt / "summary.json")
                self.assertEqual(execution["source_identity"]["revision"],
                                 "81e5d488bcc24575cf27c8fd5754b70f598ff27b")
                self.assertEqual(execution["source_file_count"], 15759)
                self.assertEqual(execution["candidate"], 6)
                self.assertEqual(execution["exit_code"], 0)
                self.assertFalse(execution["timed_out"])
                self.assertEqual(summary["status"], "completed")
                self.assertEqual(summary["requests"], 10)
                self.assertEqual(summary["deniedOrigins"], 0)
                self.assertEqual(summary["deniedDestinations"], [])
                self.assertEqual(summary["deniedSensitiveRequests"], 0)
                self.assertEqual(summary["setup"]["checkpoint"], "ready")
                self.assertIsNone(summary["setup"]["failure"])
                self.assertEqual(summary["setup"]["catalogCalls"], 1)
                self.assertEqual(summary["setup"]["catalogCompleted"], 1)
                self.assertEqual(summary["setup"]["catalogModels"], 2)
                audit = load(attempt / "native-audit.json")
                self.assertEqual({key: audit[key] for key in audit if key != "elapsed_ms"}, {
                    "status": "pass", "native_original_bodies": 10, "completed_tool_rounds": 6,
                    "sdk_sessions": 0, "http_sends": 0})
                self.assertGreaterEqual(audit["elapsed_ms"], 0)
                self.assertEqual(load(attempt / "oracle-report.json"), {
                    "tests": 10, "failed_methods": [], "mode": "success_oracles", "status": "pass"})
                self.assertEqual(load(attempt / "codec.json"), {
                    "prepared": 10, "synthetic_calls": 6, "synthetic_texts": 4, "isolated": True})
                stages = load(attempt / "stages.json")
                self.assertEqual([stage["stage"] for stage in stages], ["source-verification", "sdk", "oracle"])
                self.assertTrue(all(stage["exit_code"] == 0 and not stage["timed_out"] for stage in stages))

    def test_controlled_sdk_comparison_preserves_the_separate_audit_failure(self):
        control, fixed = [HERE / f"attempts/{name}" for name in ("quota20-control", "fixed-quota20")]
        self.assertEqual(load(control / "execution.json")["exit_code"], 1)
        self.assertEqual(load(control / "summary.json")["setup"]["failure"]["kind"], "catalog-deadline")
        self.assertEqual(load(control / "summary.json")["requests"], 0)
        self.assertEqual(load(fixed / "execution.json")["exit_code"], 0)
        self.assertEqual(load(fixed / "summary.json")["requests"], 10)
        self.assertEqual(load(fixed / "summary.json")["setup"]["catalogCalls"], 1)
        self.assertEqual(load(fixed / "oracle-report.json")["status"], "pass")
        observation = load(fixed / "observation.json")
        self.assertEqual(observation["post_capture_audit_exit_code"], 124)
        self.assertFalse(observation["codec_executed"])
        self.assertEqual(load(fixed / "driver-result.json")["exit_code"], 1)

    def test_failed_activation_campaign_preserves_both_new_failure_conditions(self):
        run_set = load(HERE / "attempts/activation-five.json")
        self.assertEqual(run_set["planned_runs"], 5)
        self.assertEqual([run["exit_code"] for run in run_set["runs"]], [0, 1, 0, 1, 0])
        for number, result in enumerate(run_set["runs"], 1):
            attempt = HERE / f"attempts/activation-{number}"
            self.assertEqual(load(attempt / "driver-result.json"), result)
            self.assertEqual(load(attempt / "summary.json")["setup"]["catalogModels"], 2)
        audit_timeout = HERE / "attempts/activation-2"
        self.assertEqual(load(audit_timeout / "execution.json")["exit_code"], 0)
        self.assertEqual(load(audit_timeout / "oracle-report.json")["status"], "pass")
        interrupted = HERE / "attempts/activation-4"
        self.assertEqual(load(interrupted / "execution.json")["exit_code"], 1)
        self.assertFalse(load(interrupted / "execution.json")["timed_out"])
        self.assertEqual(load(interrupted / "summary.json")["requests"], 9)
        case = load(interrupted / "cases.json")["repair-3"]
        start = case["messages"][0]["time"]["created"]
        assistants = [message for message in case["messages"] if message["type"] == "assistant"]
        self.assertEqual(assistants[-1]["time"]["completed"] - start, 30062)
        self.assertEqual(assistants[-1]["finish"], "error")

    def test_shared_allocation_campaign_preserves_the_periodic_discovery_failure(self):
        run_set = load(HERE / "attempts/shared-five.json")
        self.assertEqual(run_set["planned_runs"], 5)
        self.assertEqual([run["exit_code"] for run in run_set["runs"]], [1, 0, 0, 0, 0])
        for number, result in enumerate(run_set["runs"], 1):
            attempt = HERE / f"attempts/shared-{number}"
            self.assertEqual(load(attempt / "driver-result.json"), result)
            self.assertEqual(load(attempt / "execution.json")["exit_code"], 0)
            self.assertEqual(load(attempt / "summary.json")["requests"], 10)
            self.assertEqual(load(attempt / "native-audit.json")["native_original_bodies"], 10)
        first = HERE / "attempts/shared-1"
        self.assertEqual(load(first / "summary.json")["deniedOrigins"], 6)
        self.assertEqual(load(first / "summary.json")["deniedSensitiveRequests"], 0)
        self.assertEqual(load(first / "oracle-report.json")["failed_methods"], [
            "test_nonfixture_discovery_denied_before_send_without_sensitive_data"])


if __name__ == "__main__":
    unittest.main()
