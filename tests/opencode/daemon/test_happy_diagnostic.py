"""Test the diagnostic exporter/acceptance with a fake machine; starts no VM or SDK."""
import contextlib
import io
import json
import os
from pathlib import Path
import runpy
import shlex
import shutil
import tempfile
import unittest
from unittest.mock import patch

HERE = Path(__file__).resolve().parent


class HappyDiagnostic(unittest.TestCase):
    def exercise(self, closed=True):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory)
            harness = output / "harness"
            harness.mkdir()
            (harness / "synthetic").write_text("unit-only")
            capture = output / "unit-capture"
            (capture / "happy").mkdir(parents=True)
            values = {
                "results.json": {"source_verification": {"exit_code": 0}, "scenarios": [{
                    "scenario": "happy", "execution": {"exit_code": 0, "timed_out": False},
                    "oracle": {"exit_code": 0, "timed_out": False},
                    "report": {"status": "pass", "scenario": "happy", "tests": 6, "failed_methods": []},
                }]},
                "happy/execution.json": {"status": "pass", "sdk_exit": 0, "fixture_exit": 0},
                "happy/summary.json": {"status": "completed", "requests": 10, "setup": {}},
                "happy/fixture.json": {"inference_posts": 10, "evidence_gets": 10, "released": 10},
                "happy/lifecycle.json": {"sdk_closed": closed, "main_returned": closed, "process_exit_code": 0,
                    "counters": {"native_started": 10, "native_headers_received": 10, "native_failed": 0,
                                 "native_pending": 0, "capture_started": 10, "capture_completed": 10,
                                 "capture_failed": 0, "capture_pending": 0}},
            }
            for name, value in values.items():
                (capture / name).write_text(json.dumps(value))

            class Machine:
                def start(self):
                    pass

                def wait_for_unit(self, _):
                    pass

                def copy_from_host(self, *_):
                    pass

                def execute(self, _, timeout):
                    assert timeout == 335
                    return 0, ""

                def copy_from_machine(self, _, target):
                    (output / target).mkdir()
                    shutil.copytree(capture, output / target / "capture")

                def succeed(self, command, **_):
                    if command.startswith("systemctl show "):
                        return "MainPID=0\nResult=success\nExecMainCode=0\nExecMainStatus=0"
                    return ""

            environment = {"TEEPORT_HAPPY_DIAGNOSTIC_OUTPUT": directory,
                           "TEEPORT_HAPPY_DIAGNOSTIC_HARNESS": str(harness)}
            with patch.dict(os.environ, environment), contextlib.redirect_stdout(io.StringIO()):
                if closed:
                    runpy.run_path(str(HERE / "happy-diagnostic-driver.py"), init_globals={"machine": Machine()})
                else:
                    with self.assertRaises(AssertionError):
                        runpy.run_path(str(HERE / "happy-diagnostic-driver.py"), init_globals={"machine": Machine()})
            metadata = json.loads((output / "happy-diagnostic.json").read_text())
            self.assertTrue(metadata["export_before_assertions"])
            self.assertFalse(metadata["historical_results_reclassified"])
            command = shlex.split((output / "happy-diagnostic-override.conf").read_text().split("ExecStart=")[-1])
            self.assertEqual(command[command.index("--scenario") + 1], "happy")
            self.assertEqual(command[command.index("--fixture") + 1],
                             "/nix/store/v2klvb2yh23yw3r3gmn8q02spznhy2n9-teeport-socket-fixture-tests-0.1.0/bin/teeport-socket-fixture-tests")
            self.assertEqual(metadata["lifecycle"]["sdk_closed"], closed)

    def test_complete_metadata_requires_original_six_oracles_and_closed_sdk(self):
        self.exercise()

    def test_zero_process_exit_does_not_waive_incomplete_sdk_shutdown(self):
        self.exercise(closed=False)


if __name__ == "__main__":
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(HappyDiagnostic).run(result)
    print(json.dumps({"tests": result.testsRun, "status": "pass" if result.wasSuccessful() else "fail",
                      "failed_methods": [test.id().split(".")[-1] for test, _ in result.errors + result.failures]}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
