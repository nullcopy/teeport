"""Mocked lifecycle diagnostics; no namespaces, SDK, fixture, or network is started."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("daemon_inside", HERE / "inside.py")
inside = importlib.util.module_from_spec(spec)
spec.loader.exec_module(inside)


class Lifecycle(unittest.TestCase):
    def exercise(self, sdk_error=None):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Mock(returncode=0)
            fixture.poll.return_value = 0
            # The readiness loop observes a live fixture; cleanup observes its exit.
            fixture.poll.side_effect = [None, 0]
            fixture.communicate.return_value = (b"synthetic fixture counters", b"")
            response = Mock(status=200)
            response.__enter__ = Mock(return_value=response)
            response.__exit__ = Mock(return_value=False)
            environment = {
                "OPENCODE_HOST_OUTPUT": directory, "TEEPORT_TEST_FIXTURE_EXECUTABLE": "synthetic",
                "TEEPORT_TEST_SCENARIO": "happy", "OPENCODE_TEST_BUN": "synthetic-bun",
            }
            sdk = Mock(returncode=0, stdout=b"", stderr=b"")
            with patch.dict(os.environ, environment), patch.object(inside.subprocess, "Popen", return_value=fixture), \
                    patch.object(inside.subprocess, "run", return_value=sdk, side_effect=sdk_error) as run, \
                    patch.object(inside.urllib.request, "urlopen", return_value=response):
                try:
                    inside.main()
                except subprocess.TimeoutExpired:
                    pass
            self.assertEqual(run.call_args.kwargs["timeout"], 160)
            fixture.terminate.assert_not_called()
            fixture.kill.assert_not_called()
            return json.loads((Path(directory) / "execution.json").read_text())

    def test_sdk_timeout_is_still_failure_and_uncollected_fixture_output_is_unknown(self):
        result = self.exercise(subprocess.TimeoutExpired("synthetic", 160, output=b"", stderr=b""))
        self.assertEqual(result["classification"], "sdk-process-timeout")
        self.assertEqual(result["status"], "failed")
        self.assertIsNone(result["sdk_exit"])
        self.assertEqual(result["fixture_exit"], 0)
        self.assertFalse(result["fixture_output_collected"])
        self.assertIsNone(result["fixture_stdout_bytes"])
        self.assertIsNone(result["fixture_stderr_bytes"])

    def test_normal_exit_collects_exact_fixed_byte_counts(self):
        result = self.exercise()
        self.assertEqual(result["status"], "pass")
        self.assertEqual(result["classification"], "completed")
        self.assertEqual((result["sdk_exit"], result["fixture_exit"]), (0, 0))
        self.assertTrue(result["fixture_output_collected"])
        self.assertEqual(result["fixture_stdout_bytes"], len(b"synthetic fixture counters"))
        self.assertEqual(result["fixture_stderr_bytes"], 0)


if __name__ == "__main__":
    result = unittest.TestResult()
    unittest.defaultTestLoader.loadTestsFromTestCase(Lifecycle).run(result)
    print(json.dumps({"tests": result.testsRun, "status": "pass" if result.wasSuccessful() else "fail",
                      "failed_methods": [test.id().split(".")[-1] for test, _ in result.errors + result.failures]}))
    raise SystemExit(0 if result.wasSuccessful() else 1)
