"""Content-free reporting tests; no SDK or network execution."""
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent


class Summary(unittest.TestCase):
    def report(self, capture):
        result = subprocess.run(
            [sys.executable, str(HERE / "test_transport.py"),
             "--capture-dir", str(capture), "--summary-only"],
            capture_output=True, check=False,
        )
        self.assertEqual(result.stderr, b"")
        self.assertNotIn(b"PRIVATE_REPORT_CANARY", result.stdout)
        return result.returncode, json.loads(result.stdout)

    def test_passing_fixtures(self):
        code, report = self.report(HERE / "fixtures")
        self.assertEqual(code, 0)
        self.assertEqual(report["oracle_tests"], 21)
        self.assertEqual(report["failed_methods"], [])
        self.assertEqual(sum(report["phase_counts"].values()), 47)

    def test_failed_assertions_and_unknown_phase_stay_private(self):
        with tempfile.TemporaryDirectory() as temporary:
            capture = Path(temporary)
            for source in (HERE / "fixtures").glob("*.json"):
                shutil.copyfile(source, capture / source.name)
            requests = json.loads((capture / "requests.json").read_text())
            requests[0]["phase"] = "PRIVATE_REPORT_CANARY"
            requests[0]["body"]["model"] = "PRIVATE_REPORT_CANARY"
            (capture / "requests.json").write_text(json.dumps(requests))
            messages = json.loads((capture / "messages.json").read_text())
            messages["header-timeout-elapsed-ms"] = "PRIVATE_REPORT_CANARY"
            (capture / "messages.json").write_text(json.dumps(messages))
            code, report = self.report(capture)
            self.assertEqual(code, 1)
            self.assertIn("test_complete_case_inventory", report["failed_methods"])
            self.assertEqual(report["phase_counts"]["unknown_phase"], 1)
            self.assertNotIn("header-timeout-elapsed-ms", report["elapsed_ms"])

    def test_incomplete_capture_has_safe_setup_error(self):
        with tempfile.TemporaryDirectory() as temporary:
            (Path(temporary) / "requests.json").write_text("PRIVATE_REPORT_CANARY")
            code, report = self.report(temporary)
            self.assertEqual(code, 1)
            self.assertEqual(report["failed_methods"], ["oracle_setup_error"])


if __name__ == "__main__":
    unittest.main()
