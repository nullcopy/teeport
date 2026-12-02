"""Synthetic privacy tests for failed-SDK diagnostics; no SDK execution."""
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from failure_diagnostics import (
    ERROR_KINDS, FAILURE_CODES, REQUEST_BYTES, REQUEST_ENTRIES, SDK_PHASES,
    SUMMARY_BYTES, classify_stdout, failure_report, partial_capture,
)

CANARY = "PRIVATE_FAILURE_CANARY"


class FailureDiagnostics(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)

    def safe(self, report):
        self.assertNotIn(CANARY, json.dumps(report))
        return report

    def write(self, name, value):
        (self.directory / name).write_text(json.dumps(value))

    def test_closed_grammar_accepts_only_known_components(self):
        for phase in SDK_PHASES:
            for kind in ERROR_KINDS:
                for code in FAILURE_CODES:
                    report = classify_stdout(f"TEEPORT_TEST:{code}:{phase}:{kind}\n".encode())
                    self.assertEqual(report, {"classification": "recognized", "code": code,
                                              "phase": phase, "error_kind": kind})

    def test_arbitrary_names_phases_codes_and_extra_output_are_not_echoed(self):
        for output in (
            f"TEEPORT_TEST:sdk-failed:serial:{CANARY}\n",
            f"TEEPORT_TEST:sdk-failed:{CANARY}:Error\n",
            f"TEEPORT_TEST:{CANARY}:serial:Error\n",
            f"TEEPORT_TEST:sdk-failed:serial:Error\n{CANARY}\n",
            f"{CANARY}\nTEEPORT_TEST:sdk-failed:serial:Error\n",
            "TEEPORT_TEST:sdk-failed:serial:Error\n\n", CANARY,
        ):
            self.assertEqual(self.safe(classify_stdout(output.encode())), {"classification": "unclassified"})
        for output in (None, b"\xff", b"x" * 257):
            self.assertEqual(classify_stdout(output), {"classification": "unclassified"})

    def test_partial_capture_reports_only_fixed_metadata_and_counts(self):
        self.write("summary.json", {"phase": "auto-profile", "requests": 2, "deniedOrigins": 3,
                                   "deniedSensitiveRequests": 0, "deniedDestinations": [CANARY]})
        self.write("requests.json", [{"phase": "serial", "headers": {"authorization": CANARY},
                                     "body": {"messages": [CANARY]}}, {"phase": "serial", "body_utf8": CANARY}])
        report = self.safe(failure_report(b"TEEPORT_TEST:sdk-failed:auto-profile:Error\n", self.directory))
        self.assertEqual(report["partial_capture"]["requests"],
                         {"status": "ok", "request_count": 2, "phase_counts": {"serial": 2}})
        self.assertEqual(report["partial_capture"]["summary"], {
            "status": "ok", "phase": "auto-profile", "request_count": 2,
            "denied_origin_count": 3, "denied_sensitive_request_count": 0,
        })

    def test_unknown_capture_phases_are_aggregated_not_printed(self):
        self.write("summary.json", {"phase": CANARY, "requests": 2, "deniedOrigins": 0, "deniedSensitiveRequests": 0})
        self.write("requests.json", [{"phase": CANARY}, {"phase": [CANARY]}])
        report = self.safe(partial_capture(self.directory))
        self.assertEqual(report["summary"]["phase"], "unknown_phase")
        self.assertEqual(report["requests"]["phase_counts"], {"unknown_phase": 2})

    def test_missing_and_malformed_captures_have_fixed_status(self):
        report = partial_capture(self.directory)
        self.assertEqual(report, {"summary": {"status": "missing"}, "requests": {"status": "missing"}})
        for name in ("summary.json", "requests.json"):
            (self.directory / name).write_text(CANARY)
        report = self.safe(partial_capture(self.directory))
        self.assertEqual(report, {"summary": {"status": "malformed"}, "requests": {"status": "malformed"}})

    def test_file_and_entry_limits_are_enforced(self):
        for name, bound in (("summary.json", SUMMARY_BYTES), ("requests.json", REQUEST_BYTES)):
            with (self.directory / name).open("wb") as stream:
                stream.truncate(bound + 1)
        report = partial_capture(self.directory)
        self.assertEqual(report, {"summary": {"status": "oversized"}, "requests": {"status": "oversized"}})
        self.write("requests.json", [{"phase": "serial"}] * (REQUEST_ENTRIES + 1))
        self.assertEqual(partial_capture(self.directory)["requests"], {"status": "entry_limit"})

    def test_malformed_metadata_and_entries_do_not_escape(self):
        for value in ({"requests": CANARY}, [CANARY]):
            self.write("summary.json", value)
            self.write("requests.json", [CANARY])
            report = self.safe(partial_capture(self.directory))
            self.assertEqual(report["summary"], {"status": "malformed"})
            self.assertEqual(report["requests"], {"status": "malformed"})

    def test_stale_files_are_not_attributed_to_current_run(self):
        self.write("requests.json", [{"phase": CANARY}])
        os.utime(self.directory / "requests.json", ns=(1, 1))
        self.assertEqual(partial_capture(self.directory, time.time_ns())["requests"], {"status": "stale"})

    def test_symlinks_and_nonregular_files_are_not_read(self):
        (self.directory / "private").write_text(CANARY)
        (self.directory / "summary.json").symlink_to("private")
        os.mkfifo(self.directory / "requests.json")
        report = self.safe(partial_capture(self.directory))
        self.assertEqual(report, {"summary": {"status": "unreadable"}, "requests": {"status": "not_regular"}})


if __name__ == "__main__":
    unittest.main()
