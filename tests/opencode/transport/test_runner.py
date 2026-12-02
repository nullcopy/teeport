"""Mocked stage/report tests; never execute an SDK, namespace or network call."""
import contextlib
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import run
from title_regression import select_reports

CANARY = "PRIVATE_RUNNER_CANARY"


class FlushedOutput(io.StringIO):
    def __init__(self):
        super().__init__()
        self.flushed_lines = []

    def flush(self):
        self.flushed_lines = self.getvalue().splitlines()


class Runner(unittest.TestCase):
    def invoke(self, verify=None, child=None):
        output = FlushedOutput()
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary:
            argv = ["run.py", "--source", temporary, "--bun", str(Path(temporary) / "bun"),
                    "--tools-path", temporary, "--output", str(Path(temporary) / "capture")]
            with patch.object(sys, "argv", argv), patch.object(run.source, "verify", side_effect=verify), \
                    patch.object(run.subprocess, "run", side_effect=child) as execute, \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                with self.assertRaises(SystemExit) as stopped:
                    run.main()
            self.assertNotIn(CANARY, output.getvalue())
            self.assertEqual(errors.getvalue(), "")
            self.assertEqual(output.flushed_lines, output.getvalue().splitlines())
            return stopped.exception.code, [json.loads(line) for line in output.flushed_lines], execute

    def test_sdk_timeout_has_flushed_boundaries_and_fixed_124(self):
        def timeout(*args, **kwargs):
            self.assertEqual(kwargs["timeout"], 180)
            self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]), {"phase": "sdk", "event": "start"})
            raise subprocess.TimeoutExpired(CANARY, 180, output=CANARY.encode(), stderr=CANARY.encode())

        code, reports, execute = self.invoke(child=timeout)
        self.assertEqual(code, 124)
        self.assertEqual(execute.call_count, 1)
        self.assertEqual(reports[-1], {"exit_code": 124, "error_code": "sdk_timeout"})
        ends = [r for r in reports if r.get("event") == "end"]
        self.assertEqual([(r["phase"], r["status"]) for r in ends],
                         [("source-verification", "success"), ("sdk", "timeout")])
        self.assertTrue(all(type(r["elapsed_ms"]) is int and r["elapsed_ms"] >= 0 for r in ends))
        self.assertFalse(any(r.get("phase") == "oracle" for r in reports))

    def test_source_failure_stays_private_and_never_starts_sdk(self):
        code, reports, execute = self.invoke(verify=ValueError(CANARY))
        self.assertEqual(code, 1)
        execute.assert_not_called()
        self.assertEqual(reports[0], {"phase": "source-verification", "event": "start"})
        self.assertEqual(reports[1]["status"], "failed")

    def test_unknown_phase_is_rejected_without_echo(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(ValueError):
                run.stage_event(CANARY, "start")
        self.assertEqual(output.getvalue(), "")

    def test_untrusted_oracle_report_stays_private(self):
        children = [
            subprocess.CompletedProcess([], 0, CANARY.encode(), CANARY.encode()),
            subprocess.CompletedProcess([], 1, json.dumps({
                "oracle_tests": 21, "failed_methods": [CANARY],
                "phase_counts": {}, "elapsed_ms": {},
            }).encode(), CANARY.encode()),
        ]
        code, reports, _execute = self.invoke(child=children)
        self.assertEqual(code, 1)
        self.assertEqual(reports[-1], {"failed_methods": ["oracle_report_error"]})
        self.assertEqual(reports[-3]["phase"], "oracle")
        self.assertEqual(reports[-3]["event"], "end")

    def test_report_selection_ignores_stage_events_and_requires_uniqueness(self):
        reports = [{"phase": "sdk", "event": "start"}, {"oracle_tests": 21},
                   {"phase": "sdk", "event": "end", "elapsed_ms": 1},
                   {"oracle_exit_code": 0}, {"exit_code": 0}]
        wire = b"\n".join(json.dumps(report).encode() for report in reports)
        self.assertEqual(select_reports(wire), [{"exit_code": 0}, {"oracle_exit_code": 0}, {"oracle_tests": 21}])
        for extra in ({"exit_code": 0}, {"oracle_exit_code": 0}, {"oracle_tests": 21}):
            with self.assertRaises(ValueError):
                select_reports(wire + b"\n" + json.dumps(extra).encode())
        with self.assertRaises(ValueError):
            select_reports(json.dumps({"exit_code": 0, "oracle_exit_code": 0, "oracle_tests": 21}).encode())

    def test_source_and_oracle_start_are_flushed_before_work(self):
        def verify(*args):
            self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]),
                             {"phase": "source-verification", "event": "start"})

        def child(command, **kwargs):
            phase = "sdk" if command[0] == "unshare" else "oracle"
            self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]), {"phase": phase, "event": "start"})
            output = b"" if phase == "sdk" else json.dumps({
                "oracle_tests": 21, "failed_methods": ["test_complete_case_inventory"],
                "phase_counts": {}, "elapsed_ms": {},
            }).encode()
            return subprocess.CompletedProcess([], 0 if phase == "sdk" else 1, output, b"")

        code, _reports, execute = self.invoke(verify=verify, child=child)
        self.assertEqual(code, "transport oracle failed")
        self.assertEqual(execute.call_count, 2)


if __name__ == "__main__":
    unittest.main()
