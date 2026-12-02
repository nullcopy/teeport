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
from title_regression import RUNNER_TIMEOUT_SECONDS, select_reports

CANARY = "PRIVATE_RUNNER_CANARY"


class FlushedOutput(io.StringIO):
    def __init__(self):
        super().__init__()
        self.flushed_lines = []

    def flush(self):
        self.flushed_lines = self.getvalue().splitlines()


class Runner(unittest.TestCase):
    def invoke(self, child):
        output = FlushedOutput()
        errors = io.StringIO()
        with tempfile.TemporaryDirectory() as temporary:
            argv = ["run.py", "--source", temporary, "--bun", str(Path(temporary) / "bun"),
                    "--tools-path", temporary, "--output", str(Path(temporary) / "capture")]
            with patch.object(sys, "argv", argv), patch.object(run.subprocess, "run", side_effect=child) as execute, \
                    contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
                try:
                    run.main()
                except SystemExit as stopped:
                    code = stopped.code
                else:
                    code = 0
            self.assertNotIn(CANARY, output.getvalue())
            self.assertEqual(errors.getvalue(), "")
            self.assertEqual(output.flushed_lines, output.getvalue().splitlines())
            return code, [json.loads(line) for line in output.flushed_lines], execute

    def test_sdk_timeout_has_flushed_boundaries_and_fixed_124(self):
        def timeout(command, **kwargs):
            if "--verify-tree" in command:
                self.assertEqual(kwargs["timeout"], 120)
                return subprocess.CompletedProcess(command, 0, CANARY.encode(), CANARY.encode())
            self.assertEqual(kwargs["timeout"], 180)
            self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]), {"phase": "sdk", "event": "start"})
            raise subprocess.TimeoutExpired(CANARY, 180, output=CANARY.encode(), stderr=CANARY.encode())

        code, reports, execute = self.invoke(child=timeout)
        self.assertEqual(code, 124)
        self.assertEqual(execute.call_count, 2)
        self.assertEqual(reports[-1], {"exit_code": 124, "error_code": "sdk_timeout"})
        ends = [r for r in reports if r.get("event") == "end"]
        self.assertEqual([(r["phase"], r["status"]) for r in ends],
                         [("source-verification", "success"), ("sdk", "timeout")])
        self.assertTrue(all(type(r["elapsed_ms"]) is int and r["elapsed_ms"] >= 0 for r in ends))
        self.assertFalse(any(r.get("phase") == "oracle" for r in reports))
        self.assertEqual(reports[-2]["sdk_failure"], {"classification": "unclassified"})

    def test_sdk_failure_reports_only_allowlisted_marker_and_partial_counts(self):
        def child(command, **kwargs):
            if "--verify-tree" in command:
                return subprocess.CompletedProcess(command, 0, b"", b"")
            output = Path(kwargs["env"]["OPENCODE_HOST_OUTPUT"])
            (output / "summary.json").write_text(json.dumps({
                "phase": "cancel", "requests": 1, "deniedOrigins": 3, "deniedSensitiveRequests": 0,
                "deniedDestinations": [CANARY],
            }))
            (output / "requests.json").write_text(json.dumps([
                {"phase": "cancel", "body_utf8": CANARY, "headers": {"authorization": CANARY}},
            ]))
            (output / "sdk-diagnostics.json").write_text(json.dumps({
                "version": 1, "truncated": False,
                "failure": {"ensure_code": "not-harness-ensure", "error_kind": "TimeoutError"},
                "checkpoints": [{"checkpoint": "wait", "phase": "cancel", "state": "failed",
                                 "start_ms": 1, "elapsed_ms": 3000}],
                "requests": [{"model_enum": "fixture-main", "phase": "cancel", "toolresult_count": 0,
                              "request_start_ms": 1, "response_status": "pending", "response_elapsed_ms": None}],
                "model_counts": {"fixture-main": 1}, "tool_state": {"status": "unavailable"},
            }))
            return subprocess.CompletedProcess(command, 1, b"TEEPORT_TEST:sdk-failed:cancel:TimeoutError\n",
                                               CANARY.encode())

        code, reports, execute = self.invoke(child=child)
        self.assertEqual(code, 1)
        self.assertEqual(execute.call_count, 2)
        self.assertEqual(reports[-1]["sdk_failure"], {
            "classification": "recognized", "code": "sdk-failed", "phase": "cancel", "error_kind": "TimeoutError",
        })
        self.assertEqual(reports[-1]["partial_capture"]["requests"],
                         {"status": "ok", "request_count": 1, "phase_counts": {"cancel": 1}})
        self.assertEqual(reports[-1]["sdk_diagnostics"]["status"], "ok")
        self.assertEqual(reports[-1]["sdk_diagnostics"]["requests"][0]["response_status"], "pending")
        self.assertFalse(any(r.get("phase") == "oracle" for r in reports))

    def test_source_failure_stays_private_and_never_starts_sdk(self):
        code, reports, execute = self.invoke(child=[
            subprocess.CompletedProcess([], 1, CANARY.encode(), CANARY.encode()),
        ])
        self.assertEqual(code, 1)
        self.assertEqual(execute.call_count, 1)
        self.assertIn("--verify-tree", execute.call_args.args[0])
        self.assertEqual(reports[0], {"phase": "source-verification", "event": "start"})
        self.assertEqual(reports[1]["status"], "failed")
        self.assertFalse(any(r.get("phase") == "sdk" for r in reports))

    def test_source_timeout_is_private_124_and_never_starts_sdk(self):
        def timeout(command, **kwargs):
            self.assertIn("--verify-tree", command)
            self.assertEqual(kwargs["timeout"], 120)
            self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]),
                             {"phase": "source-verification", "event": "start"})
            raise subprocess.TimeoutExpired(CANARY, 120, output=CANARY.encode(), stderr=CANARY.encode())

        code, reports, execute = self.invoke(child=timeout)
        self.assertEqual(code, 124)
        self.assertEqual(execute.call_count, 1)
        self.assertEqual(reports[-1], {"exit_code": 124, "error_code": "source_verification_timeout"})
        self.assertFalse(any(r.get("phase") == "sdk" for r in reports))

    def test_successful_verification_is_required_before_sdk_and_oracle(self):
        stages = []

        def child(command, **kwargs):
            if "--verify-tree" in command:
                self.assertEqual(command[:2], [sys.executable, "-I"])
                self.assertEqual(Path(command[2]), run.HERE / "source.py")
                stage, timeout = "source-verification", 120
            elif command[0] == "unshare":
                self.assertEqual(stages, ["source-verification"])
                stage, timeout = "sdk", 180
            else:
                self.assertEqual(stages, ["source-verification", "sdk"])
                stage, timeout = "oracle", 10
            self.assertEqual(kwargs["timeout"], timeout)
            self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]), {"phase": stage, "event": "start"})
            stages.append(stage)
            output = json.dumps({"oracle_tests": 21, "failed_methods": [],
                                 "phase_counts": {}, "elapsed_ms": {}}).encode() if stage == "oracle" else b""
            return subprocess.CompletedProcess(command, 0, output, b"")

        code, reports, execute = self.invoke(child=child)
        self.assertEqual(code, 0)
        self.assertEqual(execute.call_count, 3)
        self.assertEqual(stages, ["source-verification", "sdk", "oracle"])
        process, oracle, summary = select_reports(b"\n".join(json.dumps(report).encode() for report in reports))
        self.assertEqual((process["exit_code"], oracle["oracle_exit_code"], summary["oracle_tests"]), (0, 0, 21))

    def test_oracle_timeout_is_private_124_not_a_successful_check(self):
        def child(command, **kwargs):
            if "--summary-only" in command:
                self.assertEqual(kwargs["timeout"], 10)
                raise subprocess.TimeoutExpired(CANARY, 10, output=CANARY.encode(), stderr=CANARY.encode())
            return subprocess.CompletedProcess(command, 0, b"", b"")

        code, reports, execute = self.invoke(child=child)
        self.assertEqual(code, 124)
        self.assertEqual(execute.call_count, 3)
        self.assertEqual(reports[-1], {"oracle_exit_code": 124, "error_code": "oracle_timeout"})
        self.assertEqual(reports[-2]["status"], "timeout")
        self.assertFalse(any(r.get("oracle_exit_code") == 0 or "oracle_tests" in r for r in reports))

    def test_stage_and_aggregate_bounds_are_fixed(self):
        self.assertEqual((run.SOURCE_VERIFICATION_TIMEOUT_SECONDS, run.SDK_TIMEOUT_SECONDS,
                          run.ORACLE_TIMEOUT_SECONDS, RUNNER_TIMEOUT_SECONDS), (120, 180, 10, 320))
        self.assertEqual(RUNNER_TIMEOUT_SECONDS, sum((
            run.SOURCE_VERIFICATION_TIMEOUT_SECONDS, run.SDK_TIMEOUT_SECONDS, run.ORACLE_TIMEOUT_SECONDS, 10,
        )))

    def test_unknown_phase_is_rejected_without_echo(self):
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            with self.assertRaises(ValueError):
                run.stage_event(CANARY, "start")
        self.assertEqual(output.getvalue(), "")

    def test_untrusted_oracle_report_stays_private(self):
        children = [
            subprocess.CompletedProcess([], 0, b"", b""),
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
        def child(command, **kwargs):
            if "--verify-tree" in command:
                self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]),
                                 {"phase": "source-verification", "event": "start"})
                return subprocess.CompletedProcess(command, 0, b"", b"")
            phase = "sdk" if command[0] == "unshare" else "oracle"
            self.assertEqual(json.loads(sys.stdout.flushed_lines[-1]), {"phase": phase, "event": "start"})
            output = b"" if phase == "sdk" else json.dumps({
                "oracle_tests": 21, "failed_methods": ["test_complete_case_inventory"],
                "phase_counts": {}, "elapsed_ms": {},
            }).encode()
            return subprocess.CompletedProcess([], 0 if phase == "sdk" else 1, output, b"")

        code, _reports, execute = self.invoke(child=child)
        self.assertEqual(code, "transport oracle failed")
        self.assertEqual(execute.call_count, 3)


if __name__ == "__main__":
    unittest.main()
