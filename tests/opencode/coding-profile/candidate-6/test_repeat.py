"""Private driver state and cleanup regressions; starts no VM."""
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
import sys
import copy
import json
import errno
import hashlib
import re
from unittest.mock import Mock, patch

spec = importlib.util.spec_from_file_location("repeat", Path(__file__).with_name("repeat.py"))
repeat = importlib.util.module_from_spec(spec)
spec.loader.exec_module(repeat)

def process_state(pid):
    try:
        return (Path("/proc") / str(pid) / "stat").read_text().split(") ", 1)[1].split()[0]
    except OSError as error:
        if error.errno not in (errno.ENOENT, errno.ESRCH):
            raise
        return None


class Repetition(unittest.TestCase):
    def test_retained_five_run_ledger_and_failed_series_are_distinct(self):
        here = Path(__file__).parent
        ledger = json.loads((here / "series-3.json").read_text())
        self.assertEqual((ledger["status"], ledger["planned_attempts"], ledger["executed_attempts"]), ("pass", 5, 5))
        self.assertEqual(ledger["source_revision"], "302fe1f")
        self.assertTrue(ledger["fresh_disks"])
        self.assertFalse(ledger["cache_result_substitution"])
        self.assertFalse(ledger["actual_daemon_executed"])
        self.assertFalse(ledger["historical_unclassified_failure_cause_proven"])
        self.assertEqual(ledger["runner_sha256"], hashlib.sha256((here / "repeat.py").read_bytes()).hexdigest())
        self.assertEqual([r["attempt"] for r in ledger["attempts"]], list(range(1, 6)))
        for result in ledger["attempts"]:
            self.assertEqual((result["driver_exit"], result["driver_timed_out"]), (0, False))
            self.assertEqual((result["requests"], result["rounds"], result["oracles"]), (10, 6, 10))
            self.assertEqual((result["denied_origins"], result["denied_sensitive_requests"]), (0, 0))
            self.assertEqual(result["failed_oracles"], [])
            self.assertIsNone(result["setup"]["failure"])
            self.assertEqual(result["native_audit"], "pass")
            self.assertEqual(result["codec"], {"prepared": 10, "calls": 6, "texts": 4})
            for name, maximum in (("source_ms", 120000), ("sdk_ms", 180000), ("oracle_ms", 10000)):
                self.assertLess(result[name], maximum)
            for digest in result["capture_sha256"].values():
                self.assertRegex(digest, re.compile(r"^[0-9a-f]{64}$"))
        for name, count in (("series-1.json", 4), ("series-2.json", 2)):
            earlier = json.loads((here / name).read_text())
            self.assertEqual((earlier["status"], earlier["executed_attempts"]), ("failed", count))
            self.assertEqual(earlier["attempts"][-1]["driver_exit"], 1)

    def test_each_driver_has_distinct_staging_and_disk_root(self):
        with tempfile.TemporaryDirectory() as root:
            roots = [Path(root) / name for name in ("one", "two")]
            environments = []
            for directory in roots:
                directory.mkdir()
                environments.append(repeat.driver_environment(directory))
            self.assertNotEqual(environments[0]["XDG_RUNTIME_DIR"], environments[1]["XDG_RUNTIME_DIR"])
            for directory, environment in zip(roots, environments):
                self.assertEqual(environment["TMPDIR"], str(directory / "runtime"))
                self.assertEqual(environment["out"], str(directory))
                self.assertEqual((directory / "runtime").stat().st_mode & 0o777, 0o700)
                with self.assertRaises(FileExistsError):
                    repeat.driver_environment(directory)

    def test_driver_timeout_kills_entire_process_group_without_restarting(self):
        process = Mock(pid=123, returncode=-9)
        process.wait.side_effect = [subprocess.TimeoutExpired("synthetic", 600), -9]
        with tempfile.TemporaryDirectory() as root, \
                patch.object(repeat.subprocess, "Popen", return_value=process) as launch, \
                patch.object(repeat.os, "killpg") as kill:
            self.assertEqual(repeat.bounded_driver(Path("/synthetic-driver"), Path(root)), (-9, True))
            launch.assert_called_once()
            self.assertTrue(launch.call_args.kwargs["start_new_session"])
            self.assertEqual(process.wait.call_args_list[0].kwargs["timeout"], 600)
            kill.assert_called_once_with(123, repeat.signal.SIGKILL)

    def test_actual_timeout_stops_synthetic_driver_and_child(self):
        with tempfile.TemporaryDirectory() as root:
            directory = Path(root)
            driver = directory / "synthetic-driver"
            driver.write_text(f"""#!{sys.executable}
import os, pathlib, subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
pathlib.Path(sys.argv[-1], "pids").write_text(str(os.getpid()) + " " + str(child.pid))
time.sleep(30)
""")
            driver.chmod(0o700)
            code, timed_out = repeat.bounded_driver(driver, directory, timeout=0.5)
            self.assertTrue(timed_out)
            self.assertNotEqual(code, 0)
            for pid in (directory / "pids").read_text().split():
                # An orphan may await reaping; it must not remain running.
                self.assertIn(process_state(pid), (None, "Z"))

    def test_proc_disappearance_race_accepts_only_expected_absence(self):
        for code in (errno.ENOENT, errno.ESRCH):
            with patch.object(Path, "read_text", side_effect=OSError(code, "synthetic")):
                self.assertIsNone(process_state(123))
        with patch.object(Path, "read_text", side_effect=PermissionError(errno.EPERM, "synthetic")):
            with self.assertRaises(PermissionError):
                process_state(123)

    def test_driver_exit_racing_kill_is_reaped_and_still_recorded_as_timeout(self):
        process = Mock(pid=123, returncode=0)
        process.wait.side_effect = [subprocess.TimeoutExpired("synthetic", 600), 0]
        with tempfile.TemporaryDirectory() as root, \
                patch.object(repeat.subprocess, "Popen", return_value=process), \
                patch.object(repeat.os, "killpg", side_effect=ProcessLookupError):
            self.assertEqual(repeat.bounded_driver(Path("/synthetic-driver"), Path(root)), (0, True))
            self.assertEqual(process.wait.call_count, 2)

    def test_incomplete_capture_does_not_look_successful(self):
        with tempfile.TemporaryDirectory() as root:
            with self.assertRaises(FileNotFoundError):
                repeat.report(Path(root))
        with self.assertRaises(AssertionError):
            repeat.validate({"driver_timed_out": True, "driver_exit": -9, "status": "incomplete"})

    def test_timeout_record_is_written_before_assertion_and_attempt_is_retained(self):
        with tempfile.TemporaryDirectory() as root:
            output = Path(root) / "attempts"
            with patch.object(sys, "argv", ["repeat", "--driver", sys.executable, "--output", str(output)]), \
                    patch.object(repeat, "bounded_driver", return_value=(-9, True)) as launch, \
                    patch.object(repeat, "report", side_effect=FileNotFoundError):
                with self.assertRaises(AssertionError):
                    repeat.main()
            launch.assert_called_once()
            self.assertTrue((output / "1").is_dir())
            self.assertFalse((output / "2").exists())
            report = json.loads((output / "results.json").read_text())
            self.assertEqual(report["results"], [{
                "status": "incomplete", "attempt": 1, "driver_exit": -9, "driver_timed_out": True,
            }])

    def test_counts_oracles_codec_and_stage_completeness_fail_closed(self):
        good = {
            "driver_timed_out": False, "driver_exit": 0, "status": "completed",
            "requests": 10, "completed_tool_rounds": 6, "deniedSensitiveRequests": 0, "deniedOrigins": 0,
            "setup": {"checkpoint": "ready", "failure": None},
            "oracle": {"tests": 10, "failed_methods": []},
            "codec": {"status": "pass", "prepared": 10, "synthetic_calls": 6,
                      "synthetic_texts": 4, "isolated": True},
            "stages": [{"stage": stage, "exit_code": 0, "timed_out": False}
                       for stage in ("source-verification", "sdk", "oracle")],
        }
        repeat.validate(good)
        for key, value in [
            ("requests", 11), ("completed_tool_rounds", 5),
            ("oracle", {"tests": 9, "failed_methods": []}),
            ("oracle", {"tests": 10, "failed_methods": ["test_synthetic"]}),
            ("codec", None), ("stages", []), ("deniedSensitiveRequests", 1), ("deniedOrigins", 1),
        ]:
            bad = copy.deepcopy(good)
            bad[key] = value
            with self.assertRaises((AssertionError, TypeError)):
                repeat.validate(bad)


if __name__ == "__main__":
    unittest.main()
