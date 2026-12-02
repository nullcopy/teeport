"""Closed metadata validation/privacy tests; no SDK, model or namespace calls."""
import copy
import json
import os
from pathlib import Path
import tempfile
import time
import unittest

from failure_diagnostics import (
    ERROR_KINDS, METADATA_BYTES, SDK_PHASES, VOCABULARY, failure_report, validate_metadata,
)

CANARY = "PRIVATE_CHECKPOINT_CANARY"


def sample():
    return {
        "version": 1, "truncated": False,
        "failure": {"ensure_code": "title-completion-deadline", "error_kind": "Error"},
        "checkpoints": [{"checkpoint": "title-barrier", "phase": "serial", "state": "failed",
                         "start_ms": 12, "elapsed_ms": 30000}],
        "requests": [{"model_enum": "fixture-main", "phase": "serial", "toolresult_count": 0,
                      "request_start_ms": 12, "response_status": "pending", "response_elapsed_ms": None}],
        "model_counts": {"fixture-main": 1},
        "tool_state": {"status": "ok", "counts": {
            "completed": 1, "error": 1, "running": 0, "streaming": 0, "unknown_state": 0,
        }, "denied_fixture_reads": {"fixture-1": 1, "fixture-2": 0, "fixture-3": 0}},
    }


class Metadata(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.path = self.directory / "sdk-diagnostics.json"

    def report(self, value):
        self.path.write_text(json.dumps(value))
        result = failure_report(b"", self.directory)
        self.assertNotIn(CANARY, json.dumps(result))
        return result["sdk_diagnostics"]

    def test_fixed_vocabulary_matches_existing_phase_and_error_allowlists(self):
        self.assertEqual(set(VOCABULARY["phases"]), SDK_PHASES)
        self.assertEqual(set(VOCABULARY["error_kinds"]), ERROR_KINDS)

    def test_known_checkpoint_ensure_counts_and_pending_response_are_reported(self):
        value = sample()
        self.assertEqual(validate_metadata(value), value)
        self.assertEqual(self.report(value), {"status": "ok", **value})
        value["requests"][0]["response_elapsed_ms"] = 5
        self.assertEqual(self.report(value), {"status": "malformed"})
        value["requests"][0].update(response_status=503, response_elapsed_ms=5)
        self.assertEqual(self.report(value)["requests"][0]["response_status"], 503)

    def test_unknown_checkpoint_ensure_phase_model_status_and_error_kind_are_redacted(self):
        for path in (
            ("failure", "ensure_code"), ("failure", "error_kind"),
            ("checkpoints", 0, "checkpoint"), ("checkpoints", 0, "phase"), ("checkpoints", 0, "state"),
            ("requests", 0, "model_enum"), ("requests", 0, "phase"), ("requests", 0, "response_status"),
            ("tool_state", "status"),
        ):
            value = sample()
            target = value
            for key in path[:-1]:
                target = target[key]
            target[path[-1]] = CANARY
            self.assertEqual(self.report(value), {"status": "malformed"})

    def test_bad_counts_times_and_status_codes_are_rejected(self):
        for bad in (-1, 129, True, CANARY):
            value = sample()
            value["requests"][0]["toolresult_count"] = bad
            self.assertEqual(self.report(value), {"status": "malformed"})
        for bad in (-1, 180001, True, CANARY):
            value = sample()
            value["checkpoints"][0]["elapsed_ms"] = bad
            self.assertEqual(self.report(value), {"status": "malformed"})
        for bad in (201, 500, 0, True, "200"):
            value = sample()
            value["requests"][0].update(response_status=bad, response_elapsed_ms=1)
            self.assertEqual(self.report(value), {"status": "malformed"})
        value = sample()
        value["model_counts"] = {"fixture-main": 2}
        self.assertEqual(self.report(value), {"status": "malformed"})
        for field, key in (("counts", "error"), ("denied_fixture_reads", "fixture-1")):
            for bad in (-1, 129, True, CANARY):
                value = sample()
                value["tool_state"][field][key] = bad
                self.assertEqual(self.report(value), {"status": "malformed"})

    def test_arbitrary_payload_fields_are_never_echoed(self):
        for location in ("top", "request", "checkpoint", "failure", "tool_state"):
            value = sample()
            target = {"top": value, "request": value["requests"][0],
                      "checkpoint": value["checkpoints"][0], "failure": value["failure"],
                      "tool_state": value["tool_state"]}[location]
            target["message"] = CANARY
            self.assertEqual(self.report(value), {"status": "malformed"})

    def test_collection_and_file_limits(self):
        for field, maximum in (("requests", 128), ("checkpoints", 512)):
            value = sample()
            value[field] = [copy.deepcopy(value[field][0]) for _ in range(maximum + 1)]
            self.assertEqual(self.report(value), {"status": "malformed"})
        with self.path.open("wb") as stream:
            stream.truncate(METADATA_BYTES + 1)
        self.assertEqual(failure_report(b"", self.directory)["sdk_diagnostics"], {"status": "oversized"})

    def test_sidecar_symlink_staleness_and_malformed_json_are_private(self):
        self.path.write_text(CANARY)
        self.assertEqual(failure_report(b"", self.directory)["sdk_diagnostics"], {"status": "malformed"})
        self.path.unlink()
        self.path.symlink_to("missing-private-file")
        self.assertEqual(failure_report(b"", self.directory)["sdk_diagnostics"], {"status": "unreadable"})
        self.path.unlink()
        self.path.write_text(json.dumps(sample()))
        os.utime(self.path, ns=(1, 1))
        self.assertEqual(failure_report(b"", self.directory, time.time_ns())["sdk_diagnostics"], {"status": "stale"})

    def test_unavailable_tool_state_is_not_zero_denials(self):
        value = sample()
        value["tool_state"] = {"status": "timeout"}
        self.assertEqual(self.report(value)["tool_state"], {"status": "timeout"})
        self.assertNotIn("denied_fixture_reads", self.report(value)["tool_state"])

    def test_absent_sidecar_is_missing_not_a_cause_classification(self):
        report = failure_report(b"", self.directory)
        self.assertEqual(report["sdk_diagnostics"], {"status": "missing"})
        self.assertEqual(report["sdk_failure"], {"classification": "unclassified"})


if __name__ == "__main__":
    unittest.main()
