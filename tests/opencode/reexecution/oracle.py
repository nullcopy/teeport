"""Strict content-free oracle for the actual SDK fault matrix."""
import json
from pathlib import Path

PATHS = ("session", "buffered", "manual", "automatic", "background", "title")
FAULTS = ("header-timeout", "body-timeout", "disconnect", "incomplete-stream", "replay-failure")
HERE = Path(__file__).resolve().parent


def require(condition, code):
    if not condition:
        raise ValueError(code)


def validate_report(report, candidate):
    require(type(report) is dict and set(report) == {
        "schema", "candidate", "release_qualified", "completed", "title_observation_ms",
        "denied_destinations", "rows", "intentional", "failure",
    }, "report-fields")
    require(report["schema"] == "teeport.opencode.reexecution.v1", "report-schema")
    require(report["candidate"] is candidate, "candidate-mode")
    require(report["release_qualified"] is False, "release-claim")
    require(report["completed"] is True and report["failure"] is None, "incomplete-run")
    require(type(report["title_observation_ms"]) is int and report["title_observation_ms"] == 5000, "title-window")
    require(type(report["denied_destinations"]) is int and 0 <= report["denied_destinations"] <= 128, "denied-count")
    require(type(report["rows"]) is list and len(report["rows"]) == len(PATHS) * len(FAULTS), "matrix-size")
    expected = {(path, fault) for path in PATHS for fault in FAULTS}
    seen = set()
    count = 1 if candidate else 2
    for row in report["rows"]:
        require(type(row) is dict and set(row) == {"path", "fault", "dispatches", "failed"}, "row-fields")
        require(type(row["path"]) is str and type(row["fault"]) is str, "row-name")
        key = row["path"], row["fault"]
        require(key in expected and key not in seen, "matrix-coverage")
        seen.add(key)
        require(type(row["dispatches"]) is int and row["dispatches"] == count, "dispatch-count")
        require(row["failed"] is (candidate or row["path"] != "title"), "terminal-outcome")
    require(seen == expected, "matrix-coverage")
    require(type(report["intentional"]) is list and len(report["intentional"]) == 2, "intentional-size")
    for row in report["intentional"]:
        require(type(row) is dict and set(row) == {"dispatches", "identical_body"}, "intentional-fields")
        require(type(row["dispatches"]) is int and row["dispatches"] == count, "intentional-dispatches")
        require(row["identical_body"] is True, "intentional-body")
    return {"logical_fault_cases": len(seen), "fault_dispatches": count * len(seen),
            "intentional_new_operations": 2, "intentional_dispatches": 2 * count}


def load_and_validate(path, candidate):
    return validate_report(json.loads(Path(path).read_text()), candidate)
