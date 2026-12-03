"""Qualification of the maintained package, separate from historical proposal evidence."""
from oracle import FAULTS, require

PATHS = ("session", "buffered", "manual", "automatic", "background", "title", "summary", "stateless")


def validate_report(report):
    require(type(report) is dict and set(report) == {
        "schema", "candidate", "release_qualified", "completed", "title_barrier",
        "denied_destinations", "rows", "intentional", "credentials", "tool_continuation", "failure",
    }, "report-fields")
    require(report["schema"] == "teeport.opencode.packaged-reexecution.v1", "report-schema")
    require(report["candidate"] is True and report["release_qualified"] is False, "release-claim")
    require(report["completed"] is True and report["failure"] is None, "incomplete-run")
    require(report["title_barrier"] == "task-terminal", "title-barrier")
    require(type(report["denied_destinations"]) is int and 0 <= report["denied_destinations"] <= 128, "denied-count")
    expected = {(path, fault) for path in PATHS for fault in FAULTS}
    expected |= {
        ("session", "output-limit"), ("session", "context-overflow"),
        ("buffered-choice", "tool-choice-rejected"),
        *((path, "context-overflow") for path in ("manual", "automatic", "background")),
    }
    require(type(report["rows"]) is list and len(report["rows"]) == len(expected), "matrix-size")
    seen = set()
    for row in report["rows"]:
        require(type(row) is dict and set(row) == {"path", "fault", "dispatches", "failed"}, "row-fields")
        require(type(row["path"]) is str and type(row["fault"]) is str, "row-name")
        key = row["path"], row["fault"]
        require(key in expected and key not in seen, "matrix-coverage")
        seen.add(key)
        require(type(row["dispatches"]) is int and row["dispatches"] == 1, "dispatch-count")
        require(row["failed"] is True, "terminal-outcome")
    require(seen == expected, "matrix-coverage")
    require(type(report["intentional"]) is list and len(report["intentional"]) == 2, "intentional-size")
    for row in report["intentional"]:
        require(type(row) is dict and set(row) == {"dispatches", "identical_body"}, "intentional-fields")
        require(type(row["dispatches"]) is int and row["dispatches"] == 1, "intentional-dispatches")
        require(row["identical_body"] is True, "intentional-body")
    names = {"account-a", "account-b", "switch-a", "concurrent-a", "concurrent-b", "missing", "invalid"}
    require(type(report["credentials"]) is list and len(report["credentials"]) == len(names), "credential-size")
    seen = set()
    for row in report["credentials"]:
        require(type(row) is dict and set(row) == {"name", "dispatches", "matched", "failed"}, "credential-fields")
        require(type(row["name"]) is str and row["name"] in names and row["name"] not in seen, "credential-name")
        seen.add(row["name"])
        require(type(row["dispatches"]) is int and row["dispatches"] == 1, "credential-dispatches")
        require(row["matched"] is True, "credential-propagation")
        require(row["failed"] is (row["name"] in ("missing", "invalid")), "credential-outcome")
    continuation = report["tool_continuation"]
    require(type(continuation) is dict and set(continuation) == {
        "completed", "step_dispatches", "tool_results",
    }, "tool-continuation-fields")
    require(continuation["completed"] is True, "tool-continuation")
    require(type(continuation["tool_results"]) is int and continuation["tool_results"] == 3, "tool-results")
    require(type(continuation["step_dispatches"]) is list and len(continuation["step_dispatches"]) == 4
            and all(type(count) is int and count == 1 for count in continuation["step_dispatches"]), "tool-dispatches")
    return {"logical_fault_cases": len(expected), "fault_dispatches": len(expected),
            "intentional_new_operations": 2, "intentional_dispatches": 2, "credential_cases": len(names)}
