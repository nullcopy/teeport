"""Bounded, content-free diagnostics for an unsuccessful synthetic SDK run."""
import json
import os
import re
import stat
from pathlib import Path
from collections import Counter

from test_transport import PHASES

SDK_PHASES = PHASES | {
    "startup", "catalog", "credentials", "profile-isolation", "auto-profile",
    "direct-choices", "retry-policy",
}
ERROR_KINDS = frozenset({
    "Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "URIError",
    "EvalError", "AggregateError", "AbortError", "TimeoutError", "ClientError", "unknown",
})
FAILURE_CODES = frozenset({"dependency-missing", "sdk-failed"})
FAILURE_RECORD = re.compile(
    rb"TEEPORT_TEST:(" + b"|".join(code.encode() for code in sorted(FAILURE_CODES)) + rb"):("
    + b"|".join(phase.encode() for phase in sorted(SDK_PHASES)) + rb"):("
    + b"|".join(kind.encode() for kind in sorted(ERROR_KINDS)) + rb")\n?"
)
SUMMARY_BYTES = 16384
REQUEST_BYTES = 4 * 1024 * 1024
REQUEST_ENTRIES = 128
METADATA_BYTES = 262144
VOCABULARY = json.loads((Path(__file__).with_name("diagnostic-vocabulary.json")).read_text())


def validate_metadata(value):
    """Reject non-enum strings and unknown fields before anything reaches logs."""
    def require(condition):
        if not condition:
            raise ValueError("invalid-sdk-metadata")

    def integer(number, maximum=128):
        return type(number) is int and 0 <= number <= maximum

    require(isinstance(value, dict) and set(value) == {
        "version", "truncated", "failure", "checkpoints", "requests", "model_counts", "tool_state",
    })
    require(type(value["version"]) is int and value["version"] == 1 and type(value["truncated"]) is bool)
    failure = value["failure"]
    require(isinstance(failure, dict) and set(failure) == {"ensure_code", "error_kind"})
    require(failure["ensure_code"] in [*VOCABULARY["ensure_codes"], "not-harness-ensure"])
    require(failure["error_kind"] in VOCABULARY["error_kinds"])
    checkpoints, requests = value["checkpoints"], value["requests"]
    require(isinstance(checkpoints, list) and len(checkpoints) <= 512)
    require(isinstance(requests, list) and len(requests) <= REQUEST_ENTRIES)
    for checkpoint in checkpoints:
        require(isinstance(checkpoint, dict) and set(checkpoint) == {
            "checkpoint", "phase", "state", "start_ms", "elapsed_ms",
        })
        require(checkpoint["checkpoint"] in VOCABULARY["checkpoints"])
        require(checkpoint["phase"] in [*VOCABULARY["phases"], "unknown_phase"])
        require(checkpoint["state"] in ("running", "completed", "failed"))
        require(integer(checkpoint["start_ms"], 180000))
        require(checkpoint["elapsed_ms"] is None if checkpoint["state"] == "running"
                else integer(checkpoint["elapsed_ms"], 180000))
    for request in requests:
        require(isinstance(request, dict) and set(request) == {
            "model_enum", "phase", "toolresult_count", "request_start_ms", "response_status", "response_elapsed_ms",
        })
        require(request["model_enum"] in [*VOCABULARY["models"], "unknown_model"])
        require(request["phase"] in [*VOCABULARY["phases"], "unknown_phase"])
        require(request["toolresult_count"] is None or integer(request["toolresult_count"]))
        require(integer(request["request_start_ms"], 180000))
        status = request["response_status"]
        require(status == "pending" or (type(status) is int and status in VOCABULARY["response_statuses"]))
        require(request["response_elapsed_ms"] is None if status == "pending"
                else integer(request["response_elapsed_ms"], 180000))
    model_counts = value["model_counts"]
    require(isinstance(model_counts, dict) and all(
        model in [*VOCABULARY["models"], "unknown_model"] and integer(count) for model, count in model_counts.items()
    ))
    require(model_counts == dict(Counter(request["model_enum"] for request in requests)))
    tools = value["tool_state"]
    require(isinstance(tools, dict))
    if tools.get("status") == "ok":
        require(set(tools) == {"status", "counts", "denied_fixture_reads"})
        require(isinstance(tools["counts"], dict) and set(tools["counts"]) ==
                {"completed", "error", "running", "streaming", "unknown_state"})
        require(isinstance(tools["denied_fixture_reads"], dict) and set(tools["denied_fixture_reads"]) ==
                {"fixture-1", "fixture-2", "fixture-3"})
        require(all(integer(count) for count in [*tools["counts"].values(), *tools["denied_fixture_reads"].values()]))
        require(sum(tools["counts"].values()) <= 128)
        require(sum(tools["denied_fixture_reads"].values()) <= tools["counts"]["error"])
    else:
        require(set(tools) == {"status"} and tools.get("status") in
                ("not_attempted", "timeout", "unavailable", "entry_limit", "budget_exhausted"))
    return value


def classify_stdout(output):
    # Reject the whole record on extra lines, arbitrary names or non-ASCII data.
    match = FAILURE_RECORD.fullmatch(output) if isinstance(output, bytes) and len(output) <= 256 else None
    if match is None:
        return {"classification": "unclassified"}
    code, phase, kind = (part.decode("ascii") for part in match.groups())
    return {"classification": "recognized", "code": code, "phase": phase, "error_kind": kind}


def read_capture(path, maximum, not_before_ns):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(descriptor, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode):
                return "not_regular", None
            if not_before_ns is not None and info.st_mtime_ns < not_before_ns:
                return "stale", None
            if info.st_size > maximum:
                return "oversized", None
            data = stream.read(maximum + 1)
            if len(data) > maximum:
                return "oversized", None
    except FileNotFoundError:
        return "missing", None
    except OSError:
        return "unreadable", None
    try:
        return "ok", json.loads(data)
    except (ValueError, UnicodeError, RecursionError):
        return "malformed", None


def partial_capture(directory, not_before_ns=None):
    summary_status, summary = read_capture(directory / "summary.json", SUMMARY_BYTES, not_before_ns)
    summary_report = {"status": summary_status}
    if summary_status == "ok":
        fields = ("requests", "deniedOrigins", "deniedSensitiveRequests")
        if not isinstance(summary, dict) or any(
            type(summary.get(key)) is not int or not 0 <= summary[key] <= REQUEST_ENTRIES for key in fields
        ):
            summary_report = {"status": "malformed"}
        else:
            phase = summary.get("phase")
            summary_report.update(
                phase=phase if isinstance(phase, str) and phase in SDK_PHASES else "unknown_phase",
                request_count=summary["requests"],
                denied_origin_count=summary["deniedOrigins"],
                denied_sensitive_request_count=summary["deniedSensitiveRequests"],
            )
    request_status, requests = read_capture(directory / "requests.json", REQUEST_BYTES, not_before_ns)
    request_report = {"status": request_status}
    if request_status == "ok":
        if not isinstance(requests, list):
            request_report = {"status": "malformed"}
        elif len(requests) > REQUEST_ENTRIES:
            request_report = {"status": "entry_limit"}
        elif any(not isinstance(entry, dict) for entry in requests):
            request_report = {"status": "malformed"}
        else:
            counts = {}
            for request in requests:
                phase = request.get("phase")
                phase = phase if isinstance(phase, str) and phase in SDK_PHASES else "unknown_phase"
                counts[phase] = counts.get(phase, 0) + 1
            request_report.update(request_count=len(requests), phase_counts=dict(sorted(counts.items())))
    return {"summary": summary_report, "requests": request_report}


def failure_report(output, directory, not_before_ns=None):
    status, metadata = read_capture(directory / "sdk-diagnostics.json", METADATA_BYTES, not_before_ns)
    diagnostic = {"status": status}
    if status == "ok":
        try:
            diagnostic.update(validate_metadata(metadata))
        except (ValueError, TypeError, KeyError):
            diagnostic = {"status": "malformed"}
    return {"sdk_failure": classify_stdout(output),
            "partial_capture": partial_capture(directory, not_before_ns), "sdk_diagnostics": diagnostic}
