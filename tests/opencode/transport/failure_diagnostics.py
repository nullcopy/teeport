"""Bounded, content-free diagnostics for an unsuccessful synthetic SDK run."""
import json
import os
import re
import stat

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
    return {"sdk_failure": classify_stdout(output),
            "partial_capture": partial_capture(directory, not_before_ns)}
