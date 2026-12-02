"""Validate the fourth candidate's offline contract proof without starting tools."""
import hashlib
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def verify():
    root = HERE / "candidate-4"
    report = json.loads((root / "offline-evidence.json").read_text())
    assert report["status"] == "pass"
    assert report["mode"] == "offline_native_audit_and_synthetic_mutations"
    assert report["source_revision"] == "81e5d488bcc24575cf27c8fd5754b70f598ff27b"
    assert report["native_schema_validated_bodies"] == 14
    assert report["replay"] == [
        {"candidate": 1, "requests": 4, "accepted": 2, "excluded_tool_sets": 2},
        {"candidate": 2, "requests": 6, "accepted": 6, "excluded_tool_sets": 0},
        {"candidate": 3, "requests": 4, "accepted": 4, "excluded_tool_sets": 0},
    ]
    assert report["synthetic_static"] == {"posts": 10, "completed_tool_states": 6, "actual_execution": False}
    assert all(report[key] == 0 for key in ("sdk_sessions", "tool_executions", "http_sends"))
    assert report["rejected_mutations"] >= 30
    assert report["candidate3_native_body_mismatches"] == []
    assert report["native_function_keys"] == ["name", "description", "parameters", "strict"]
    assert report["native_strict"] is False
    for name, digest in report["input_sha256"].items():
        assert hashlib.sha256((root / name).read_bytes()).hexdigest() == digest
    profile = json.loads((root / "profile.json").read_text())
    assert profile["reuse_plan"] == "../candidate-3/plan.json"
    assert profile["reuse_configuration"] == "../candidate-3/config.ts"
    return report


if __name__ == "__main__":
    try:
        verify()
    except Exception:
        print('{"status":"contract_evidence_failed"}')
        raise SystemExit(1) from None
    print('{"status":"contract_evidence_pass"}')
