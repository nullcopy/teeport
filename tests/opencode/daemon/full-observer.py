"""Read-only host capture observer for the pinned integrated 133d6758 full check."""
import hashlib
import json
import os
from pathlib import Path

_host_output = Path(os.environ["TEEPORT_FULL_OUTPUT"])
_script = Path("/nix/store/p71bi80izllxdrylhh1cw3x935g4n8wj-test-script")
_copy = machine.copy_from_machine


def _read_fixed(path):
    if not path.exists():
        return None
    raw = path.read_bytes()
    if len(raw) > 65536:
        return {"classification": "metadata-size-limit"}
    return json.loads(raw)


def _copy_and_export(source, target_dir=""):
    _copy(source, target_dir)
    if source != "/var/lib/teeport-opencode-daemon/capture":
        return
    root = _host_output / target_dir / "capture"
    snapshot = {
        "qualification": "full-integrated-named-driver-133d6758-not-cached-check-output",
        "source_revision": "133d67582bace93f4dcc5551ff20d7baf37f17e7",
        "export_before_original_assertions": True,
        "original_test_script": str(_script),
        "original_test_script_sha256": hashlib.sha256(_script.read_bytes()).hexdigest(),
        "results": _read_fixed(root / "results.json"),
        "scenarios": [],
    }
    for scenario in ("happy", "plaintext", "malformed-cipher", "invalid-protected"):
        capture = root / scenario
        record = {
            "scenario": scenario,
            "execution": _read_fixed(capture / "execution.json"),
            "fixture": _read_fixed(capture / "fixture.json"),
            "lifecycle": _read_fixed(capture / "lifecycle.json"),
            "capture_sha256": {
                path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                for path in sorted(capture.glob("*.json"))
            },
        }
        if scenario == "happy":
            summary = _read_fixed(capture / "summary.json")
            record["client"] = None if summary is None else {
                key: summary.get(key) for key in
                ("status", "phase", "requests", "deniedOrigins", "deniedSensitiveRequests",
                 "setup", "completion_source", "sdk_fixture_server")
            }
        else:
            record["client"] = _read_fixed(capture / "denial.json")
        snapshot["scenarios"].append(record)
    properties = machine.succeed(
        "systemctl show opencode-daemon.service -p MainPID -p Result -p ExecMainCode "
        "-p ExecMainStatus -p ActiveState -p SubState"
    )
    snapshot["service"] = dict(line.split("=", 1) for line in properties.splitlines() if "=" in line)
    kernel = machine.succeed("journalctl -k -b --no-pager -o cat", timeout=10)
    snapshot["kernel_oom_observed"] = any(
        token in kernel.lower() for token in ("out of memory:", "oom-kill:", "killed process")
    )
    (_host_output / "before-assertions.json").write_text(json.dumps(snapshot, indent=2) + "\n")
    print(json.dumps(snapshot))


machine.copy_from_machine = _copy_and_export
try:
    exec(compile(_script.read_text(), str(_script), "exec"), globals())
except BaseException:
    (_host_output / "assertion-outcome.json").write_text('{"original_assertions":"fail"}\n')
    raise
else:
    (_host_output / "assertion-outcome.json").write_text('{"original_assertions":"pass"}\n')
finally:
    machine.copy_from_machine = _copy
