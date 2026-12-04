"""One happy-only diagnostic on the immutable c20e069 VM; not a full qualification."""
import hashlib
import json
import os
from pathlib import Path
import shlex

HOST = Path(os.environ["TEEPORT_HAPPY_DIAGNOSTIC_OUTPUT"])
HARNESS = Path(os.environ["TEEPORT_HAPPY_DIAGNOSTIC_HARNESS"])
GUEST = "/var/lib/teeport-opencode-daemon"
RUNNER = Path("/nix/store/zp7g49754qb0h2i9iplz8a0ai3i7i3bz-teeport-opencode-daemon/bin/teeport-opencode-daemon")
CLOCK = "/nix/store/83pkffkxqzcav1pzlsv96jccqjfj4ih8-teeport-test-guest-clock/bin/teeport-test-guest-clock"
PYTHON = "/nix/store/lb41b0anx1f98y9y5s9mdv97gjgsq740-python3-3.14.7/bin/python3"

manifest = {str(path.relative_to(HARNESS)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(HARNESS.rglob("*")) if path.is_file()}
(HOST / "harness-sha256.json").write_text(json.dumps(manifest, indent=2) + "\n")
command = shlex.split(RUNNER.read_text().split("exec python3 ", 1)[1].replace("\\\n", ""))[:-1]
assert command[0] == "/nix/store/0nnnvraqwmfj9xqc6386ljhijl7g216j-source/tests/opencode/daemon/run.py"
command[0] = GUEST + "/harness/daemon/run.py"
command = [PYTHON, *command, "--scenario", "happy", "--output", GUEST + "/capture"]
override = HOST / "happy-diagnostic-override.conf"
override.write_text("[Service]\nExecStart=\nExecStart=" + shlex.join(command) + "\n")

machine.start()
machine.wait_for_unit("multi-user.target")
machine.copy_from_host(str(HARNESS), GUEST + "/harness")
machine.succeed("mkdir -p /run/systemd/system/opencode-daemon.service.d")
machine.copy_from_host(str(override), "/run/systemd/system/opencode-daemon.service.d/diagnostic.conf")
machine.succeed("systemctl daemon-reload")
machine.succeed(CLOCK + " untrusted")
machine.succeed(CLOCK + " trusted")
status, _ = machine.execute("systemctl start opencode-daemon.service", timeout=335)
machine.copy_from_machine(GUEST + "/capture", "capture")
properties = machine.succeed(
    "systemctl show opencode-daemon.service -p MainPID -p Result -p ExecMainCode "
    "-p ExecMainStatus -p ActiveState -p SubState"
)
service = dict(line.split("=", 1) for line in properties.splitlines() if "=" in line)
kernel = machine.succeed("journalctl -k -b --no-pager -o cat", timeout=10)
machine.succeed(CLOCK + " untrusted")
capture = HOST / "capture/capture"


def fixed(name):
    path = capture / name
    return json.loads(path.read_text()) if path.exists() and path.stat().st_size <= 65536 else None


summary = fixed("happy/summary.json")
metadata = {
    "qualification": "targeted-happy-diagnostic-not-full-check",
    "historical_results_reclassified": False,
    "export_before_assertions": True,
    "systemctl_exit": status, "service": service, "guest_clock_reset": True,
    "kernel_oom_observed": any(token in kernel.lower() for token in
                               ("out of memory:", "oom-kill:", "killed process")),
    "results": fixed("results.json"),
    "execution": fixed("happy/execution.json"),
    "fixture": fixed("happy/fixture.json"),
    "lifecycle": fixed("happy/lifecycle.json"),
    "client": None if summary is None else {key: summary.get(key) for key in
        ("status", "phase", "requests", "deniedOrigins", "deniedSensitiveRequests", "setup")},
    "capture_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                       for path in sorted((capture / "happy").glob("*.json"))},
}
(HOST / "happy-diagnostic.json").write_text(json.dumps(metadata, indent=2) + "\n")
print(json.dumps(metadata))
# Natural SDK/fixture completion and all original happy oracles remain mandatory.
assert status == 0 and service["MainPID"] == "0" and service["Result"] == "success"
assert metadata["results"]["source_verification"]["exit_code"] == 0
scenarios = metadata["results"]["scenarios"]
assert [item["scenario"] for item in scenarios] == ["happy"]
assert scenarios[0]["execution"]["exit_code"] == 0 and not scenarios[0]["execution"]["timed_out"]
assert scenarios[0]["oracle"]["exit_code"] == 0 and not scenarios[0]["oracle"]["timed_out"]
assert scenarios[0]["report"] == {"status": "pass", "scenario": "happy", "tests": 6, "failed_methods": []}
assert metadata["execution"]["status"] == "pass"
assert metadata["execution"]["sdk_exit"] == metadata["execution"]["fixture_exit"] == 0
assert metadata["lifecycle"]["sdk_closed"] and metadata["lifecycle"]["main_returned"]
assert metadata["lifecycle"]["process_exit_code"] == 0
assert metadata["lifecycle"]["counters"] == {
    "native_started": 10, "native_headers_received": 10, "native_failed": 0, "native_pending": 0,
    "capture_started": 10, "capture_completed": 10, "capture_failed": 0, "capture_pending": 0,
}
