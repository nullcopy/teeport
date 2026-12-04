"""Supported nixos-test-driver --test-script override; one diagnostic, not a full check."""
import hashlib
import json
import os
from pathlib import Path
import shlex

HOST = Path(os.environ["TEEPORT_DIAGNOSTIC_OUTPUT"])
HARNESS = Path(os.environ["TEEPORT_DIAGNOSTIC_HARNESS"])
GUEST = "/var/lib/teeport-opencode-daemon"
RUNNER = Path("/nix/store/yb4w9n3y5vr873zs6hcnabibzx7d4n9h-teeport-opencode-daemon/bin/teeport-opencode-daemon")
CLOCK = "/nix/store/83pkffkxqzcav1pzlsv96jccqjfj4ih8-teeport-test-guest-clock/bin/teeport-test-guest-clock"
PYTHON = "/nix/store/lb41b0anx1f98y9y5s9mdv97gjgsq740-python3-3.14.7/bin/python3"

manifest = {str(path.relative_to(HARNESS)): hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted(HARNESS.rglob("*")) if path.is_file()}
(HOST / "harness-sha256.json").write_text(json.dumps(manifest, indent=2) + "\n")
command = shlex.split(RUNNER.read_text().split("exec python3 ", 1)[1].replace("\\\n", ""))[:-1]
assert command[0] == "/nix/store/xjgww70l5plqnghhk353k3fr138nh572-source/tests/opencode/daemon/run.py"
command[0] = GUEST + "/harness/daemon/run.py"
command = [PYTHON, *command, "--scenario", "invalid-protected", "--output", GUEST + "/capture"]
override = HOST / "diagnostic-override.conf"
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
kernel_log = machine.succeed("journalctl -k -b --no-pager -o cat", timeout=10)
machine.succeed(CLOCK + " untrusted")
capture = HOST / "capture/capture"
metadata = {
    "qualification": "targeted-invalid-protected-diagnostic-not-full-check",
    "original_named_result_reclassified": False,
    "systemctl_exit": status, "service": service,
    "kernel_oom_observed": any(token in kernel_log.lower() for token in
                               ("out of memory:", "oom-kill:", "killed process")),
    "guest_clock_reset": True,
    "capture": {},
}
for name in ("results.json", "invalid-protected/execution.json",
             "invalid-protected/denial.json", "invalid-protected/fixture.json"):
    path = capture / name
    metadata["capture"][name] = json.loads(path.read_text()) if path.exists() else None
(HOST / "diagnostic.json").write_text(json.dumps(metadata, indent=2) + "\n")
print(json.dumps(metadata))
assert service["MainPID"] == "0"
