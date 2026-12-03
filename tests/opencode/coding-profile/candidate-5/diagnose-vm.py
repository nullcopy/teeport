"""Diagnostic driver override; leaves the pinned VM and service unchanged."""
import json
import os

machine.start()
machine.wait_for_unit("multi-user.target")
status, _ = machine.execute("systemctl start opencode-coding.service", timeout=325)
journal = machine.succeed("journalctl -u opencode-coding.service --no-pager --output=cat")
reports = [json.loads(line) for line in journal.splitlines() if line.startswith("{")]
stages = [report for report in reports if report.get("event") == "end"]
summary = json.loads(machine.succeed("cat /var/lib/teeport-opencode-coding/capture/summary.json"))
print(json.dumps({
    "status": summary["status"], "setup": summary["setup"],
    "phase": summary["phase"], "requests": summary["requests"],
}))
machine.copy_from_machine("/var/lib/teeport-opencode-coding/capture", "capture")
with open(os.path.join(os.environ["out"], "stages.json"), "w") as handle:
    json.dump(stages, handle, indent=2)
assert machine.succeed("systemctl show opencode-coding.service -p MainPID --value").strip() == "0"
assert status == 0
