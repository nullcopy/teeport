"""Controlled cold-location experiment with a stricter CPU ceiling."""
import json
import os

machine.start()
machine.wait_for_unit("multi-user.target")
# Restrict scheduling, not the network, filesystem or tool contract.
machine.succeed("systemctl set-property --runtime opencode-coding.service CPUQuota=25%")
status, _ = machine.execute("systemctl start opencode-coding.service", timeout=325)
journal = machine.succeed("journalctl -u opencode-coding.service --no-pager --output=cat")
stages = [json.loads(line) for line in journal.splitlines()
          if line.startswith("{") and json.loads(line).get("event") == "end"]
machine.copy_from_machine("/var/lib/teeport-opencode-coding/capture", "capture")
with open(os.path.join(os.environ["out"], "stages.json"), "w") as handle:
    json.dump(stages, handle, indent=2)
summary = json.loads(machine.succeed("cat /var/lib/teeport-opencode-coding/capture/summary.json"))
print(json.dumps({"service_exit": status, "summary": summary, "stages": stages}))
assert machine.succeed("systemctl show opencode-coding.service -p MainPID --value").strip() == "0"
