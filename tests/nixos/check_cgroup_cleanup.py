"""The production unit's cgroup backstop kills escaped test descendants."""

import os
from pathlib import Path
import signal
import socket
import subprocess
import time


def command(*arguments):
    return subprocess.check_output(arguments, text=True).strip()


with socket.socket(socket.AF_UNIX) as connection:
    connection.connect("/run/teeport-test-backstop.sock")
    connection.sendall(b"\x00\x00\x00\x01\x01")
    for _ in range(200):
        active = command(
            "systemctl", "list-units", "teeport-test-backstop@*.service",
            "--state=running", "--plain", "--no-legend", "--no-pager",
        ).splitlines()
        if active:
            unit = active[0].split()[0]
            main = command("systemctl", "show", unit, "-p", "MainPID", "--value")
            pid_file = Path(f"/proc/{main}/root/tmp/descendant.pid")
            if pid_file.exists():
                escaped = int(pid_file.read_text())
                break
        time.sleep(0.02)
    else:
        raise AssertionError("escape probe did not start")
    assert os.getsid(escaped) == escaped, "probe did not escape the supervisor process group"
    os.kill(int(main), signal.SIGKILL)
    for _ in range(250):
        if not Path(f"/proc/{escaped}").exists():
            break
        time.sleep(0.02)
    else:
        raise AssertionError("unit cgroup retained escaped descendant after supervisor death")
print("Unexpected supervisor death: escaped descendant killed and reaped")
