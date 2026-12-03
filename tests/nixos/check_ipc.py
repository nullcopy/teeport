"""Adversarial framed transport checks; no attestation claims are constructed."""

import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import threading
import time


supervisor, client, probe, socket_path = sys.argv[1:]
request = b"\x00\x00\x00\x01\x01"
reply = b"\x00\x00\x00\x02\x01\x01"
listener = socket.socket(socket.AF_UNIX)
listener.bind(socket_path)
listener.listen(1)
children = []


def accept(mode):
    connection, _ = listener.accept()
    environment = dict(os.environ, PROBE_MODE=mode, PROBE_PID_FILE="descendant.pid")
    process = subprocess.Popen(
        [supervisor, probe, "/test/fixed-worker"], stdin=connection, stdout=connection,
        stderr=subprocess.PIPE, env=environment,
    )
    connection.close()
    children.append(process)


for mode in ["success", "failure", "empty", "zero", "large", "short", "trailing"]:
    worker = threading.Thread(target=accept, args=(mode,))
    worker.start()
    result = subprocess.run([client, "/test/fixed-worker"], input=request,
                            capture_output=True, timeout=5)
    worker.join(timeout=5)
    assert not worker.is_alive()
    process = children.pop()
    process.wait(timeout=3)
    assert not process.stderr.read(), "child stderr escaped the private supervisor"
    assert not result.stderr
    if mode == "success":
        assert result.returncode == 0 and result.stdout == reply
        assert process.returncode == 0
    else:
        assert result.returncode != 0 and not result.stdout
        assert process.returncode != 0

for malformed in [b"", b"\x00", b"\x00\x00\x00\x00", b"\x00\x90\x00\x00",
                  request + b"x", request[:-1]]:
    result = subprocess.run([client, "/test/fixed-worker"], input=malformed,
                            capture_output=True, timeout=2)
    assert result.returncode != 0 and not result.stdout and not result.stderr

result = subprocess.run([client, "/test/unconfigured-worker"], input=request,
                        capture_output=True, timeout=2)
assert result.returncode != 0 and not result.stdout and not result.stderr

worker = threading.Thread(target=accept, args=("hang",))
worker.start()
process = subprocess.Popen([client, "/test/fixed-worker"], stdin=subprocess.PIPE,
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE)
process.stdin.write(request)
process.stdin.close()
worker.join(timeout=3)
assert not worker.is_alive()
for _ in range(100):
    if Path("descendant.pid").exists():
        break
    time.sleep(0.01)
else:
    raise AssertionError("hanging descendant did not start")
descendant = int(Path("descendant.pid").read_text())
os.kill(process.pid, signal.SIGKILL)
process.wait(timeout=2)
server = children.pop()
server.wait(timeout=3)
assert server.returncode != 0
# A unit's KillMode=control-group also covers unexpected supervisor death.
# Here cancellation must already signal the whole ordinary child group.
for _ in range(100):
    try:
        status = Path(f"/proc/{descendant}/status").read_text()
        if "State:\tZ" in status:
            break
    except FileNotFoundError:
        break
    time.sleep(0.01)
else:
    raise AssertionError("cancellation left a running descendant")
print("Framed IPC: success, failed-exit suppression, 12 malformed cases, and cancellation passed")
