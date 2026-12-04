"""Adversarial framed transport checks; no attestation claims are constructed."""

import ctypes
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
marker = b"TPCL\x00\x00\x00\x01"
listener = socket.socket(socket.AF_UNIX)
listener.bind(socket_path)
listener.listen(1)
children = []
# Adopt probe descendants so a return-time observation can reap dead children
# without waiting for an unrelated host PID 1.
assert ctypes.CDLL(None, use_errno=True).prctl(36, 1, 0, 0, 0) == 0


def absent_at_return(pid):
    try:
        os.waitpid(pid, os.WNOHANG)
    except ChildProcessError:
        pass
    assert not Path(f"/proc/{pid}").exists(), "client released capacity before worker cleanup"


def accept(mode):
    connection, _ = listener.accept()
    environment = dict(os.environ, PROBE_MODE=mode, PROBE_PID_FILE="descendant.pid")
    process = subprocess.Popen(
        [supervisor, probe, "/test/fixed-worker"], stdin=connection, stdout=connection,
        stderr=subprocess.PIPE, env=environment,
    )
    connection.close()
    children.append(process)


for mode in ["success", "failure", "empty", "zero", "large", "short", "trailing", "reserved"]:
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
        assert result.returncode in (125, 126) and not result.stdout
        if mode == "failure":
            assert result.returncode == 126
        if mode == "reserved":
            assert result.returncode == 125
        assert process.returncode != 0

for malformed in [b"", b"\x00", b"\x00\x00\x00\x00", b"\x00\x90\x00\x00",
                  request + b"x", request[:-1]]:
    result = subprocess.run([client, "/test/fixed-worker"], input=malformed,
                            capture_output=True, timeout=2)
    assert result.returncode == 126 and not result.stdout and not result.stderr

result = subprocess.run([client, "/test/unconfigured-worker"], input=request,
                        capture_output=True, timeout=2)
assert result.returncode != 0 and not result.stdout and not result.stderr

worker = threading.Thread(target=accept, args=("clean-hang",))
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
os.kill(process.pid, signal.SIGTERM)
process.wait(timeout=2)
assert process.returncode == 126, "clean cancellation did not confirm reaping"
absent_at_return(descendant)
server = children.pop()
server.wait(timeout=3)
assert server.returncode != 0
absent_at_return(descendant)

# A trusted-peer fixture deliberately delays cleanup beyond the client's 900ms
# grace. Both protocol errors and signals must report uncertainty, not ordinary
# failure that permits the caller to release its actual helper slot.
for delay in [0.2, 1.2]:
    launched = threading.Event()
    descendants = []

    def delayed_cleanup():
        connection, _ = listener.accept()
        with connection:
            body = b""
            while len(body) < len(request):
                body += connection.recv(len(request) - len(body))
            assert body == request
            child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
            descendants.append(child)
            launched.set()
            assert connection.recv(1) == b"\x00", "missing cancellation request"
            time.sleep(delay)
            child.terminate()
            child.wait(timeout=2)
            try:
                connection.sendall(b"\x00\x00\x00\x00" + marker)
            except BrokenPipeError:
                assert delay > 0.9

    worker = threading.Thread(target=delayed_cleanup)
    worker.start()
    process = subprocess.Popen([client, "/test/fixed-worker"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.stdin.write(request)
    process.stdin.close()
    assert launched.wait(3), "delayed worker did not launch"
    os.kill(process.pid, signal.SIGTERM)
    process.wait(timeout=2)
    assert not process.stdout.read() and not process.stderr.read()
    child = descendants[0]
    if delay > 0.9:
        assert process.returncode == 125, "unconfirmed cleanup was releasable"
        assert child.poll() is None, "fixture did not outlive cleanup grace"
    else:
        assert process.returncode == 126
        absent_at_return(child.pid)
    worker.join(timeout=3)
    assert not worker.is_alive()
    absent_at_return(child.pid)

# Parse at the exact declared boundary, never by scanning discarded payload.
for wire, expected in [
    (reply + marker, 0),
    (b"\x00\x00\x00\x00" + marker, 126),
    (reply, 125),
    (reply + marker[:-1], 125),
    (reply + b"X" + marker[1:], 125),
    (reply + marker + b"x", 125),
    (len(marker).to_bytes(4, "big") + marker, 125),
    (len(marker).to_bytes(4, "big") + marker + marker, 0),
]:
    def send_wire():
        connection, _ = listener.accept()
        with connection:
            body = b""
            while len(body) < len(request):
                body += connection.recv(len(request) - len(body))
            connection.sendall(wire)

    worker = threading.Thread(target=send_wire)
    worker.start()
    result = subprocess.run([client, "/test/fixed-worker"], input=request,
                            capture_output=True, timeout=3)
    assert result.returncode == expected
    assert not result.stderr
    if expected:
        assert not result.stdout
    else:
        assert result.stdout == wire[:-len(marker)]
    worker.join(timeout=3)
    assert not worker.is_alive()

# A clean tree can leave a positive wrapper blocked on output. Cancellation
# after its first byte must finish that same frame, never append a zero frame.
for cancel in ["byte", "signal"]:
    peer = socket.socket(socket.AF_UNIX)
    peer.connect(socket_path)
    connection, _ = listener.accept()
    connection.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    server = subprocess.Popen(
        [supervisor, probe, "/test/fixed-worker"], stdin=connection, stdout=connection,
        stderr=subprocess.PIPE, env=dict(os.environ, PROBE_MODE="bulk"),
    )
    connection.close()
    peer.settimeout(3)
    peer.sendall(request)
    wire = bytearray(peer.recv(1))
    assert len(wire) == 1
    if cancel == "byte":
        peer.sendall(b"\x00")
    else:
        os.kill(server.pid, signal.SIGTERM)
    while part := peer.recv(4096):
        wire.extend(part)
    peer.close()
    server.wait(timeout=3)
    assert server.returncode == 0
    assert not server.stderr.read()
    assert bytes(wire) == b"\x00\x02\x00\x00" + b"z" * 131072 + marker

# Killing either supervisor layer must not turn an early socket EOF into proof
# that the still-live process tree has been reaped.
for target in ["outer", "inner"]:
    Path("descendant.pid").unlink(missing_ok=True)
    worker = threading.Thread(target=accept, args=("hang",))
    worker.start()
    process = subprocess.Popen([client, "/test/fixed-worker"], stdin=subprocess.PIPE,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    process.stdin.write(request)
    process.stdin.close()
    worker.join(timeout=3)
    server = children.pop()
    for _ in range(300):
        if Path("descendant.pid").exists():
            break
        time.sleep(0.01)
    descendant = int(Path("descendant.pid").read_text())
    status = Path(f"/proc/{descendant}/status").read_text()
    launcher_pid = int(next(line.split()[1] for line in status.splitlines()
                            if line.startswith("PPid:")))
    os.kill(server.pid if target == "outer" else launcher_pid, signal.SIGKILL)
    process.wait(timeout=3)
    assert process.returncode == 125, "abnormal supervisor death falsely confirmed cleanup"
    assert not process.stdout.read() and not process.stderr.read()
    if target == "outer":
        assert Path(f"/proc/{descendant}").exists(), "fixture worker was not live"
    try:
        os.killpg(launcher_pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    server.wait(timeout=3)
    for pid in [launcher_pid, descendant]:
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
        absent_at_return(pid)
Path("descendant.pid").unlink(missing_ok=True)
print("Framed IPC: exact cleanup trailer, return-time cleanup, abnormal death and uncertainty quarantine passed")
