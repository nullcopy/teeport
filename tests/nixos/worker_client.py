"""Exercise the real one-shot schema worker over its private systemd socket."""

import json
from pathlib import Path
import socket
import subprocess
import time


SOCKET = "/run/teeport-workers/schema.sock"


def command(*arguments):
    return subprocess.check_output(arguments, text=True).strip()


def instances():
    return command(
        "systemctl", "list-units", "teeport-schema-worker@*.service",
        "--state=running", "--plain", "--no-legend", "--no-pager",
    ).splitlines()


def exchange(payload):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(10)
        client.connect(SOCKET)
        client.sendall(len(payload).to_bytes(4, "big") + payload)
        result = bytearray()
        while part := client.recv(4096):
            result.extend(part)
        return bytes(result)


def main():
    assert command("stat", "-c", "%a:%U:%G", SOCKET) == "660:root:teeport-workers"
    # Hold one actual invocation before it receives a complete frame.
    with socket.socket(socket.AF_UNIX) as pending:
        pending.connect(SOCKET)
        pending.sendall(b"\x00")
        for _ in range(100):
            active = instances()
            if active:
                break
            time.sleep(0.02)
        assert len(active) == 1, "one reserved schema invocation"
        unit = active[0].split()[0]
        pid = command("systemctl", "show", unit, "-p", "MainPID", "--value")
        status = Path(f"/proc/{pid}/status").read_text()
        assert "CapEff:\t0000000000000000" in status
        assert "NoNewPrivs:\t1" in status
        assert "Seccomp:\t2" in status
        assert Path(f"/proc/{pid}/ns/net").readlink() != Path("/proc/1/ns/net").readlink()
        assert command("systemctl", "show", unit, "-p", "PrivateNetwork", "--value") == "yes"
        assert command("systemctl", "show", unit, "-p", "MemoryMax", "--value") == "268435456"
        assert command("systemctl", "show", unit, "-p", "TasksMax", "--value") == "64"
        assert command("systemctl", "show", unit, "-p", "StateDirectory", "--value") == ""
        assert command("systemctl", "show", unit, "-p", "CacheDirectory", "--value") == ""
        assert "teeport.slice/" in Path(f"/proc/{pid}/cgroup").read_text()
        assert int(status.split("Uid:\t", 1)[1].split()[0]) != 0
        # Cancellation closes the private input; incomplete frames cannot reply.
    for _ in range(100):
        if not instances():
            break
        time.sleep(0.02)
    assert not instances(), "cancelled invocation must leave no running service"
    schema = b'{"type":"object","properties":{"x":{"type":"integer"}},"required":["x"]}'
    arguments = b'{"x":1}'
    payload = b"\x01" + (100000).to_bytes(4, "big")
    payload += len(schema).to_bytes(4, "big") + schema + arguments
    wire = exchange(payload)
    assert len(wire) == 30 and wire[-8:] == b"TPCL\x00\x00\x00\x01"
    reply = wire[:-8]
    assert len(reply) == 22 and reply[:6] == b"\x00\x00\x00\x12\x01\x01"
    assert int.from_bytes(reply[6:14], "big") <= 64 * 1024 * 1024
    # A complete malformed operation is denied, never a fabricated valid result.
    denied = exchange(b"\xff")
    assert denied in (b"", b"\x00\x00\x00\x00TPCL\x00\x00\x00\x01")
    print(json.dumps({"schema_ipc": "passed", "isolation": "passed", "cleanup": "passed"}))


if __name__ == "__main__":
    main()
