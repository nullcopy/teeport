"""Audit the actual packaged daemon without accounts or upstream inference."""

import http.client
import json
import os
import re
from pathlib import Path
import signal
import socket
import stat
import subprocess
import time


def command(*arguments):
    return subprocess.check_output(arguments, text=True).strip()


SHUTDOWN_RESPONSE_MAX = 4096
SHUTDOWN_TIMEOUT_BODY = (
    b'{"error":{"message":"request_timeout","type":"teeport_error",'
    b'"code":"request_timeout","param":null}}'
)
SHUTDOWN_TIMEOUT_PATTERN = (
    re.escape(
        b"HTTP/1.1 408 Error\r\nConnection: close\r\n"
        b"Content-Type: application/json\r\nCache-Control: no-store\r\n"
        b"X-Content-Type-Options: nosniff\r\nX-Request-ID: "
    )
    + rb"[0-9a-f]{32}"
    + re.escape(
        b"\r\nContent-Length: " + str(len(SHUTDOWN_TIMEOUT_BODY)).encode()
        + b"\r\nX-Should-Retry: false\r\n\r\n" + SHUTDOWN_TIMEOUT_BODY
    )
)


def incomplete_chat_request(credential, prompt):
    body = json.dumps({
        "model": "not-enrolled", "messages": [{"role": "user", "content": prompt}],
        "stream": True,
    }).encode()
    head = (
        "POST /v1/chat/completions HTTP/1.1\r\nHost: 127.0.0.1:8787\r\n"
        f"Authorization: Bearer {credential}\r\n"
        "Content-Type: application/json\r\nAccept: application/json\r\n"
        f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
    ).encode()
    return head + body[:-1]


def shutdown_status_class(data):
    status = re.match(rb"HTTP/1[.]1 (200|401|408) ", data)
    return status[1].decode() if status else "other_or_none"


def assert_request_pending(pending):
    pending.settimeout(0.2)
    part = b""
    try:
        part = pending.recv(SHUTDOWN_RESPONSE_MAX, socket.MSG_PEEK)
        classification = "response" if part else "eof"
    except socket.timeout:
        classification = "pending"
    except OSError:
        classification = "socket_error"
    print(
        f"shutdown_pre_stop={classification} status_class={shutdown_status_class(part)} "
        f"bytes={len(part)}", flush=True,
    )
    assert classification == "pending", "incomplete authenticated request did not remain pending"


def read_shutdown_response(pending, deadline):
    data = bytearray()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return bytes(data), "timeout"
        pending.settimeout(min(5, remaining))
        try:
            part = pending.recv(min(4096, SHUTDOWN_RESPONSE_MAX + 1 - len(data)))
        except ConnectionResetError:
            return bytes(data), "reset"
        except socket.timeout:
            return bytes(data), "timeout"
        except OSError:
            return bytes(data), "socket_error"
        if not part:
            return bytes(data), "eof"
        data.extend(part)
        if len(data) > SHUTDOWN_RESPONSE_MAX:
            return bytes(data), "limit"


def assert_shutdown_response(data, terminal, sentinels, *, process_alive, within_deadline):
    fixed_timeout = re.fullmatch(SHUTDOWN_TIMEOUT_PATTERN, data) is not None
    status_class = shutdown_status_class(data)
    response_class = "empty" if not data else "fixed_408" if fixed_timeout else "unexpected"
    print(
        f"shutdown_response status_class={status_class} bytes={len(data)} "
        f"terminal={terminal} response_class={response_class} "
        f"process={'alive' if process_alive else 'gone'} "
        f"deadline={'within' if within_deadline else 'expired'}",
        flush=True,
    )
    assert terminal in ("eof", "reset"), "shutdown response did not close within bounds"
    assert all(marker not in data for marker in sentinels), "shutdown response reflected input"
    assert not data or fixed_timeout, "shutdown emitted an unexpected or incomplete response"
    assert not process_alive, "shutdown left daemon process alive"
    assert within_deadline, "shutdown response and PID absence exceeded the total stop bound"


def main():
    credential = "teeport_vm_key_" + os.urandom(24).hex()
    prompt = "teeport_vm_prompt_" + os.urandom(24).hex()
    sentinels = [credential.encode(), prompt.encode()]

    def request(method, path, *, host="127.0.0.1", headers=None, body=None):
        connection = http.client.HTTPConnection(host, 8787, timeout=5)
        connection.request(method, path, body, headers or {})
        response = connection.getresponse()
        result = response.read()
        assert all(marker not in result for marker in sentinels), "response leaked input"
        assert response.getheader("Cache-Control") == "no-store"
        assert response.getheader("X-Content-Type-Options") == "nosniff"
        assert response.getheader("Access-Control-Allow-Origin") is None
        if response.status >= 400:
            assert response.getheader("X-Should-Retry") == "false"
        if response.status == 401:
            assert response.getheader("WWW-Authenticate") == "Bearer"
        connection.close()
        return response.status, result

    for address in ["127.0.0.1", "::1"]:
        status, body = request("GET", "/healthz", host=address)
        assert status == 200 and json.loads(body) == {"status": "ok"}
        status, body = request("GET", "/readyz", host=address)
        assert status == 200 and json.loads(body) == {"status": "ready"}
        status, body = request("GET", "/v1/models", host=address)
        assert status == 401 and json.loads(body)["error"]["code"] == "missing_credential"
        status, body = request("GET", "/v1/models", host=address,
                               headers={"Authorization": "Bearer bad key"})
        assert status == 401 and json.loads(body)["error"]["code"] == "invalid_credential"
        status, body = request("GET", "/v1/models", host=address,
                               headers={"Authorization": "Bearer " + credential})
        assert status == 200 and json.loads(body)["object"] == "list"
        status, _ = request("GET", "/healthz", host=address,
                            headers={"Origin": "null"})
        assert status == 403
        status, _ = request("GET", "/healthz", host=address,
                            headers={"Host": "localhost:8787"})
        assert status == 403
        status, _ = request("OPTIONS", "/v1/models", host=address)
        assert status == 405

    headers = {"Authorization": "Bearer " + credential, "Content-Type": "application/json"}
    status, body = request("POST", "/v1/chat/completions", headers=headers, body=json.dumps({
        "model": "not-enrolled", "messages": [{"role": "user", "content": prompt}],
        "stream": True,
    }))
    assert status == 404 and json.loads(body)["error"]["code"] == "model_not_available"
    status, _ = request("POST", "/v1/chat/completions", headers=headers, body=json.dumps({
        "model": "not-enrolled", "messages": [{"role": "user", "content": prompt}],
        "unsupported": prompt,
    }))
    assert status == 400

    pid = command("systemctl", "show", "teeport", "-p", "MainPID", "--value")
    process = Path("/proc") / pid
    status = (process / "status").read_text()
    assert int(status.split("Uid:\t", 1)[1].split()[0]) != 0
    assert "CapEff:\t0000000000000000" in status
    assert "NoNewPrivs:\t1" in status and "Seccomp:\t2" in status
    assert "Umask:\t0077" in status
    assert (process / "exe").readlink().as_posix().startswith("/nix/store/")
    assert (process / "exe").readlink().name == "teeport"
    arguments = (process / "cmdline").read_bytes().rstrip(b"\0").split(b"\0")
    assert len(arguments) == 4 and arguments[1:3] == [b"serve", b"--config"]
    public_config = arguments[3].decode()
    executable = str((process / "exe").readlink())
    checked = subprocess.run(
        ["runuser", "-u", "nobody", "--", executable, "check-config", "--config", public_config],
        capture_output=True, timeout=10,
    )
    assert checked.returncode == 0, "unprivileged offline validation failed"
    diagnostic = subprocess.run(
        [executable, "diagnose", "--config", public_config, "--format", "json"],
        capture_output=True, timeout=10,
    )
    assert diagnostic.returncode == 4, "credential-free diagnosis must report incomplete evidence"
    report = json.loads(diagnostic.stdout)
    assert report["schema_version"] == 1 and report["inference_admission"] == "not_evaluated"
    assert "verified" not in report
    # The actual isolated admission worker must suppress malformed-request output.
    helper_marker = b"TEEPORT_MALFORMED_HELPER_SENTINEL"
    with socket.socket(socket.AF_UNIX) as helper:
        helper.settimeout(10)
        helper.connect("/run/teeport-workers/admission.sock")
        payload = b'{"schema":"invalid","sentinel":"' + helper_marker + b'"}'
        helper.sendall(len(payload).to_bytes(4, "big") + payload)
        denied = bytearray()
        while part := helper.recv(4096):
            denied.extend(part)
        assert bytes(denied) in (b"", b"\x00\x00\x00\x00TPCL\x00\x00\x00\x01"), "failed admission worker released findings"
    helper_journal = command("journalctl", "--no-pager", "-u", "teeport-admission-worker@*")
    assert helper_marker.decode() not in helper_journal
    assert (process / "ns/net").readlink() == Path("/proc/1/ns/net").readlink()
    # Non-dumpable processes expose sensitive proc entries as root-owned.
    assert (process / "environ").stat().st_uid == 0, "daemon remains dumpable"
    assert command("systemctl", "show", "teeport", "-p", "LimitCORE", "--value") == "0"
    for setting in ["StateDirectory", "CacheDirectory", "LoadCredential", "EnvironmentFiles"]:
        value = command(
            "busctl", "--system", "--no-pager", "get-property",
            "org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/teeport_2eservice",
            "org.freedesktop.systemd1.Service", setting,
        )
        # Require an empty typed D-Bus array, not systemctl's display rendering.
        assert re.fullmatch(r"(as|a\([sb]+\)) 0", value), f"unexpected nonempty or untyped {setting}"
    assert command("systemctl", "show", "teeport.slice", "-p", "MemoryMax", "--value") == "3221225472"
    assert command("systemctl", "show", "teeport.slice", "-p", "TasksMax", "--value") == "128"
    assert "teeport.slice/teeport.service" in (process / "cgroup").read_text()
    listeners = command("ss", "-lntp")
    ours = [line for line in listeners.splitlines() if f"pid={pid}," in line]
    assert len(ours) == 2, "listener set widened or partially bound"
    assert all("127.0.0.1:8787" in line or "[::1]:8787" in line for line in ours)

    floor = Path("/var/lib/teeport-policy/floor.json")
    original_floor = floor.read_bytes()
    assert floor.stat().st_uid == 0 and stat.S_IMODE(floor.stat().st_mode) == 0o444
    assert json.loads(original_floor)["schema_version"] == 1

    def audit():
        journal = command("journalctl", "--no-pager", "-o", "cat").encode()
        assert all(marker not in journal for marker in sentinels), "journal leaked input"
        for name in ["cmdline", "environ"]:
            data = (process / name).read_bytes()
            assert all(marker not in data for marker in sentinels), "process metadata leaked input"
        for directory in [process / "root/tmp", process / "root/var/tmp",
                          Path("/var/lib/teeport-policy")]:
            for item in directory.rglob("*"):
                if item.is_file():
                    data = item.read_bytes()
                    assert all(marker not in data for marker in sentinels), "writable path retained input"
        assert not Path("/var/lib/teeport").exists()
        assert not Path("/var/cache/teeport").exists()

    audit()
    # Keep an incomplete request open while stopping the real daemon.
    with socket.create_connection(("127.0.0.1", 8787), timeout=5) as pending:
        pending.sendall(incomplete_chat_request(credential, prompt))
        audit()
        assert_request_pending(pending)
        started = time.monotonic()
        deadline = started + 11
        subprocess.run(["systemctl", "stop", "teeport"], check=True, timeout=12)
        data, terminal = read_shutdown_response(pending, deadline)
        process_alive = process.exists()
        assert_shutdown_response(
            data, terminal, sentinels, process_alive=process_alive,
            within_deadline=time.monotonic() < deadline,
        )
        assert time.monotonic() < deadline, "total shutdown oracle exceeded the original stop bound"
    assert floor.read_bytes() == original_floor
    subprocess.run(["systemctl", "start", "teeport"], check=True, timeout=30)
    new_pid = command("systemctl", "show", "teeport", "-p", "MainPID", "--value")
    assert new_pid != pid
    process = Path("/proc") / new_pid
    for _ in range(100):
        try:
            if request("GET", "/readyz")[0] == 200:
                break
        except (OSError, http.client.HTTPException):
            pass
        time.sleep(0.05)
    else:
        raise AssertionError("daemon did not become ready after restart")
    audit()
    # The VM leaves piped core collection enabled to test the process protection.
    os.kill(int(new_pid), signal.SIGABRT)
    for _ in range(200):
        restarted = command("systemctl", "show", "teeport", "-p", "MainPID", "--value")
        if restarted not in ["0", new_pid]:
            break
        time.sleep(0.05)
    else:
        raise AssertionError("bounded failure restart did not occur")
    process = Path("/proc") / restarted
    assert command("journalctl", "--no-pager", "-o", "cat", "COREDUMP_UNIT=teeport.service") in [
        "", "-- No entries --"
    ], "core collector received daemon memory"
    assert not list(Path("/var/lib/systemd/coredump").glob("*"))
    assert floor.read_bytes() == original_floor
    audit()
    print("Packaged daemon bind/auth/hardening/secret/lifecycle/core invariants passed")


if __name__ == "__main__":
    main()
