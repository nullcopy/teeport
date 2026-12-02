#!/usr/bin/env python3
"""Manual, separately authorized two-GET CRL investigation; never a build hook."""
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import time

HOST = "crl.ndis.nvidia.com"
PATHS = ("/crl/l1-root.crl", "/crl/l2-gh100.crl")
LIMIT = 1024 * 1024


def save(path, value):
    with open(path, "w") as file:
        os.chmod(path, 0o600)
        json.dump(value, file, sort_keys=True, separators=(",", ":"))
        file.flush()
        os.fsync(file.fileno())


class LimitedRaw(io.RawIOBase):
    def __init__(self, raw, counter):
        super().__init__()
        self.raw, self.counter = raw, counter

    def readable(self):
        return True

    def readinto(self, buffer):
        remaining = LIMIT - self.counter[0]
        if remaining <= 0:
            raise OverflowError("response_limit")
        count = self.raw.readinto(memoryview(buffer)[:remaining])
        self.counter[0] += count or 0
        return count

    def close(self):
        self.raw.close()
        super().close()


class LimitedSocket:
    def __init__(self, sock, counter):
        self.sock, self.counter = sock, counter

    def makefile(self, mode):
        assert mode == "rb"
        return io.BufferedReader(LimitedRaw(self.sock.makefile(mode, buffering=0), self.counter))


def worker(number, output):
    assert number in (0, 1)
    counter = [0]
    result = {"http_status": 0, "result": "network_failed", "response_sha256": None,
              "response_bytes": 0, "received_bytes": 0}
    connection = None
    try:
        addresses = socket.getaddrinfo(HOST, 80, type=socket.SOCK_STREAM)
        addresses = [a for a in addresses if
                     ipaddress.ip_address(a[4][0]).is_global and
                     not ipaddress.ip_address(a[4][0]).is_multicast]
        addresses.sort(key=lambda a: a[0] != socket.AF_INET)
        if not addresses:
            raise OSError("no_public_address")
        address = addresses[0][4]
        connection = http.client.HTTPConnection(HOST, 80, timeout=10)
        connection._create_connection = lambda _address, timeout, source_address: socket.create_connection(
            address[:2], timeout=timeout, source_address=source_address)

        class Response(http.client.HTTPResponse):
            def __init__(self, sock, *args, **kwargs):
                super().__init__(LimitedSocket(sock, counter), *args, **kwargs)

        connection.response_class = Response
        connection.request("GET", PATHS[number], headers={
            "Accept": "application/pkix-crl, application/octet-stream", "Connection": "close"})
        response = connection.getresponse()
        result["http_status"] = response.status
        if 300 <= response.status < 400:
            result["result"] = "redirect_denied_body_discarded"
        elif response.status != 200:
            result["result"] = "http_error_body_discarded"
        else:
            raw = response.read(LIMIT + 1)
            assert len(raw) <= LIMIT
            Path(output).write_bytes(raw)
            os.chmod(output, 0o600)
            result.update(result="raw_captured_untrusted", response_bytes=len(raw),
                          response_sha256=hashlib.sha256(raw).hexdigest())
    except (socket.timeout, TimeoutError):
        result["result"] = "timeout"
    except OverflowError:
        result["result"] = "response_limit"
    except Exception:
        result["result"] = "network_failed"
    finally:
        result["received_bytes"] = counter[0]
        if connection:
            connection.close()
    print(json.dumps(result, separators=(",", ":")))


def acquire(clock, directory):
    directory = Path(directory)
    directory.mkdir(mode=0o700, exist_ok=False)
    ledger = directory / "ledger.json"
    with open(ledger, "x") as file:
        os.chmod(ledger, 0o600)
        file.write('{"state":"reserved","maximum_requests":2}')
    previous = None
    entries = []

    def health():
        nonlocal previous
        process = subprocess.run([clock] + ([previous] if previous else []), capture_output=True,
                                 check=True, timeout=3, env={"LANG": "C", "TZ": "UTC"})
        sample = json.loads(process.stdout)
        assert sample["healthy"]
        previous = sample["sample"]
        return sample

    for number in range(2):
        try:
            before = health()
        except Exception:
            save(ledger, {"state": "aborted", "reason": "clock_untrusted", "maximum_requests": 2,
                          "entries": entries})
            raise SystemExit("clock_untrusted_no_further_get")
        entry = {"number": number + 1, "method": "GET", "url": "http://" + HOST + PATHS[number],
                 "before": before, "state": "started"}
        entries.append(entry)
        save(ledger, {"state": "active", "maximum_requests": 2, "entries": entries})
        started = time.monotonic()
        try:
            process = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).resolve()), "--worker", str(number),
                 str(directory / f"response-{number + 1}.der")],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=14,
                env={"LANG": "C", "TZ": "UTC"})
            entry.update(json.loads(process.stdout))
        except subprocess.TimeoutExpired:
            entry.update(http_status=0, result="timeout", received_bytes=None)
        except Exception:
            entry.update(http_status=0, result="transport_failed", received_bytes=None)
        entry["elapsed_seconds"] = time.monotonic() - started
        try:
            entry["after"] = health()
        except Exception:
            entry["state"] = "clock_untrusted"
            save(ledger, {"state": "aborted", "reason": "clock_untrusted", "maximum_requests": 2,
                          "entries": entries})
            raise SystemExit("clock_untrusted_no_further_get")
        entry["acquired_lower"] = before["lower"]
        entry["acquired_upper"] = entry["after"]["upper"]
        entry["state"] = "complete"
        save(ledger, {"state": "active", "maximum_requests": 2, "entries": entries})
        print(json.dumps({"request": number + 1, "http_status": entry["http_status"],
                          "result": entry["result"]}), flush=True)
    save(ledger, {"state": "complete", "maximum_requests": 2, "entries": entries})
    print("crl_gets=2 maximum_total_response_bytes=2097152 admission=false")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "--worker":
        worker(int(sys.argv[2]), sys.argv[3])
    else:
        assert len(sys.argv) == 3
        acquire(*sys.argv[1:])
