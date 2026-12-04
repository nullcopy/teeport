#!/usr/bin/env python3
"""One explicit six-request public OCSP corpus; never a production fetch path."""
import hashlib
import http.client
import io
import ipaddress
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import time

LIMIT = 1024 * 1024
REVISION = "14ac893d93b2a9e233bbade7971d51750ffeadd8"
FIXTURE_SHA256 = "81f93aaa4774bca5c773146cd3e189bc061eb0088fc801d7921cc8fb04dc42c1"
HOST = "ocsp.ndis.nvidia.com"
ENDPOINTS = ("http://ocsp.ndis.nvidia.com/", "https://ocsp.ndis.nvidia.com/")

def public_unicast(text):
    address = ipaddress.ip_address(text)
    return address.is_global and not (
        address.is_multicast or address.is_unspecified or address.is_loopback
        or address.is_link_local or address.is_reserved
    )


def save(path, value):
    data = json.dumps(value, separators=(",", ":"), sort_keys=True).encode()
    with open(path, "wb") as file:
        os.chmod(path, 0o600)
        file.write(data)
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


def worker(plan_path, row_number, ca_file, output):
    """No redirects, retry, proxy lookup, authentication, cookies or extra URLs."""
    plan = json.loads(Path(plan_path).read_text())
    row = plan[row_number]
    assert row["endpoint"] in ENDPOINTS and row["method"] == "POST"
    body = Path(row["request_path"]).read_bytes()
    assert hashlib.sha256(body).hexdigest() == row["request_sha256"]
    assert len(body) <= 16384
    scheme = "https" if row["endpoint"] == ENDPOINTS[1] else "http"
    port = 443 if scheme == "https" else 80
    result = {"http_status": 0, "received_bytes": 0, "response_bytes": 0,
              "response_sha256": None, "result": "network_failed"}
    connection = None
    counter = [0]
    try:
        addresses = socket.getaddrinfo(HOST, port, type=socket.SOCK_STREAM)
        addresses = [a for a in addresses if public_unicast(a[4][0])]
        addresses.sort(key=lambda a: a[0] != socket.AF_INET)
        if not addresses:
            raise OSError("no_public_address")
        address = addresses[0][4]
        if scheme == "https":
            context = ssl.create_default_context(cafile=ca_file)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            assert context.check_hostname and context.verify_mode == ssl.CERT_REQUIRED
            connection = http.client.HTTPSConnection(HOST, port, timeout=10, context=context)
        else:
            connection = http.client.HTTPConnection(HOST, port, timeout=10)
        # Resolve once, permit only a public IP, and preserve original Host/SNI.
        connection._create_connection = lambda _address, timeout, source_address: socket.create_connection(
            address[:2], timeout=timeout, source_address=source_address)

        class Response(http.client.HTTPResponse):
            def __init__(self, sock, *args, **kwargs):
                super().__init__(LimitedSocket(sock, counter), *args, **kwargs)

        connection.response_class = Response
        connection.request("POST", "/", body=body, headers={
            "Content-Type": "application/ocsp-request",
            "Accept": "application/ocsp-response", "Connection": "close",
        })
        response = connection.getresponse()
        result["http_status"] = response.status
        if 300 <= response.status < 400:
            result["result"] = "redirect_denied"
        elif response.status != 200:
            result["result"] = "http_error_body_discarded"
        elif response.getheader("Content-Type", "").split(";")[0].strip().lower() != "application/ocsp-response":
            result["result"] = "unexpected_content_body_discarded"
        else:
            raw = response.read(LIMIT + 1)
            assert len(raw) <= LIMIT
            Path(output).write_bytes(raw)
            os.chmod(output, 0o600)
            result.update(result="raw_ocsp_captured", response_bytes=len(raw),
                          response_sha256=hashlib.sha256(raw).hexdigest())
    except ssl.SSLError:
        result["result"] = "tls_failed"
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


def main(tool, clock, directory):
    directory = Path(directory)
    assert directory.is_dir() and directory.stat().st_mode & 0o077 == 0
    prepared = json.loads((directory / "prepared.json").read_text())
    assert prepared["sdk_revision"] == REVISION and prepared["path_current_interval_verified"]
    assert prepared["fixture_sha256"] == FIXTURE_SHA256
    pairs = {(p["index"], p["algorithm"]): p for p in prepared["pairs"]}
    assert len({p["nonce_sha256"] for p in prepared["pairs"]}) == len(prepared["pairs"])
    # AIA-sourced HTTP precedes HTTPS. HTTPS failures never select HTTP fallback.
    selection = [(3, "sha256", ENDPOINTS[0]), (2, "sha256", ENDPOINTS[0]),
                 (3, "sha384", ENDPOINTS[1]), (2, "sha384", ENDPOINTS[1]),
                 (1, "sha256", ENDPOINTS[1]), (1, "sha384", ENDPOINTS[1])]
    plan = []
    for index, algorithm, endpoint in selection:
        pair = pairs[(index, algorithm)]
        if endpoint == ENDPOINTS[0]:
            assert pair["aia"] == ["http://ocsp.ndis.nvidia.com"]
        plan.append(dict(pair, endpoint=endpoint, method="POST",
                         endpoint_source="authenticated_cert_aia" if endpoint == ENDPOINTS[0]
                         else "pinned_sdk_include/nv_attestation/nv_ocsp.h:105",
                         request_path=str(directory / pair["request"])))
    assert len(plan) == 6
    ledger_path = directory / "ledger.json"
    # Exclusive authorization record prevents restarting or silently retrying.
    with open(ledger_path, "xb") as file:
        os.chmod(ledger_path, 0o600)
        file.write(b'{"state":"reserved","maximum_requests":6}')
    plan_path = directory / "plan.json"
    save(plan_path, plan)
    entries = []
    previous = prepared["clock"]["sample"]

    def health():
        nonlocal previous
        process = subprocess.run([clock, previous], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=3, env={"LANG": "C", "TZ": "UTC"}, check=True)
        value = json.loads(process.stdout)
        assert value["healthy"]
        previous = value["sample"]
        return value

    for number, row in enumerate(plan, 1):
        before = health()
        entry = dict(row, number=number, state="started", before=before)
        entries.append(entry)
        save(ledger_path, {"state": "active", "maximum_requests": 6, "entries": entries})
        output = directory / f"response-{number}.der"
        started = time.monotonic()
        try:
            process = subprocess.run(
                [sys.executable, "-I", str(Path(__file__).resolve()), "--worker", str(plan_path),
                 str(number-1), str(Path(tool).parents[1] / "share/collateral/ca-bundle.crt"), str(output)],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=14,
                env={"LANG": "C", "TZ": "UTC"}, check=True)
            entry.update(json.loads(process.stdout))
        except subprocess.TimeoutExpired:
            entry.update(http_status=0, result="timeout", received_bytes=None)
        except Exception:
            entry.update(http_status=0, result="transport_failed", received_bytes=None)
        entry["elapsed_seconds"] = time.monotonic() - started
        entry["after"] = health()
        entry["acquired_lower"] = before["lower"]
        entry["acquired_upper"] = entry["after"]["upper"]
        entry["state"] = "complete"
        if entry.get("result") == "raw_ocsp_captured":
            inspection = directory / f"inspection-{number}.json"
            subprocess.run([tool, "inspect", str(inspection), str(output), row["request_path"]],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True)
            entry["inspection"] = json.loads(inspection.read_text())
            if not entry["inspection"].get("der") or entry["inspection"].get("ocsp_status") != 0:
                output.unlink()
                entry["error_body_discarded"] = True
        save(ledger_path, {"state": "active", "maximum_requests": 6, "entries": entries})
        print(json.dumps({"request": number, "http_status": entry["http_status"],
                          "result": entry["result"]}), flush=True)
    save(ledger_path, {"state": "complete", "maximum_requests": 6, "entries": entries})
    print("collateral_requests=6 maximum_response_bytes=1048576 admission=false")


if __name__ == "__main__":
    if len(sys.argv) == 6 and sys.argv[1] == "--worker":
        worker(sys.argv[2], int(sys.argv[3]), sys.argv[4], sys.argv[5])
    else:
        assert len(sys.argv) == 4
        main(*sys.argv[1:])
