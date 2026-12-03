#!/usr/bin/env python3
"""Explicit bounded public NVIDIA collateral acquisition; no Venice or inference."""
import argparse
import hashlib
import http.client
import importlib.util
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlsplit

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("bounded_ocsp", HERE / "nvidia-ocsp/acquire.py")
ocsp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ocsp)
OCSP_LIMIT, CRL_LIMIT = 16, 12
CRL_URL = re.compile(r"https?://crl[.]ndis[.]nvidia[.]com/crl/[A-Za-z0-9_.-]+[.]crl")


def write(path, value):
    ocsp.save(path, value)


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def get_worker(url, ca_file, output):
    assert CRL_URL.fullmatch(url)
    parsed = urlsplit(url)
    port = 443 if parsed.scheme == "https" else 80
    counter = [0]
    connection = None
    result = {"http_status": 0, "result": "network_failed", "received_bytes": 0}
    try:
        addresses = [a for a in socket.getaddrinfo(parsed.hostname, port, type=socket.SOCK_STREAM)
                     if ocsp.public_unicast(a[4][0])]
        addresses.sort(key=lambda a: a[0] != socket.AF_INET)
        assert addresses
        address = addresses[0][4]
        if parsed.scheme == "https":
            context = ssl.create_default_context(cafile=ca_file)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            connection = http.client.HTTPSConnection(parsed.hostname, port, timeout=10, context=context)
        else:
            connection = http.client.HTTPConnection(parsed.hostname, port, timeout=10)
        connection._create_connection = lambda _address, timeout, source_address: socket.create_connection(
            address[:2], timeout=timeout, source_address=source_address)

        class Response(http.client.HTTPResponse):
            def __init__(self, sock, *args, **kwargs):
                super().__init__(ocsp.LimitedSocket(sock, counter), *args, **kwargs)

        connection.response_class = Response
        connection.request("GET", parsed.path, headers={"Connection": "close"})
        response = connection.getresponse()
        result["http_status"] = response.status
        if response.status == 200:
            raw = response.read(ocsp.LIMIT + 1)
            assert 0 < len(raw) <= ocsp.LIMIT
            Path(output).write_bytes(raw)
            os.chmod(output, 0o600)
            result.update(result="raw_collateral_captured", response_bytes=len(raw),
                          response_sha256=hashlib.sha256(raw).hexdigest())
        elif response.status in (301, 302, 307, 308):
            location = response.getheader("Location", "")
            result["result"] = "redirect_body_discarded"
            # A locator only, never issuer/scope/status authority.
            if CRL_URL.fullmatch(location) and location.startswith("https://"):
                result["public_locator"] = location
        else:
            result["result"] = "http_error_body_discarded"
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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--directory", type=Path, required=True)
    parser.add_argument("--tool", type=Path, required=True)
    parser.add_argument("--clock", type=Path, required=True)
    parser.add_argument("--ca-file", type=Path, required=True)
    parser.add_argument("--phase", choices=["ocsp", "responder-ocsp", "crl", "crl-extra"], required=True)
    parser.add_argument("--candidate-crl-url", action="append", default=[])
    args = parser.parse_args()
    directory = args.directory.resolve()
    assert directory.is_dir() and directory.stat().st_mode & 0o077 == 0
    prepared = json.loads((directory / "prepared.json").read_text())
    assert prepared["schema"] == "teeport.nvidia.public-collateral-plan.v1"
    assert prepared["sdk_revision"] == ocsp.REVISION
    assert prepared["ocsp_endpoint"] == "https://ocsp.ndis.nvidia.com"
    assert len(prepared["pairs"]) <= OCSP_LIMIT
    ledger_path = directory / f"{args.phase}-ledger.json"
    with open(ledger_path, "xb") as stream:
        stream.write(b'{"state":"reserved"}')
    previous = prepared["clock"]["sample"]

    def health():
        nonlocal previous
        p = subprocess.run([str(args.clock), previous], stdout=subprocess.PIPE,
                           stderr=subprocess.DEVNULL, timeout=3, check=True,
                           env={"LANG": "C", "TZ": "UTC"})
        value = json.loads(p.stdout)
        assert value["healthy"]
        previous = value["sample"]
        return value

    def immutable(path):
        result = subprocess.run(["nix-store", "--add-fixed", "sha256", str(path)],
                                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=20)
        return {"path": result.stdout.decode().strip(), "sha256": sha(path)}

    rows = []
    earlier_crl = json.loads((directory / "crl-ledger.json").read_text())["entries"] \
        if args.phase == "crl-extra" else []
    if earlier_crl:
        previous = earlier_crl[-1]["after"]["sample"]

    def request(command, metadata):
        before = health()
        row = dict(metadata, state="started", before=before)
        rows.append(row)
        write(ledger_path, {"state": "active", "maximum_ocsp_posts": OCSP_LIMIT,
                           "maximum_crl_gets": CRL_LIMIT, "entries": rows})
        started = time.monotonic()
        try:
            response = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                      timeout=14, check=True, env={"LANG": "C", "TZ": "UTC"})
            row.update(json.loads(response.stdout))
        except subprocess.TimeoutExpired:
            row.update(result="timeout", http_status=0)
        except Exception:
            row.update(result="transport_failed", http_status=0)
        row.update(state="complete", after=health(), elapsed_seconds=time.monotonic()-started)
        row["acquired_lower"] = before["lower"]
        row["acquired_upper"] = row["after"]["upper"]
        write(ledger_path, {"state": "active", "maximum_ocsp_posts": OCSP_LIMIT,
                           "maximum_crl_gets": CRL_LIMIT, "entries": rows})
        print(json.dumps({"request": len(rows), "phase": args.phase,
                          "http_status": row["http_status"], "result": row["result"]}), flush=True)
        return row

    if args.phase in ("ocsp", "responder-ocsp"):
        plan = []
        for pair in prepared["pairs"]:
            if args.phase == "responder-ocsp" and pair["role"] != "delegated_responder":
                continue
            index = pair["index"]
            path = directory / f"{index}-request.der"
            assert sha(path) == pair["request_sha256"]
            plan.append(dict(pair, endpoint="https://ocsp.ndis.nvidia.com/", method="POST",
                             request_path=str(path)))
        plan_path = directory / "transport-plan.json"
        write(plan_path, plan)
        if args.phase == "responder-ocsp":
            prior = json.loads((directory / "ocsp-ledger.json").read_text())["entries"]
            assert len(prior) + len(plan) <= OCSP_LIMIT and len(plan) == 1
            manifest = json.loads((directory / "cache-with-crls.json").read_text())
        else:
            manifest = {"schema": "teeport.nvidia.ocsp-cache.v2", "pairs": [], "responder_crls": []}
        for number, pair in enumerate(plan):
            output = directory / f"{pair['index']}-response.der"
            row = request([sys.executable, "-I", str(HERE / "nvidia-ocsp/acquire.py"),
                "--worker", str(plan_path), str(number), str(args.ca_file), str(output)],
                {"pair": pair["index"], "endpoint_role": prepared["endpoint_source"]})
            if row["result"] == "raw_ocsp_captured":
                manifest["pairs"].append({
                    **{k: pair[k] for k in ("subject_sha256", "issuer_sha256", "nonce_sha256")},
                    "request": immutable(pair["request_path"]), "response": immutable(output),
                    "acquired_lower": row["acquired_lower"], "acquired_upper": row["acquired_upper"],
                })
        write(directory / ("cache-with-crls.json" if args.phase == "responder-ocsp" else "cache.json"), manifest)
    else:
        verification = json.loads((directory / "verification.json").read_text())
        candidates = {}
        for row in verification["results"]:
            for role in ("signer_cdp_candidates", "subject_cdp_candidates", "issuer_cdp_candidates"):
                for url in row[role]:
                    if CRL_URL.fullmatch(url):
                        candidates.setdefault(url, []).append({"pair": row["index"], "source_role": role})
        for url in args.candidate_crl_url:
            assert CRL_URL.fullmatch(url)
            candidates.setdefault(url, []).append({
                "source_role": "explicit_administrator_locator_hypothesis_not_authority"
            })
        queue = list(candidates)
        current_manifest = directory / "cache-with-crls.json"
        downloaded = [Path(p["crl"]["path"]) for p in json.loads(current_manifest.read_text())["responder_crls"]] \
            if earlier_crl else []
        visited = {entry["url"] for entry in earlier_crl}
        while queue and len(rows) + len(earlier_crl) < CRL_LIMIT:
            url = queue.pop(0)
            if url in visited:
                continue
            visited.add(url)
            output = directory / f"crl-{len(rows)+len(earlier_crl)}.der"
            row = request([sys.executable, "-I", str(Path(__file__).resolve()),
                           "--get-worker", url, str(args.ca_file), str(output)],
                          {"url": url, "candidates": candidates[url]})
            if row["result"] == "raw_collateral_captured":
                downloaded.append(output)
            location = row.get("public_locator")
            if location and location not in visited:
                candidates.setdefault(location, candidates[url])
                queue.append(location)
        manifest = json.loads((directory / "cache.json").read_text())
        proofs = {}
        for pair in prepared["pairs"]:
            for output in downloaded:
                result = directory / "crl-issuer-result.json"
                subprocess.run([str(args.tool), "crl-issuer",
                    str(directory / f"{pair['index']}-issuer.pem"), str(output), str(result)],
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=3)
                match = json.loads(result.read_text())
                if match["issuer_signature_matches"]:
                    issuer = pair["issuer_sha256"]
                    if issuer not in proofs or match["this_update"] > proofs[issuer][0]:
                        proofs[issuer] = (match["this_update"], output)
        manifest["responder_crls"] = [
            {"issuer_sha256": issuer, "crl": immutable(record[1])}
            for issuer, record in proofs.items()
        ]
        write(directory / "cache-with-crls.json", manifest)
    write(ledger_path, {"state": "complete", "maximum_ocsp_posts": OCSP_LIMIT,
                       "maximum_crl_gets": CRL_LIMIT, "maximum_response_bytes": ocsp.LIMIT,
                       "entries": rows, "admission": False})
    print(json.dumps({"phase": args.phase, "requests": len(rows), "admission": False}), flush=True)


if __name__ == "__main__":
    if len(sys.argv) == 5 and sys.argv[1] == "--get-worker":
        get_worker(*sys.argv[2:])
    else:
        main()
