#!/usr/bin/env python3
"""Authenticate captured public DER using the unchanged production cache."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def sha(data):
    return hashlib.sha256(data).hexdigest()


def run(tool, clock, immutable, corpus):
    corpus, immutable = Path(corpus), Path(immutable)
    ledger = json.loads((corpus / "ledger.json").read_text())
    prepared = json.loads((corpus / "prepared.json").read_text())
    previous = ledger["entries"][-1]["after"]["sample"]

    def health():
        nonlocal previous
        result = subprocess.run([clock, previous], capture_output=True, check=True, timeout=3,
                                env={"LANG": "C", "TZ": "UTC"})
        value = json.loads(result.stdout)
        assert value["healthy"]
        previous = value["sample"]
        return value

    results = []
    policy = {"schema": "teeport.nvidia.public-ocsp-policy.v1",
              "purpose": "public-collateral-authentication-only", "admission": False}
    policy_sha = sha(json.dumps(policy, separators=(",", ":"), sort_keys=True).encode())
    helper_sha = sha(Path(tool).read_bytes())
    for entry in ledger["entries"]:
        number = entry["number"]
        before = health()
        manifest = immutable / f"manifest-{number}.json"
        manifest_sha = sha(manifest.read_bytes())
        config = {"manifest_sha256": manifest_sha, "policy_sha256": policy_sha,
                  "helper_sha256": helper_sha, "purpose": policy["purpose"]}
        config_sha = sha(json.dumps(config, separators=(",", ":"), sort_keys=True).encode())
        context = {
            "schema": "teeport.nvidia.public-ocsp-diagnostic-request.v1",
            "fixture_sha256": prepared["fixture_sha256"],
            "sdk_revision": prepared["sdk_revision"],
            "raw_request_sha256": entry["request_sha256"],
            "raw_response_sha256": entry["response_sha256"],
            "subject_sha256": entry["subject_sha256"], "issuer_sha256": entry["issuer_sha256"],
            "nonce_sha256": entry["nonce_sha256"], "endpoint": entry["endpoint"],
            "config_sha256": config_sha, "policy_sha256": policy_sha, "helper_sha256": helper_sha,
            "manifest_sha256": manifest_sha,
            "lower": before["lower"] - 1, "upper": before["upper"] + 5,
            "lease_end": before["upper"] + 185,
        }
        serialized = json.dumps(context, sort_keys=True, separators=(",", ":")).encode()
        operation = dict(context, request_sha256=sha(serialized))
        path = corpus / f"operation-{number}.json"
        path.write_text(json.dumps(operation, sort_keys=True, separators=(",", ":")))
        os.chmod(path, 0o600)
        subprocess.run([tool, "verify", str(immutable), str(manifest), str(path), str(entry["index"])],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5,
                       env={"LANG": "C", "TZ": "UTC"})
        after = health()
        assert operation["lower"] <= after["lower"] and after["upper"] <= operation["upper"]
        result = json.loads(Path(str(path) + ".result.json").read_text())
        if result["production_cache_authenticated"]:
            assert result["status"] == 0 and result["nonce_matches"] and result["response_valid"]
            assert result["next_update_bound"] > operation["lease_end"]
        results.append({"number": number, "operation": operation, "result": result,
                        "before": before, "after": after})
        print(json.dumps({"request": number, "production_cache_authenticated":
                          result["production_cache_authenticated"], "failure": result["failure"],
                          "admission": False}), flush=True)
    path = corpus / "verification.json"
    path.write_text(json.dumps(results, sort_keys=True, separators=(",", ":")))
    path.chmod(0o600)
    print("production_cache_positive_count=" +
          str(sum(x["result"]["production_cache_authenticated"] for x in results)) + " admission=false")


if __name__ == "__main__":
    assert len(sys.argv) == 5
    run(*sys.argv[1:])
