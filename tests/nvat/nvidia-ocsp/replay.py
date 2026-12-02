#!/usr/bin/env python3
"""Historical authentication diagnostics only: no network and no clock health claim."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def main(tool, immutable, corpus):
    immutable, corpus = Path(immutable), Path(corpus)
    ledger = json.loads((corpus / "ledger.json").read_text())
    assert len(ledger["entries"]) == 6 and ledger["maximum_requests"] == 6
    helper_sha = sha(Path(tool).read_bytes())
    policy_sha = sha(b"historical-public-ocsp-authentication-only;admission=false")
    with tempfile.TemporaryDirectory(prefix="nvidia-public-ocsp-") as work:
        work = Path(work)
        for entry in ledger["entries"]:
            number = entry["number"]
            manifest = immutable / f"manifest-{number}.json"
            operation = dict(entry["historical_operation"])
            for clock in entry["verification_clock"].values():
                assert clock["healthy"] and operation["lower"] <= clock["lower"]
                assert clock["upper"] <= operation["upper"]
            assert entry["acquired_upper"] <= operation["lower"]
            assert operation["lease_end"] - operation["upper"] == 180
            assert operation["lease_end"] < entry["acquired_lower"] + 3600
            operation["manifest_sha256"] = sha(manifest.read_bytes())
            operation["helper_sha256"] = helper_sha
            operation["policy_sha256"] = policy_sha
            operation["config_sha256"] = sha(json.dumps({
                "manifest_sha256": operation["manifest_sha256"], "policy_sha256": policy_sha,
                "helper_sha256": helper_sha, "purpose": "historical-authentication-only",
            }, sort_keys=True, separators=(",", ":")).encode())
            operation.pop("request_sha256", None)
            operation["request_sha256"] = sha(json.dumps(operation, sort_keys=True,
                                                         separators=(",", ":")).encode())
            op_path = work / f"operation-{number}.json"
            op_path.write_text(json.dumps(operation, sort_keys=True, separators=(",", ":")))
            subprocess.run([tool, "verify", str(immutable), str(manifest), str(op_path), str(entry["index"])],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
            result = json.loads(Path(str(op_path) + ".result.json").read_text())
            assert result["production_cache_authenticated"] is False and result["failure"] == 8
            assert result["nonce_matches"] is False and result["response_valid"] is False
            assert result["status"] == 2 and result["admission"] is False
            assert all(result[name] == 0 for name in ("this_update", "next_update_bound", "produced_at"))
            inspection = work / f"inspection-{number}.json"
            subprocess.run([tool, "inspect", str(inspection), str(immutable / f"response-{number}.der"),
                            str(immutable / f"request-{number}.der")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=True, timeout=5)
            diagnostic = json.loads(inspection.read_text())
            assert diagnostic == entry["inspection"]
            assert diagnostic["certificate_status"] == 0 and diagnostic["nonce_check"] == 1
            assert diagnostic["signer_has_key_usage"] and diagnostic["signer_digital_signature"]
            assert diagnostic["signer_ocsp_signing_eku"] and diagnostic["signer_nocheck_count"] == 0
    print("historical_nvidia_ocsp_responder_policy_denials=6 nonce_matches=6 good_statuses=6 admission=false")


if __name__ == "__main__":
    assert len(sys.argv) == 4
    main(*sys.argv[1:])
