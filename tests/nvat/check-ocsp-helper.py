#!/usr/bin/env python3
"""Check static negative caches at an explicitly untrusted VM fixture clock."""
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time


def main():
    spec = json.loads(Path(sys.argv[1]).read_text())
    phase = sys.argv[2]
    assert phase in ("fresh", "cached", "expired"), "fixture_phase"
    clock_start = spec["fixture_epoch"] + (7260 if phase == "expired" else 60)
    assets = Path(spec["assets"])
    metadata = json.loads((assets / "metadata.json").read_text())
    evidence = (assets / "historical.json").read_text()
    count = 0
    for name, configured in spec["configured"].items():
        if phase == "expired" and name not in ("foreign", "der"):
            continue
        now = int(time.time())
        assert clock_start <= now <= clock_start + 60, "untrusted_fixture_clock_window"
        value = {
            "schema": "teeport.nvidia.request.v1", "request_id": "2" * 32,
            "evidence_sha256": hashlib.sha256(evidence.encode()).hexdigest(),
            "nonce": metadata["fixture_nonce"],
            "expected_devices": [metadata["fixture_device_serial"]],
            "policy_sha256": "1" * 64,
            "helper_sha256": hashlib.sha256(Path(configured["helper"]).read_bytes()).hexdigest(),
            "profile": "legacy-confidential-v1", "mode": "gpu-local-v4",
            "time": {"lower": now - 2, "upper": now + 5, "lease_end": now + 180},
            "evidence": evidence,
        }
        body = json.dumps(value, separators=(",", ":")).encode()
        if name in ("foreign", "der", "miss", "stale", "future"):
            config = json.loads(Path(configured["config"]).read_text())
            manifest = json.loads(Path(config["ocsp_cache"]["path"]).read_text())
            pair, = manifest["pairs"]
            if phase == "expired" or name == "stale":
                assert pair["acquired_lower"] + 3600 <= value["time"]["lower"], "fixture_not_expired"
            elif name == "future":
                assert pair["acquired_lower"] > value["time"]["upper"], "fixture_not_future"
            else:
                assert pair["acquired_upper"] <= value["time"]["lower"], "fixture_not_acquired"
                assert pair["acquired_lower"] + 3600 > value["time"]["lease_end"], "fixture_age_masks_gate"
        result = subprocess.run(
            [spec["launcher"], configured["helper"], configured["config"]],
            input=struct.pack(">I", len(body)) + body,
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30,
            env={"LANG": "C", "TZ": "UTC", "HTTP_PROXY": "not-for-helper"},
        )
        assert not result.stderr, "native_stderr"
        count += 1
        if name in ("malformed", "wrong-hash", "null", "aggregate"):
            assert result.returncode != 0 and not result.stdout, "invalid_cache_config_accepted"
            continue
        assert result.returncode == 0 and len(result.stdout) > 4, "helper_unavailable_" + name
        size, = struct.unpack(">I", result.stdout[:4])
        assert len(result.stdout) == size + 4 and size <= 1048576, "framing"
        reply = json.loads(result.stdout[4:])
        expected = dict(value)
        del expected["evidence"]
        expected["request_sha256"] = hashlib.sha256(body).hexdigest()
        expected["config_sha256"] = hashlib.sha256(Path(configured["config"]).read_bytes()).hexdigest()
        assert reply["context"] == expected, "context_binding"
        assert reply["schema"] == "teeport.nvidia.findings.v1", "schema"
        assert reply["admission"] is False and reply["gpu_requirements_established"] is False, "promotion"
        assert reply["cpu_gpu_relationship"] == "unknown", "relationship"
        assert reply["checks"]["revocation"] == "unknown", "revocation_promotion"
        assert value["time"]["lower"] <= reply["appraised_at_unix_seconds"] <= value["time"]["upper"], "actual_clock"
        assert all(reply["checks"][key] == "pass" for key in
                   ("signature", "chain", "nonce", "device_set", "time")), "historical_crypto"
        assert 0 <= reply["offline_ocsp_calls"] <= 64 and 0 <= reply["offline_rim_calls"] <= 64, "counts"
        if name in ("stale", "future") or phase == "expired":
            assert reply["code"] == "collateral_expired", "stale_cache_fallback"
            assert reply["full_local_verification_attempted"] is False and reply["offline_ocsp_calls"] == 0
        else:
            assert reply["full_local_verification_attempted"] is True and reply["offline_ocsp_calls"] > 0
            expected_code = {"empty": "verifier_unavailable", "miss": "verifier_unavailable",
                             "foreign": "signature_invalid", "der": "verifier_result_invalid"}[name]
            assert reply["code"] == expected_code, "cache_denial_" + name
    assert count == (2 if phase == "expired" else 10), "fixture_case_count"
    print("configured offline OCSP helper cases=" + str(count) +
          " admission=false fixture_clock=untrusted phase=" + phase)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FAIL configured_ocsp_" + type(error).__name__ + "_" + str(error))
        sys.exit(1)
