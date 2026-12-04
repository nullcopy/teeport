#!/usr/bin/env python3
"""Exercise real private offline appraisals; print only fixed test summaries."""
import argparse
import base64
import copy
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import time


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--launcher", required=True)
    parser.add_argument("--helper", required=True)
    parser.add_argument("--assets", type=Path, required=True)
    args = parser.parse_args()
    assets = args.assets
    metadata = json.loads((assets / "metadata.json").read_text())
    historical = (assets / "historical.json").read_text()
    fingerprint = hashlib.sha256(Path(args.helper).read_bytes()).hexdigest()
    config_hash = hashlib.sha256((assets / "config.json").read_bytes()).hexdigest()
    count = 0

    def invoke(value=None, raw=None, config=None, valid=True, frame=None):
        nonlocal count
        body = raw if raw is not None else json.dumps(value, separators=(",", ":")).encode()
        wire = frame if frame is not None else struct.pack(">I", len(body)) + body
        result = subprocess.run(
            [args.launcher, args.helper, config or str(assets / "config.json")],
            input=wire, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=30,
            env={"LANG": "C", "TZ": "UTC", "SYNTHETIC_SECRET": "not-for-helper",
                 "HTTP_PROXY": "not-for-helper", "RUST_LOG": "not-for-helper"},
        )
        assert not result.stderr, "native_stderr"
        count += 1
        if not valid:
            assert result.returncode != 0 and not result.stdout, "invalid_request_accepted"
            return None
        assert result.returncode == 0 and len(result.stdout) > 4, "helper_unavailable"
        length, = struct.unpack(">I", result.stdout[:4])
        assert length <= 1024 * 1024 and len(result.stdout) == 4 + length, "reply_framing"
        response = json.loads(result.stdout[4:])
        appraisal = value and value.get("schema") == "teeport.nvidia.appraisal-request.v2"
        expected_schema = "teeport.nvidia.appraisal.v2" if appraisal else "teeport.nvidia.findings.v1"
        assert response["schema"] == expected_schema, "reply_schema"
        context = dict(value)
        del context["evidence"]
        context["request_sha256"] = hashlib.sha256(body).hexdigest()
        context["config_sha256"] = config_hash
        assert response["context"] == context, "context_not_bound"
        assert response["admission"] is False, "findings_became_admission"
        assert response["gpu_requirements_established"] is False, "unsupported_state_accepted"
        return response

    def request(evidence=historical, nonce=None, mode="gpu-local-v4"):
        now = int(time.time())
        return {
            "schema": "teeport.nvidia.request.v1",
            "request_id": "2" * 32,
            "evidence_sha256": hashlib.sha256(evidence.encode()).hexdigest(),
            "nonce": nonce or metadata["fixture_nonce"],
            "expected_devices": [metadata["fixture_device_serial"]],
            "policy_sha256": "1" * 64, "helper_sha256": fingerprint,
            "profile": "legacy-confidential-v1", "mode": mode,
            "time": {"lower": now - 2, "upper": now + 5, "lease_end": now + 180},
            "evidence": evidence,
        }

    good = request()
    response = invoke(good)
    for name in ("signature", "chain", "nonce", "device_set", "time"):
        assert response["checks"][name] == "pass", "historical_crypto_positive_missing"
    assert response["code"] == "verifier_unavailable", "missing_ocsp_not_closed"
    assert response["offline_ocsp_calls"] > 0, "full_local_api_not_exercised"
    assert response["full_local_verification_attempted"] is True, "full_local_api_not_attempted"
    assert response["report_chain_validity"]["not_before"] <= good["time"]["lower"]
    assert response["report_chain_validity"]["not_after"] > good["time"]["lease_end"]
    for name in ("revocation", "rim", "cc_on", "devtools_disabled"):
        assert response["checks"][name] == "unknown", "missing_check_fabricated"

    v2 = request()
    v2["schema"] = "teeport.nvidia.appraisal-request.v2"
    appraisal = invoke(v2)
    assert len(appraisal["devices"]) == 1, "appraisal_device_set"
    device = appraisal["devices"][0]
    assert device["identity"] == metadata["fixture_device_serial"], "appraisal_identity"
    for name in ("signature", "chain", "nonce", "device_set"):
        assert device["checks"][name] == "pass", "appraisal_report_authentication"
    assert device["code"] == "rim_missing" and device["validity"] is None, "missing_rim_promoted"
    assert set(device["missing_predicates"]) == {
        "revocation", "rim", "secure_boot", "debug_disabled", "cc_on", "devtools_disabled", "time"
    }, "appraisal_missing_predicates"
    assert [r["id"] for r in device["references"]] == [
        "NV_GPU_DRIVER_GH100_590.12", "NV_GPU_VBIOS_G520_0200_885_9600A50001"
    ], "appraisal_rim_ids_not_parser_derived"
    # A missing JSON envelope nonce does not replace the signed nonce check.
    omitted = json.loads(historical)
    del omitted[0]["nonce"]
    without_echo = request(json.dumps(omitted, separators=(",", ":")))
    without_echo["schema"] = "teeport.nvidia.appraisal-request.v2"
    assert invoke(without_echo)["devices"][0]["checks"]["nonce"] == "pass", "signed_nonce_not_checked"
    without_echo["nonce"] = "f" * 64
    denied = invoke(without_echo)["devices"][0]
    assert denied["code"] == "nonce_mismatch" and denied["checks"]["nonce"] == "unknown", "nonce_echo_bypass"

    raw = json.loads(historical)
    damaged = copy.deepcopy(raw)
    signature = bytearray(base64.b64decode(damaged[0]["evidence"], validate=True))
    signature[-1] ^= 1
    damaged[0]["evidence"] = base64.b64encode(signature).decode()
    response = invoke(request(json.dumps(damaged, separators=(",", ":"))))
    assert response["code"] == "signature_invalid", "signature_mutation_accepted"
    damaged = copy.deepcopy(raw)
    chain = base64.b64decode(damaged[0]["certificate"], validate=True)
    chain += b"\n" + (assets / "unrelated-negative.pem").read_bytes()
    damaged[0]["certificate"] = base64.b64encode(chain).decode()
    response = invoke(request(json.dumps(damaged, separators=(",", ":"))))
    assert response["code"] == "chain_untrusted", "unrelated_chain_member_accepted"

    wrong_nonce = "f" * 64
    damaged = copy.deepcopy(raw)
    damaged[0]["nonce"] = wrong_nonce
    response = invoke(request(json.dumps(damaged, separators=(",", ":")), wrong_nonce))
    assert response["code"] == "nonce_mismatch", "echo_nonce_substituted_for_signed_nonce"

    value = request()
    value["expected_devices"] = ["0"]
    response = invoke(value)
    assert response["code"] == "gpu_state_unacceptable", "wrong_device_accepted"
    response = invoke(request(json.dumps(raw + raw, separators=(",", ":"))))
    assert response["code"] == "gpu_state_unacceptable", "surplus_device_accepted"

    for field, wrong in (
        ("evidence_sha256", "0" * 64), ("helper_sha256", "0" * 64),
        ("policy_sha256", "0" * 64), ("profile", "other"),
    ):
        value = request()
        value[field] = wrong
        invoke(value, valid=False)
    value = request()
    value["time"]["lower"] += 600
    value["time"]["upper"] += 600
    value["time"]["lease_end"] += 600
    invoke(value, valid=False)
    value = request()
    value["expected_devices"] *= 2
    invoke(value, valid=False)
    body = json.dumps(request(), separators=(",", ":")).encode()
    invoke(raw=body[:-1] + b',"request_id":"' + b"3" * 32 + b'"}', valid=False)
    invoke(raw=b"{}", valid=False)
    invoke(request(), config=str(assets / "metadata.json"), valid=False)
    value = request()
    body = json.dumps(value, separators=(",", ":")).encode()
    frame = struct.pack(">I", len(body)) + body
    for malformed in (b"", struct.pack(">I", 8388609), frame[:-1], frame + b"x"):
        invoke(frame=malformed, valid=False)
    # The historical NVIDIA device token is not authenticated without its frozen signing key.
    detached = json.loads((assets / "historical-nras.json").read_text())
    tokens = list(detached[1].values())
    response = invoke(request(json.dumps(tokens), mode="nras-device-v4"))
    assert response["code"] == "chain_untrusted", "historical_key_not_pinned"
    assert response["checks"]["signature"] == "unknown", "unverified_jwt_claimed_authenticated"

    def jwt_header(header):
        encoded = base64.urlsafe_b64encode(header).rstrip(b"=").decode()
        return json.dumps([encoded + ".e30.AAAA"])

    response = invoke(request(jwt_header(b'{"alg":"none","kid":"fixture"}'),
                              mode="nras-device-v4"))
    assert response["code"] == "algorithm_unsupported", "none_algorithm_accepted"
    response = invoke(request(jwt_header(b'{"alg":"HS256","kid":"fixture"}'),
                              mode="nras-device-v4"))
    assert response["code"] == "algorithm_unsupported", "hmac_algorithm_accepted"
    for header in (
        b'{"alg":"ES384","kid":"fixture","jku":"https://untrusted.invalid/"}',
        b'{"alg":"ES384","kid":"fixture","x5u":"https://untrusted.invalid/"}',
        b'{"alg":"ES384","kid":"fixture","crit":["unsupported"]}',
        b'{"alg":"ES384","kid":"fixture","\\u006bid":"other"}',
    ):
        response = invoke(request(jwt_header(header), mode="nras-device-v4"))
        assert response["code"] == "evidence_malformed", "hostile_header_accepted"
    print("offline appraiser cases=" + str(count) +
          " real_signature_chain_nonce_device_time=pass missing_ocsp=closed admission=false")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print("FAIL offline_appraiser_" + type(error).__name__)
        sys.exit(1)
