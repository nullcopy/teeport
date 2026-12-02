#!/usr/bin/env python3
"""Offline audit of two transport denials; not a CRL authentication test."""
import json
from pathlib import Path

root = Path(__file__).resolve().parent
ledger = json.loads((root / "ledger.json").read_text())
required_checks = {
    "exact_der", "issuer_dn_aki_signature", "issuer_crl_sign_key_usage", "critical_extensions",
    "complete_base_direct_crl", "idp_scope_reasons_applicable",
    "this_update_and_next_update_whole_lease", "issuer_path_whole_lease", "responder_serial_absence",
}
assert ledger["state"] == "complete" and ledger["maximum_requests"] == 2
assert len(ledger["entries"]) == 2
assert [entry["url"] for entry in ledger["entries"]] == [
    "http://crl.ndis.nvidia.com/crl/l1-root.crl",
    "http://crl.ndis.nvidia.com/crl/l2-gh100.crl",
]
for number, entry in enumerate(ledger["entries"], 1):
    assert entry["number"] == number and entry["method"] == "GET"
    assert entry["http_status"] == 301 and entry["result"] == "redirect_denied_body_discarded"
    assert entry["state"] == "complete" and entry["elapsed_seconds"] <= 15
    assert 0 <= entry["received_bytes"] <= 1048576
    assert entry["response_bytes"] == 0 and entry["response_sha256"] is None
    assert not entry["retained_crl_der"] and not entry["revocation_proof_established"]
    assert entry["clock"]["before"]["healthy"] and entry["clock"]["after"]["healthy"]
    assert entry["acquired_lower"] == entry["clock"]["before"]["lower"]
    assert entry["acquired_upper"] == entry["clock"]["after"]["upper"]
    assert set(entry["checks"]) == required_checks
    assert all(reason == "not_evaluated_no_crl_der" for reason in entry["checks"].values())
assert sum(entry["received_bytes"] for entry in ledger["entries"]) <= 2097152
assert not list(root.rglob("*.der"))
print("crl_transport_denials=2 retained_der=0 revocation_proofs=0 admission=false")
