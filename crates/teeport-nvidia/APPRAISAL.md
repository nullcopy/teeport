# Authenticated local appraisal v2

`teeport.nvidia.appraisal-request.v2` and `teeport.nvidia.appraisal.v2` are
separate from diagnostic v1. The broker rejects attempts to promote diagnostics,
partial results, qualification results, or invented CC/DevTools passes into a
complete GPU result. The native helper never constructs route admission.

The input is an exact evidence array or a closed NVIDIA envelope with `arch`,
`evidence_list` and `nonce`. The envelope nonce must equal the trusted caller
challenge. An omitted per-device envelope nonce can be filled only from that
challenge. Both official SDK nonce comparisons and the signed SPDM request nonce
comparison remain mandatory. Echoed JSON is not proof of nonce binding.

Each device independently receives:

- Actual report-signature, production-root certificate path, signed nonce and
  exact expected-identity checks.
- Exact parser-derived driver and VBIOS RIM IDs. Unrelated configured RIMs cannot
  substitute. Every available RIM is independently signature/path/time checked,
  including when another required RIM is missing.
- The real pinned `LocalGpuVerifier`, with immutable offline RIM/OCSP adapters.
  Every required typed claim must pass; `Error::Ok` alone is not sufficient.
  Measurements, opaque mismatches, RIM version matches, secure boot and debug
  status are checked. SDK-derived secure boot/debug claims do not establish
  independent CC-On/DevTools-off state.
- Exact applicable revocation-pair coverage from the verified paths. The
  official GPU identity profile excludes the device leaf and trust anchor;
  RIM profiles check non-root certificates. This is not universal certificate
  GOOD status. Delegated responders retain their own revocation requirement.
- The earliest expiry across all device/RIM paths and verified OCSP/CRL,
  responder-path and freshness bounds. Every interval covers the entire UTC
  uncertainty and requested lease, strictly before expiry.

Missing `rim`, `revocation`, `secure_boot`, `debug_disabled`, whole-appraisal
`time`, `cc_on` and `devtools_disabled` predicates remain visible individually.
`ocsp_missing`, `rim_missing` and `cc_devtools_mapping_missing` distinguish the
available-input denials. A reference document's `verified` status means
signature/path/time only, never measurement match or revocation.

`nix/nvat/appraisal-config.nix` packages explicit administrator-selected,
hash-pinned public collateral. `nix/nvat/public-blackwell-rims.nix` provisions
the exact GB110 595.91.07 and G540 97.10.64.00.0C pair. Neither function enrolls
a route, creates approval, fetches runtime collateral or enables missing state
semantics. The worker remains networkless, immutable and one-shot.

## Regression checks

`nix/check-gpu-appraisal.nix` composes real SDK report/RIM/policy tests and the
signed delegated-responder CRL primitive tests. Its caller supplies the pinned
native SDK derivation. Containment/clock qualification is separate; the existing
diagnostic helper VM and broker tests remain applicable, not implicit passes.

For an existing SDK build tree, `tests/nvat/run-appraisal-native.py` takes
explicit source/build/assets/output paths and an optional historical VBIOS XML.
It can also read a private offline capture plus the two exact public Blackwell
RIM responses. Only fixed summaries/counts/codes are emitted, not evidence,
keys, nonce values or identities. The capture mode checks omitted nonce handling
and wrong-challenge rejection through the actual SDK. It does not collect live
evidence, use credentials, infer freshness/route approval, or perform inference.

Complete GPU appraisal still needs applicable authentic revocation collateral
and an independently reviewed exact signed CC-On/DevTools-off mapping with
matching production evidence. CPU-GPU attachment and serving-path assurance
are separate properties and cannot waive those GPU requirements.
