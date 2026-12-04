# NVIDIA CC and DevTools claim mapping

## Disposition

NVAT 2.1.0 at `14ac893d93b2a9e233bbade7971d51750ffeadd8` does not establish
the required independent **CC-On** and **DevTools-off** predicates through its
serialized V4 claims. Both remain **unknown; admission denies**. This finding
does not approve a route, establish current device state, or change the legacy
assumption that Venice does not actively tamper with traffic.

## Pinned SDK semantics

All source links below identify the same immutable NVIDIA SDK commit.

| Source | Established behavior |
| --- | --- |
| [Opaque identifiers](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/include/nv_attestation/gpu/spdm/gpu_opaque_data_parser.hpp#L31-L62) | Opaque ID **34** is `OPAQUE_DATA_VERSION`; ID **36** is `FEATURE_FLAG`. These IDs are not SPDM measurement indices. |
| [Feature enum](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/include/nv_attestation/gpu/evidence.h#L99-L104) and [decoding](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/evidence.cpp#L624-L654) | Little-endian enum values are **0 = MPT**, **1 = SPT**, **2 = PPCIE**. They are not independent CC/DevTools bits. Unknown values stringify as `invalid`. |
| [Mode extraction](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/verify.cpp#L437-L459) and [version handling](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/spdm/gpu_opaque_data_parser.cpp#L211-L249) | Feature-mode extraction requires opaque major version ≥1. Legacy data uses ID 34; versioned data uses the header major. The [supported maximum is 2](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/include/nv_attestation/gpu/spdm/gpu_opaque_data_parser.hpp#L125-L138); higher majors deny. Opaque version and claims version are different domains. |
| [V4 fields](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/include/nv_attestation/gpu/claims.h#L50-L96) and [serialization](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/claims.cpp#L204-L255) | No explicit CC-On/DevTools-off pair is defined. Internal `m_mode` is not serialized. |
| [Measurement-result assignment](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/verify.cpp#L417-L425) | Matching reference measurements produces `secboot:true` and `dbgstat:"disabled"`. These do not independently establish the two required configuration predicates. |
| [NVML structures](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/nvml_client.cpp#L50-L62) and [CC query](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/nvml_client.cpp#L251-L260) | NVML exposes separate `ccFeature` and `devToolsMode` fields. Host-query values are not thereby bound to a signed report. |

The actual evidence-verification path verifies the
[report signature](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/evidence.cpp#L332-L375),
compares the [signed request nonce with the evidence nonce](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/evidence.cpp#L252-L269),
and compares the [evidence nonce with the caller's expected nonce](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/evidence.cpp#L673-L683).
Deserializing claims or accepting a provider boolean does not perform those
checks. Certificate trust, validity, revocation, reference verification and
required result predicates remain separate obligations.

## Reproducible fixture observations

These are structural observations of unmodified public fixtures, not new
positive authentication results or current-device evidence. Retrieve the files
at the pinned commit and verify their exact-byte SHA-256 before inspection.

| Fixture | SHA-256 |
| --- | --- |
| [Hopper driver-590 report](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/unit-tests/testdata/evidence_hopper_590_12.json) | `81f93aaa4774bca5c773146cd3e189bc061eb0088fc801d7921cc8fb04dc42c1` |
| [Blackwell FSP CMW](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/unit-tests/testdata/sample_attestation_data/blackwell_fsp_evidence.cmw.json) | `4b2c3613a9c3485e69fbbaa2dcb1f0a4663fbc7440cbcc379f336f287e4ef7c9` |

Decode Hopper's `evidence` as base64 and the CMW's embedded report as base64url,
without modifying the decoded bytes. The
[SPDM request is 37 bytes](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/include/nv_attestation/spdm/spdm_req.hpp#L32-L39).
Use the pinned [response layout](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/spdm/spdm_resp.cpp#L107-L178)
and [measurement-block layout](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/spdm/spdm_measurement_records.cpp#L83-L138)
to inspect indices, types, lengths and raw values. Parsing alone does not verify
a signature.

- **Hopper:** the report is 4,274 bytes, SPDM 1.1, with 64 measurement blocks.
  Every block has type `0x01` and a 48-byte digest; no raw configuration bitfield
  is present. Opaque ID 34 contains `01 00` (version 1); ID 36 contains `02 00`
  (`PPCIE`). The SDK's [fixture tests](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/unit-tests/gpu/evidence_test.cpp#L164-L199)
  expect version 1 and `PPCIE`.
- **Blackwell:** the embedded report is 2,017 bytes with 52 measurement blocks.
  Raw configuration examples are wire index 1, type `0x83`, value `00 00 00 01`;
  wire index 18, type `0x82`, value `00`; and wire index 44, type `0x83`,
  sixteen zero bytes. No established CC/DevTools bit interpretation follows
  from these values. The SDK's [measurement accessor](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/evidence.cpp#L604-L614)
  uses **wire index minus one**.

The official [opaque-format specification](https://docs.nvidia.com/attestation/specs/latest/opaque-data-format.html#datavaluetype-value-type)
defines bit 7 as raw/digest and categories `0x02` as hardware configuration,
`0x03` as firmware configuration, and `0x05` as device mode. These classify
payloads; they do not define architecture-specific CC/DevTools payload bits.
The [GPU Claims guide](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html#version-4-0)
does not supply the missing independent pair. These documentation URLs are
mutable references, not replacements for the pinned source evidence.

## Required mapping evidence

Acceptance requires all of:

1. NVIDIA-authoritative architecture/firmware/driver/version-specific definitions
   locating **each** required state in signed evidence: identifier/index domain,
   payload length, endianness, masks or enum values, reserved bits, and behavior
   for absent, unknown or unsupported versions.
2. Authentic corresponding reports and reference material demonstrating those
   meanings, with established signature coverage and nonce binding. Mutated
   claims, unsigned JSON, host-query echoes and invented positive fixtures do
   not establish the mapping.
3. Independent review and explicit human approval of any source-derived mapping
   artifact, its immutable inputs and its precise policy scope.

Until those requirements are met, neither a successful signature nor matching
measurements permits replacing unknown CC/DevTools state with a favorable value.

## Scoped measurement implication

NVIDIA's R590/R595 release documentation describes DevTools mode as causing
attestation failure. That is a lead for a scoped, reviewed production-RIM
implication, not a universal mapping from `secboot`, `dbgstat`, or a feature enum.
The retained Hopper 590.12 fixture does not establish the documented
590.48.01 scope. SPT, MPT and PPCIE remain distinct mode values; none is accepted
as an independent CC-On/DevTools-off pair.

The public Blackwell RIM pair provisioned by
`nix/nvat/public-blackwell-rims.nix` is exact driver GB110 595.91.07 and VBIOS
G540/0216/887/97.10.64.00.0C. Signature, path and time authentication of those
documents does not by itself approve a state implication. Acceptance still
requires the authoritative architecture/version scope, authentic matching
reports, reference measurement and revocation appraisal, and independent
mapping review. No scoped mapping is enabled in appraisal v2.
