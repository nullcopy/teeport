# Native helper constraints

The pin is NVAT 2.1.0 at
`14ac893d93b2a9e233bbade7971d51750ffeadd8`. A native library build is not an
admission decision. The C++ API is the qualification surface; the official Rust
FFI/bindgen package is not part of this helper interface.

## Supplied evidence and native logging

Use `GpuEvidenceSourceFromJsonString::create` and `get_evidence` with an explicit
32-byte nonce. The input is an array of `{arch,nonce,evidence,certificate}`;
`evidence` and `certificate` are base64, and `nonce` is hex. This path does not
call the NVML/Corelib collectors. The Venice outer `{arch,nonce,evidence_list}`
is not the same encoding. A bounded, duplicate-rejecting envelope adapter must
reject conflicting inner/top-level nonces and architectures before conversion.
Echo equality does not authenticate a challenge.

Initialize once with an explicit `SdkOptions::logger` whose `should_log` always
returns false; its `log` and `flush` must discard their inputs. A null logger
selects the upstream debug console logger. Leave the observer empty. Disable
the Rust logging feature if Rust bindings are added; that feature alone does not
disable the native logger. Native dependencies can have independent diagnostics:
the process boundary must discard stderr and must never forward native error
strings. Result output belongs on private inherited IPC, not a public listener.

`LocalGpuVerifier::create` accepts `IRimStore` and `IOcspHttpClient`. Synthetic
negative tests use deny-only implementations, not trusted mock collateral.
An implementation returning fabricated successful `NvOcspResponse` fields would
replace cryptographic verification and is not an approved offline adapter.

## Signed appraisal and time

`verify_attestation_result` accepts `JwtValidationOptions` with
`clock_skew_leeway_seconds=0`, a fixed HTTPS NRAS base origin, an empty service
key, and a nonempty expected nonce. Do not call the convenience
`NvRemoteGpuVerifier::verify_evidence` as the admission boundary: that path
constructs default options with 60-second leeway.

The official `validate_and_decode_EAT` authenticates ES384 overall/device tokens,
issuer and SHA-256 submodule commitments. It exposes authenticated device
payload strings. Its outputs are unusable on any error. Its aggregate boolean
is not per-device policy; `Ok` is not proof that `overall_result` passed.
The convenience typed `ClaimsCollection` drops token time metadata. An
integration must preserve the authenticated overall and per-device validity
intervals, require the profile's mandatory time claims, and reject equality at
expiry, uncertainty overlap and insufficient lease coverage. The direct-key
`NvJwt::validate_and_decode` overload accepts a trusted resolved key and explicit
`now`; it is not itself an offline JWKS resolver or full detached-EAT verifier.

The upstream JSON deserializer does not provide duplicate-member rejection.
The JWT options expose leeway, not required-time-claim, audience or critical-header
policy. These require bounded structural checks and policy over authenticated
claims; do not implement another signature/JWT cryptographic validator. No
production profile may skip these checks.

## Actual signed GPU mapping

The official V4 mapper is `src/gpu/claims.cpp:141–255`:

| Meaning | Authenticated per-device claim |
| --- | --- |
| Identity/challenge | `ueid`, `hwmodel`, `oemid`, `eat_nonce` |
| Report | `x-nvidia-gpu-attestation-report-{parsed,nonce-match,signature-verified}` |
| Chain/FWID | `x-nvidia-gpu-attestation-report-cert-chain`, `x-nvidia-gpu-attestation-report-cert-chain-fwid-match` |
| Driver | `x-nvidia-gpu-driver-version`, `x-nvidia-gpu-driver-rim-{fetched,cert-chain,signature-verified,version-match,measurements-available}` |
| VBIOS | `x-nvidia-gpu-vbios-version`, `x-nvidia-gpu-vbios-rim-{fetched,cert-chain,signature-verified,version-match,measurements-available}`, `x-nvidia-gpu-vbios-index-no-conflict` |
| Measurement | `measres`, mismatch-record arrays |
| Secure boot/debug | optional `secboot`, optional `dbgstat` |

Required fields must be present, typed and successful for every expected unique
device. No aggregate result replaces them. `secboot=true` and disabled debug
are derived from successful reference matching in local verification, not
independent register reads. The local C++ object computes `m_mode` with the
official report parser, but the V4 JSON serializer/deserializer does not carry
it. Neither this typed remote mapping nor its aggregate result establishes
CC-on or DevTools-off. No profile is enrollable without an independently reviewed
authenticated mapping for those properties and CPU/GPU relationship scope.

Each certificate-chain record maps `x-nvidia-cert-{expiration-date,status,
ocsp-status,revocation-reason,ocsp-nonce-matches,ocsp-response-valid}`.
`include/nv_attestation/claims.h:79–97` defaults the last two booleans to **true
when absent**. A typed `SerializableCertChainClaims` alone therefore cannot prove
those checks were present. Check mandatory field presence/types in authenticated
payloads before mapping, for report, driver-RIM and VBIOS-RIM chains separately;
do not trust these compatibility defaults. The native mapper regression records
the default without treating its synthetic unsigned input as evidence.

## Transport boundary

`HttpOptions` supports retries, request/connect timeouts and CA files, but not
streaming response-byte, total-byte, chain-count, origin/path, DNS/IP or
decompression limits. `NvHttpClient` is concrete, and `JwkStore` has no public
offline key-set injection. A caller cannot install a bounded HTTP callback into
`verify_attestation_result`. Its response buffer is unbounded by the SDK.

Consequently raw SDK HTTP is forbidden in an admitting helper. A reviewed
constrained fetch broker must enforce the complete policy before any positive
remote appraisal path is enabled. A CONNECT-only proxy cannot enforce HTTPS
paths or decoded response sizes and is not sufficient by itself. Helper egress
must be denied except the broker; missing broker, missing collateral, timeout,
resource exhaustion, proxy escape or unexpected redirect must fail closed.
Disable automatic retries for NRAS POST; set explicit finite SDK timeouts,
`max_retry_count=0`, and an outer process deadline. Strip inherited proxy and
credential variables. Do not pass Venice credentials or conversations.

The offline native probe exercises only injected deny-only local collateral and
the direct-key JWT primitive with ephemeral test signers. It neither calls NRAS nor qualifies this missing
broker. Full positive NRAS tests require frozen historical upstream fixtures,
authenticated historical keys and explicit historical time, never fresh POSTs,
provider wrappers or test-signing keys relabeled as NVIDIA.
