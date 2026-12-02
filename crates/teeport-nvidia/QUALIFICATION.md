# Offline appraiser qualification

## Result

**Real offline findings and helper containment pass. Full DEPS-NVIDIA and route
admission remain blocked, with explicit fail-closed results.**

The helper accepts arbitrary bounded supplied-evidence requests, not a fixed
test operation. It uses the unmodified NVAT 2.1.0 native implementation at
`14ac893d93b2a9e233bbade7971d51750ffeadd8`.

| Executed check | Result |
| --- | --- |
| Policy, immutable RIM callback and signature tests | 61 checks passed |
| Historical RIM XML signature and mutation | Valid signature passes; mutation rejects |
| Historical RIM certificate path validity | Every returned verified-path certificate explicitly covers the current UTC interval and requested 180-second lease |
| Real framed helper and adversarial requests | 26 cases passed |
| Configured production OCSP cache in framed helper VM | 9 denial cases passed; no fallback or admission |
| Historical GPU report | Signature, NVIDIA-rooted path, certificate usage/key sizes, signed nonce, exact device set and full requested chain-validity lease pass |
| Full `LocalGpuVerifier::verify_evidence` | Actually invoked; unavailable offline OCSP denies complete appraisal |
| Unmodified helper launcher and mandatory systemd VM | Pass; no syscall/device/network privilege exception |

The SDK's `X509CertChain::verify` sets `X509_V_FLAG_NO_CHECK_TIME`; its success
alone does not establish current certificate validity. The test separately
checks every returned verified-path certificate against the whole explicit UTC
interval and lease. That check passes for this fixture at qualification time.
It also rejects a time before the path's validity, equality at expiry, and a
lease ending exactly at expiry. No revocation or driver-590 measurement match
is inferred from this path/validity check.
The historical report's nonce is test input, not a newly acquired challenge.
No report here establishes CPU/GPU relationship or current execution.

Content-free accepted output:

```text
historical_rim_verified_path_interval=pass
historical_rim_current_utc_interval=pass
offline policy and historical RIM signature checks=61 admission=false
offline appraiser cases=26 real_signature_chain_nonce_device_time=pass missing_ocsp=closed admission=false
```

## Covered failures

The actual helper rejects report-signature mutation, unrelated appended
certificates, a substituted JSON nonce that disagrees with the signed SPDM
nonce, wrong/surplus devices, duplicate identities/members, context/fingerprint
substitution, future UTC intervals, unknown profile and configuration path,
and empty/truncated/oversized/trailing-byte frames.

The official direct-key JWT primitive rejects a genuine historical NVIDIA
device token against an unrelated real GPU key. The actual helper rejects that
token when no matching trusted key is provisioned. `none`, HS256, untrusted
`jku`/`x5u`, unknown critical headers and duplicate decoded header keys reject.
There is no synthetic positive NVIDIA token or test-root acceptance.

Policy tests require signed integer `iat`/`nbf`/`exp`, whole-interval and lease
coverage, strict expiry exclusion, worst-case issuance age, secure-boot/debug
state, and explicit typed OCSP booleans. A fully populated unsigned structural
test still denies absent CC/DevTools mapping before typed compatibility defaults
could supply missing booleans. Structural tests are not authenticated evidence.

The child enforces the launcher environment, no-new-privileges and finite
AS/CPU/FD/core limits itself. The VM additionally provides the mandatory
read-only filesystem, private network/devices, empty capabilities and cgroup
controls. Native stdout/stderr cannot enter the private result frame.

## Immutable inputs and outputs

The flake supplies the pinned native SDK and its packaged helper launcher.
The helper embeds the selected immutable configuration path and SHA-256.
Runtime findings bind that configuration and the executable's exact SHA-256.

Source/fixture checksums and exact additional source-review scope are retained
in `tests/nvat/offline-source-inventory.json`. The extra nvtrust source is
inspection material, not an adopted dependency. Its NRAS tests generate their
own signing keys and certificates; these are not historical NVIDIA trust roots.
No service/JWKS endpoint was contacted.

## Reproduce

```sh
nix build .#checks.x86_64-linux.nvidia-offline \
  .#checks.x86_64-linux.nvidia-offline-containment \
  --no-update-lock-file --no-link --print-build-logs
```

Production packaging supplies its reviewed immutable configuration to `offline-helper.nix`;
the default configuration is explicitly qualification-only.

The installed helper package retains the content-free result
`share/teeport-nvidia/qualification-tests.log`.

## Exact remaining requirements

1. A supported established verifier entry point for authenticated cached OCSP
   request/response bytes, or a separately qualified constrained transport
   integration. NVAT's raw OCSP parsing/validation/status methods are private.
   Returning cached `NvOcspResponse` booleans is not verification. The helper
   deliberately errors in that callback and discards unsuccessful SDK claims.
2. Authenticated OCSP material for the **verified** device and RIM paths,
   including request/response nonce binding and complete validity coverage.
   No complete historical raw OCSP bundle is in the inspected fixture corpus.
3. Matching driver-590 and VBIOS reference manifests for the selected report.
   The driver-550 artifact is useful for authentic primitive/cache tests, not a
   substitute for the requested device measurements.
4. Matching authenticated historical NRAS ES384 signing-key material. No such
   key was identified in the inspected immutable source. Production static key
   provisioning requires explicit administrator approval, lifetime and digest;
   there is no online refresh, provider-selected trust root or generated root.
5. Reviewed authenticated CC-on/DevTools-off semantics and complete signed
   appraisal/collateral lifetimes. The selected V4 mapping does not provide all
   required state. Missing data denies `format_unsupported`, not success.
6. The production broker, helper-result validation and admission path need
   separate qualification. This C++ directory is excluded from Cargo's wildcard
   members and is built by Nix/CMake.

There were no serving requests, NRAS POSTs, credentials, inference calls,
dependency patches, compiler upgrades or relaxed production properties.
