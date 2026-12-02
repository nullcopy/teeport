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
| Configured production OCSP cache in framed helper VM | 74 framed invocations: 52 original cases, 20 configured cases and two expiry controls; no fallback or admission |
| Raw OCSP authentication and production loader | 68 authentication checks and 11 production-loader VM checks passed |
| Historical GPU report | Signature, NVIDIA-rooted path, certificate usage/key sizes, signed nonce, exact device set and full requested chain-validity lease pass |
| Full `LocalGpuVerifier::verify_evidence` | Actually invoked; unavailable offline OCSP denies complete appraisal |
| Unmodified helper launcher and mandatory systemd VM | Pass; no syscall/device/network privilege exception |
| Exact VBIOS RIM | 70 offline signature, production-root path and historical interval checks; report-measurement matching and OCSP are not tested |
| Genuine NVIDIA OCSP corpus | Six original responses replay through the production cache; all deny delegated-responder policy, with zero cache positives |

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
One bounded signing-key collateral GET contacted the official
`https://nras.attestation.nvidia.com/.well-known/jwks.json` endpoint on
2026-12-02 at 09:28:27Z. Hostname-verifying TLS returned HTTP 200 with 508,006
bytes and 206 unique key IDs. Response SHA-256:
`71956eff44bdd4a4e543afa504eeaaf3a233bb21aa8db0569849fc3461c37b2b`.
Neither component of the pinned historical fixture matched a returned key ID.
The shared missing ID is
`nv-eat-kid-prod-20250609211310110-93b13aa1-17e4-4c14-9d33-dba2323329f2`.
No fixture signature was authenticated by that lookup; fetched keys are not
automatically approved production trust.
An offline cross-check performed 412 actual ES384 verifications: both historical
signatures against all 206 retained keys, with zero matches. The pinned,
unmodified jwt-cpp and OpenSSL 3.6.4 primitives were used; this added no lookup,
trust anchor or production approval.

## Reproduce

```sh
nix build .#checks.x86_64-linux.nvidia-offline \
  .#checks.x86_64-linux.nvidia-offline-containment \
  .#checks.x86_64-linux.ocsp-cache \
  .#checks.x86_64-linux.ocsp-helper \
  --no-update-lock-file --no-link --print-build-logs
```

Production packaging supplies its reviewed immutable configuration to `offline-helper.nix`;
the default configuration is explicitly qualification-only.

The installed helper package retains the content-free result
`share/teeport-nvidia/qualification-tests.log`.

## Exact remaining requirements

The separately qualified [raw cache adapter](OCSP-CACHE.md) is wired into the
real SDK callback when explicitly configured. It authenticates raw request and
response DER rather than trusting cached `NvOcspResponse` booleans. Invalid
configured caches deny without fallback, and unsuccessful SDK claims are
discarded. Static negative-cache VM clocks are explicitly untrusted; they
establish neither clock health nor current revocation.

1. Authenticated OCSP material for the **verified** device and RIM paths,
   including request/response nonce binding and complete validity coverage.
   The [six-response corpus](../../tests/nvat/nvidia-ocsp/README.md) has exact
   nonces and advertised GOOD statuses, but all three delegated responders lack
   the locally required `nocheck` extension. Independent responder revocation
   remains unproven. Two separately authorized CRL GETs returned 301 without
   redirects; no DER or proof was retained. See the
   [CRL ledger](../../tests/nvat/nvidia-crl/README.md).
2. Matching driver-590 and VBIOS reference manifests for the selected report.
   The driver-550 artifact is useful for authentic primitive/cache tests, not a
   substitute for the requested device measurements. The
   [exact VBIOS RIM](../../tests/nvat/vbios-rim-results.md) authenticates its XML
   signature and production-root path over a historical whole-lease interval.
   The exact driver endpoint returned 404, so the SDK's combined
   report-measurement comparison remains unexecuted.
3. Matching authenticated historical NRAS ES384 signing-key material. No such
   key was identified in the inspected immutable source or bounded public JWKS
   lookup. Production static key
   provisioning requires explicit administrator approval, lifetime and digest;
   there is no online refresh, provider-selected trust root or generated root.
4. Reviewed authenticated CC-on/DevTools-off semantics and complete signed
   appraisal/collateral lifetimes. The selected V4 mapping does not provide all
   required state. Missing data denies `format_unsupported`, not success.
   See the [claim-mapping evidence](CLAIM-MAPPING.md); signed feature enums and
   secure-boot/debug findings cannot substitute for that pair.
5. Complete authenticated GPU findings, CPU–GPU relationship and admission
   integration. The Rust broker and helper-result validation have scoped
   independent review and historical diagnostic tests, not admission authority.
   This C++ directory is excluded from Cargo's wildcard members and built by
   Nix/CMake.

There were no serving requests, NRAS POSTs, credentials, inference calls,
dependency patches, compiler upgrades or relaxed production properties.
