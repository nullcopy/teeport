# Offline appraiser qualification

## Result

**Real offline findings and helper containment pass. Full DEPS-NVIDIA and route
admission remain blocked, with explicit fail-closed results.**

The helper accepts arbitrary bounded supplied-evidence requests, not a fixed
test operation. It uses the unmodified NVAT 2.1.0 native implementation at
`14ac893d93b2a9e233bbade7971d51750ffeadd8`.

| Executed check | Result |
| --- | --- |
| Policy, immutable RIM callback and signature tests | 46 checks passed |
| Historical RIM XML signature and mutation | Valid signature passes; mutation rejects |
| Historical RIM certificate path at current UTC | Official `RimDocument::get_cert_chain` / `X509CertChain::verify` passes |
| Real framed helper and adversarial requests | 26 cases passed |
| Historical GPU report | Signature, NVIDIA-rooted path, certificate usage/key sizes, signed nonce, exact device set and full requested chain-validity lease pass |
| Full `LocalGpuVerifier::verify_evidence` | Actually invoked; unavailable offline OCSP denies complete appraisal |
| Unchanged `eac515c` launcher and mandatory systemd VM | Pass; no syscall/device/network privilege exception |

The historical RIM path check is current-time path verification, not revocation,
conservative lease coverage or proof that the RIM matches the driver-590 report.
The historical report's nonce is test input, not a newly acquired challenge.
No report here establishes CPU/GPU relationship or current execution.

Content-free accepted output:

```text
historical_rim_chain_current_time=pass
offline policy and historical RIM signature checks=46 admission=false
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

## Immutable outputs

* Helper:
  `/nix/store/spc9kr2wv8s1vpgnsqm2pk4na4iw19dw-teeport-nvidia-offline-0.1.0/bin/teeport-nvidia-offline`
* Helper SHA-256:
  `b8c82de04fb1b2c5dd9a4daee45caf958e1a94eb5f0c96f62e0ea96622af5de7`
* Qualification configuration SHA-256:
  `e6e6c78b0a2f8752ceb3cb7b474922cd5ff7dead9f26f5ea8cf1f183040794c1`
* Native SDK:
  `/nix/store/gf7nwrr9v27b6aibqyr0qlz674lj25jq-teeport-nvat-native-2.1.0`
* Unmodified parent launcher:
  `/nix/store/agn1abnlzpqym8gr4fapspv70h8vnvnv-teeport-helper-launcher-eac515c/bin/teeport-helper-launcher`
* Passing VM:
  `/nix/store/df32hp0jh7cidkg4763phshbiys9mh6w-vm-test-run-teeport-nvidia-offline-appraiser`

Source/fixture checksums and exact additional source-review scope are retained
in `tests/nvat/offline-source-inventory.json`. The extra nvtrust source is
inspection material, not an adopted dependency. Its NRAS tests generate their
own signing keys and certificates; these are not historical NVIDIA trust roots.
No service/JWKS endpoint was contacted.

## Reproduce

```sh
nix build --impure --no-link --print-out-paths \
  --file nix/nvat/offline-qualification.nix --arg vm false \
  --argstr native \
  /nix/store/gf7nwrr9v27b6aibqyr0qlz674lj25jq-teeport-nvat-native-2.1.0

nix build --impure --no-link --print-out-paths \
  --file nix/nvat/offline-qualification.nix \
  --argstr native \
  /nix/store/gf7nwrr9v27b6aibqyr0qlz674lj25jq-teeport-nvat-native-2.1.0 \
  --argstr launcher \
  /nix/store/agn1abnlzpqym8gr4fapspv70h8vnvnv-teeport-helper-launcher-eac515c/bin/teeport-helper-launcher
```

Omit `native` to build the already pinned native closure from source. Production
packaging supplies its reviewed immutable configuration to `offline-helper.nix`;
the default configuration is explicitly qualification-only.

Content-free logs under `/tmp/opencode/teeport-nvat-native/`:
`offline-appraiser-final-accepted.log`, `offline-appraiser-unit-accepted.log`,
`offline-appraiser-vm-accepted.log`. The installed helper package also retains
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
6. Parent-owned root wiring: this C++ directory must be excluded from root
   Cargo's `members = ["crates/*"]` wildcard (for example
   `exclude = ["crates/teeport-nvidia"]`). It is built by Nix/CMake, not Cargo.
   No root Cargo/lock/flake or existing NVAT files are changed here.

There were no serving requests, NRAS POSTs, credentials, inference calls,
dependency patches, compiler upgrades or relaxed production properties.
