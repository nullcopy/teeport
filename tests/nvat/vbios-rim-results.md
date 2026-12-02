# Partial VBIOS RIM qualification

**PASS: VBIOS XML signature, NVIDIA production-root path, and explicit historical
certificate interval only.** This is not a GPU attestation or admission positive.

## Inputs and provenance

The public NVIDIA SDK archive is pinned by `nix/nvat/sources.json` to
`NVIDIA/attestation-sdk@14ac893d93b2a9e233bbade7971d51750ffeadd8`.
The unmodified SDK parses its public
`nv-attestation-sdk-cpp/unit-tests/testdata/evidence_hopper_590_12.json` fixture:

- Fixture SHA-256: `81f93aaa4774bca5c773146cd3e189bc061eb0088fc801d7921cc8fb04dc42c1`.
- SDK-derived driver ID: `NV_GPU_DRIVER_GH100_590.12`.
- SDK-derived VBIOS ID: `NV_GPU_VBIOS_G520_0200_885_9600A50001`.

The ID methods are `GpuEvidence::AttestationReport::get_driver_rim_id` and
`get_vbios_rim_id`. No filenames or replacement identifiers are guessed.
The pinned `NvRemoteRimStoreImpl` specifies the NVIDIA base origin and
`/v1/rim/{id}` path.

Official documentation:
<https://docs.nvidia.com/attestation/cloud-services/latest/rim/rim_api.html>,
which links <https://docs.api.nvidia.com/attestation/reference/getrim>.

The exact VBIOS URL is:

<https://rim.attestation.nvidia.com/v1/rim/NV_GPU_VBIOS_G520_0200_885_9600A50001>

Retrieval observation: HTTP 200, 2026-12-02T09:34:43.652643Z through
09:34:43.837081Z, without credentials, redirects, or environment proxies.

| Object | Bytes | SHA-256 |
|---|---:|---|
| Original service JSON | 28088 | `d56597ef51ae24d1a9991cfff7c9aa8a23b05fe0e47ef18ab6d93b01f07fc63d` |
| Decoded flat TCG XML | 20882 | `f30d5c5d3626ea63ed63721e15dd643b973e74fc697c61d5c5f0b39fece04068` |

These are immutable source-payload pins, not approved-workload policy identities.
The response ID is checked. Its provider SHA-256 field is only an integrity
cross-check; it is not a signature or trust decision.

The exact driver URL,
<https://rim.attestation.nvidia.com/v1/rim/NV_GPU_DRIVER_GH100_590.12>,
returned HTTP 404 at 2026-12-02T09:34:40Z. Its error body was not read or retained.
That observation does not establish permanent absence.

## Executed checks

`nix/nvat/vbios-rim-qualification.nix` is a standalone expression with only
`{ pkgs, native }` parameters. It imports the existing pinned archives and native
dependency definitions. The caller supplies the existing unmodified NVAT native
derivation; the test links the existing pinned OpenSSL 3.6.4 static library and
checks its runtime version. No SDK, XMLSec, OpenSSL, or trust-root patch is used.

The fixed-output `pkgs.fetchurl` occurs outside the networkless test derivation.
The qualification fetch was seeded with the retained original JSON using
`nix-store --add-fixed sha256`, under the fetch's exact output name, and built with
`--offline`. No additional GET was made. Store permissions were not changed.

Decoding checks the fixed JSON hash and size, duplicate JSON members, exact ID,
TCG format, bounded base64 length, decoded XML size/hash, and absence of embedded
NUL bytes. Each raw input read is bounded at 8 MiB. Raw collateral is not vendored.

The C++ test executes the actual SDK methods:

- Public fixture parsing and both exact RIM-ID derivations.
- `RimDocument::create_from_rim_data` and `verify_signature`.
- `RimDocument::get_cert_chain`, selecting the SDK's `RIM_ROOT_CERT`.
- `X509CertChain::verify`, returning the four-certificate production-root path.
- `RimDocument::get_measurements`, parsing twelve entries.
- VBIOS version equality, which is not report-measurement matching.

XMLSec's SDK signature path skips certificate validation. The separate SDK
production-root path verification is therefore required. SDK path verification
uses `NO_CHECK_TIME`; explicit time checks cover every returned path certificate
and do not treat SDK success as certificate-time validation.

| Path index, leaf first | notBefore, Unix seconds | notAfter, Unix seconds |
|---|---:|---:|
| 0 | 1773358969 | 1836430969 |
| 1 | 1762473600 | 2078092799 |
| 2 | 1683763200 | 1999468799 |
| 3 | 1678981054 | 2625061054 |

The frozen historical diagnostic interval begins one second after the latest
authenticated certificate `notBefore`:

- Lower: 1773358970, **2026-03-12T23:42:50Z**.
- Upper: 1773359030, **2026-03-12T23:43:50Z**.
- Lease end: 1773359210, **2026-03-12T23:46:50Z**.

Every path certificate covers the complete 60-second interval and additional
180-second lease. The test accepts `notBefore` equality and rejects `notAfter`
equality. It tests each real certificate, including the root, immediately before
`notBefore`, immediately before expiry, at expiry, and across expiry. It also
rejects an empty path, reversed/oversized intervals, and invalid lease lengths.
No synthetic certificates or replacement roots are generated.

Other negative checks cover wrong/missing response ID, missing/empty RIM,
provider-digest mismatch, truncated/trailing JSON, missing files, empty/truncated
XML, trailing extra XML, and well-formed signed-content mutation. Malformed XML
and signature failures are tested through the unmodified SDK. Test-only log/error
callbacks suppress library diagnostics without changing validation.

The Nix build uses `-Wall -Wextra -Werror`. Its sandboxed test traces the complete
network syscall class plus file opens, rejects every network syscall including
failed calls, rejects GPU library/device opens, and requires empty native stderr.
This is a networkless component test, not helper-loader or VM qualification.

## Result

The offline sandboxed Nix build passed **70 checks**. Output:

```text
/nix/store/yzw722qvgs7437776yf1rv09s53azjvz-teeport-vbios-rim-partial-qualification-0.1.0
```

The qualification produces `result` and `trace-summary` alongside the test binary.
The trace summary must be:

```text
network_syscalls=0 gpu_library_device_opens=0 native_stderr_bytes=0
```

The result explicitly names only
`vbios_signature_production_path_historical_interval`, with twelve parsed
measurement entries and `report_measurement_match=not_tested`,
`ocsp=not_tested`, and `admission=not_tested`.

## Unestablished properties

The matching driver RIM is unavailable from the observed exact endpoint, so the
SDK's combined report-measurement comparison is not executed. Its private
measurement algorithm is not copied or bypassed. Parsing measurements and
matching a version do not establish report-measurement matching.

This test does not establish revocation status, current healthy UTC, CC/DevTools
mode, CPU/GPU attachment, freshness, approved workload identity, or admission.
The historical interval demonstrates certificate coverage, not report creation
time or historical OCSP status. No production helper limit or policy is changed.

## Licensing and distribution boundary

The new test code is AGPL-3.0-or-later. Existing dependency pins retain their
existing notices and license scopes. NVIDIA's public RIM service response and
embedded XML/certificates have **unreviewed redistribution and source-offer
obligations**. Public availability and successful signature validation are not
license permission or legal approval.

No new raw XML or JSON is committed. The hash-pinned fetch and local store/build
material do not resolve those obligations. Distribution of collateral, build
inputs, binary caches, or corresponding-source bundles requires separate review.
No license waiver or legal conclusion is introduced by this qualification.
