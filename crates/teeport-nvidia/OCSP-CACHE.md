# Standalone raw OCSP cache adapter

`src/ocsp_cache.cpp` implements the NVAT 2.1.0 `IOcspHttpClient` callback.
The helper selects it only for an explicit administrator-configured
`ocsp_cache: {path,sha256}`. Omission preserves the missing-OCSP denial path.
Explicit `null` and invalid configured caches deny without fallback. The
launcher and diagnostic-only findings contract remain unchanged.

## Trust boundary

The administrator pins an immutable, canonical, root-owned `/nix/store`
manifest by SHA-256. Its closed schema is `teeport.nvidia.ocsp-cache.v1`,
with a `pairs` array. Each entry has `subject_sha256`, `issuer_sha256`,
`nonce_sha256`, `request`, `response`, `acquired_lower`, and `acquired_upper`.
Both artifact descriptors have exactly `path` and `sha256`. Hashes are
lowercase SHA-256; acquisition bounds are UTC epoch seconds.

The request and response are original raw DER, not cached status booleans.
The acquisition interval is trusted administrator provenance: the OCSP
signature does not authenticate when the administrator acquired a response.
No acquisition, HTTP, DNS, NRAS, or inference operation is implemented here.

The trusted caller supplies an operation binding for the request, configuration,
policy, helper and manifest hashes, a UTC uncertainty interval of at most 60 seconds,
and a lease of at most 180 seconds beyond its upper bound. Clock appraisal and
checking the clock again before release are caller responsibilities. The
adapter exposes a fingerprint of this immutable operation context.
`prepare` loads and pins immutable bytes before IPC, reports their exact total
through `artifact_bytes`, and accepts the caller's remaining aggregate budget.
`bind` shares those bytes without rereading files and checks all acquisition
intervals against the operation. The helper charges configuration, key/RIM,
OCSP and evidence bytes against one 16 MiB ceiling.

Production trust anchors are only the pinned SDK's `DEVICE_ROOT_CERT`,
`RIM_ROOT_CERT`, and `RIM_ROOT_CERT_CA001`. SDK-supplied trust stores and
development roots are not used. The build generates
`ocsp_production_roots.hpp` by extracting these exact PEM constants from the
unmodified SDK, without including its development-root constant. Extra
certificates are untrusted path inputs.
OpenSSL 3.6.4 performs DER decoding, CertID creation/comparison, nonce
comparison, response signature verification, path construction and delegated
responder authorization. `OCSP_NOEXPLICIT` disables the explicit-root fallback;
no signature, path, issuer or delegation verification is skipped.

## Restrictions

- At most 16 pairs; at most 8 MiB per raw object; at most 16 MiB including
  manifest and all raw objects. Duplicate pairs, requests, responses and nonce
  hashes are denied.
- Exactly one unsigned request CertID and one response status, using SHA-256
  or SHA-384 CertID. Both messages have exactly one extension: the same
  noncritical, canonically encoded 16–32-byte nonce. Single-request and
  single-response extensions are denied.
- Exact input consumption and re-encoding equality are required, including
  reconstruction of the outer response from its decoded basic response.
  OpenSSL refreshes embedded X.509 TBS encoding caches before comparison.
- Only authenticated GOOD status is returned. Missing pairs and every
  verification failure clear the output and deny.
- Fresh private stores use explicit verification time, depth 7 and
  authentication level 3. Every returned subject and responder path
  certificate, including the root, must cover the whole uncertainty interval
  and lease. Expiry equality denies.
- Delegated responders additionally need digitalSignature KU, OCSP-signing
  EKU, and exactly one canonical noncritical OCSP `nocheck` extension.
  Their issuer-path tail must equal the target's issuer path. Responders
  needing a separate revocation lookup are unsupported and denied.
- `thisUpdate <= producedAt`; `producedAt` must fall in the pinned acquisition
  interval, completed before the operation interval. Acquisition, production
  and status age must each stay below 3600 seconds through the entire lease.
  A signed `nextUpdate` is mandatory and must extend beyond the lease.

This callback authenticates one status. It does not establish revocation of
every certificate in an appraisal, GPU measurements, CC mode, DevTools state,
or a complete admission decision. Unknown critical certificate extensions
are not bypassed.

## Qualification

Run the separate authentication and production-factory VM checks with the
pinned native package:

```sh
nix build .#checks.x86_64-linux.ocsp-cache \
  --no-update-lock-file --no-link --print-build-logs
```

The test build alone defines `TEEPORT_OCSP_CACHE_TESTING`, enabling an
in-memory factory with explicit TESTONLY roots. Tests construct certificates
and signed OCSP messages through OpenSSL APIs using official test keys from
the pinned OpenSSL archive. These are standard-authentication fixtures, not
NVIDIA evidence. The production object is built separately without this macro
and checked for absence of the test factory symbol.
The build also checks that its object contains all three exact production
PEMs and no development PEM. A separate NixOS VM exercises the production
factory against registered immutable store files, including a validly signed
TESTONLY bundle with its root supplied in the ignored SDK store. Its oneshot
service uses a dynamic user, private network/devices, read-only system,
empty capabilities, syscall restrictions, and memory/process/time limits.
This is a standalone callback test, not a framed-helper or launcher test.
The derivation's `vm = false` variant builds the authentication harness and
production object alone. Nix's build sandbox can remap store-file ownership; the VM
checks the required root ownership without introducing a bypass.

Authentic NVIDIA raw request/response bundles are not available. NVIDIA OCSP
positive qualification and complete GPU admission remain unestablished.
