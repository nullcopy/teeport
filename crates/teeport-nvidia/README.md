# Offline NVIDIA appraiser

`teeport-nvidia-offline` accepts real supplied evidence over private one-shot
u32-big-endian framed stdin/stdout. It has no arguments, listener, HTTP client,
GPU collector, credential input, persistent cache or inference interface.
Findings are bound to the exact request, evidence, challenge, expected device
set, policy, helper executable and immutable configuration. Findings never
constitute route admission.

Diagnostic v1 retains its frozen partial-findings contract. The separate
[authenticated-appraisal v2](APPRAISAL.md) interface adds per-device typed
result appraisal, parser-derived RIM provisioning and whole-appraisal
validity. Independent CC-On/DevTools-off mappings remain unavailable.

## Implemented verification

### `gpu-local-v4`

The input evidence string is the official NVAT JSON array, not the Venice outer
envelope. Its records have exactly `arch`, `nonce`, `evidence`, `certificate`.
The helper uses the unmodified official supplied-evidence collector and report
parser/signature verifier. It then independently invokes the official
`X509CertChain::verify` with NVIDIA's pinned device root, minimum key sizes and
certificate usage checks. Every verified path certificate must cover the whole
trusted time interval and requested lease. At most seven presented certificates
plus the pinned root are permitted.

The nonce is checked against the **signed SPDM request**, not merely JSON echo.
The official certificate serial getter supplies device identity. Device count,
uniqueness and exact expected set are checked before full appraisal.

The helper then calls the real `LocalGpuVerifier::verify_evidence` with default
RIM signature/chain verification enabled. Its RIM callback permits only explicit
digest-checked immutable artifacts; report-selected paths or network fallback
are impossible.

Full local appraisal requires exact matching RIMs and authentic raw revocation
collateral. The public `IOcspHttpClient` callback returns already-appraised
`NvOcspResponse` fields. The offline adapter authenticates original pinned DER
with unmodified OpenSSL before populating those fields; it does not import
unsigned status booleans. Without configured applicable collateral, the
callback returns an error and the full SDK path fails closed. Its invocation
count is reported, not hidden as a skipped check. Delegated responders require
`nocheck` or [applicable signed complete CRLs](RESPONDER-CRL.md).

The official frozen Hopper fixture positively establishes report signature,
NVIDIA-rooted certificate path, signed nonce binding, exact device identity and
chain/lease validity in this helper. It does not establish current revocation,
RIM matching, CC/DevTools state, freshness of the historical fixture's nonce,
CPU/GPU relationship or admission.

### `nras-device-v4`

The evidence string is an array of individual NVIDIA device JWTs. Each device
token is authenticated independently by official
`NvJwt::validate_and_decode(token, Jwk, options, issuer, ..., now, payload)`.
There is no call to `JwkStore`, `verify_attestation_result`, or SDK HTTP.
The fixed issuer is `https://nras.attestation.nvidia.com`; the algorithm is
ES384. A header `kid` selects only a statically configured administrator-approved
public key, whose immutable bytes and lifetime are pinned. Header parsing uses
the pinned jwt-cpp decoder for structural checks, not another signature verifier.
Duplicate decoded header/payload names, unknown headers, `crit`, `jku`, `x5u`,
unsupported algorithms and unexpected audience semantics reject.

Signed `iat`, `nbf`, `exp` must be present, integer, valid for the **whole**
uncertainty interval and lease, with maximum worst-case issuance age 60 seconds.
Official zero-leeway options are selected. Application policy additionally
rejects expiry equality. Nonce, signed version and device set are checked.

Required report/RIM booleans, successful measurement, explicit secure-boot and
debug claims, certificate lifetimes and both OCSP booleans must be present and
well typed before any typed GPU mapping could supply compatibility defaults.
The selected V4 mapping does not authenticate CC-on and DevTools-off semantics.
Those properties remain unknown and the profile rejects `format_unsupported`;
no invented signed claim names, provider flags or aggregate success fill them.

The fixture configuration contains **no NRAS signing keys**. No matching
historical NVIDIA key was found in the selected SDK fixtures or the inspected
immutable nvtrust source or the bounded official public JWKS lookup recorded in
[qualification](QUALIFICATION.md#immutable-inputs-and-outputs).
nvtrust's NRAS unit tests generate test keys; they are
not imported as NVIDIA trust roots. The genuine frozen NRAS token is rejected
without a pinned key and also rejects against an unrelated real GPU leaf key.
There is no fabricated positive NRAS fixture.

## Boundary and configuration

Use the parent immutable helper launcher plus mandatory no-network, read-only,
private-device, capability-free systemd/cgroup controls. No launcher syscall
exception is needed. The helper reserves its own protocol descriptor and
redirects **both** native stdout and stderr to `/dev/null` before input parsing;
the native logger and observer are also disabled. SDK exceptions and error
bodies never cross the protocol.

The only configuration environment variable is `TEEPORT_HELPER_CONFIG`.
Its exact path and SHA-256 are compiled into the executable. Files must be
canonical, root-owned, non-writable regular files under `/nix/store`, opened
without following a final symlink. Each public-key/RIM artifact has an explicit
SHA-256. Configuration, key/RIM bytes, OCSP manifest and raw objects, and evidence
share one 16 MiB budget. The helper hashes its own
immutable executable and compares it with the request fingerprint.

The closed configuration record has:
`schema=teeport.nvidia.config.v1`, `purpose` (`production` or `qualification`),
the exact `sdk_revision`, a nonzero `policy_sha256`, `nras_keys` and `rims`.
Each key has `kid`, `pem: {path,sha256}`, integer `not_before`, `expires_at`.
Each RIM has `id`, `artifact: {path,sha256}`. No skip/accept-unknown switch exists.
The optional `ocsp_cache: {path,sha256}` selects an administrator-pinned raw
OCSP manifest. Omit it for the missing-cache denial path; explicit `null` is
invalid. All configured cache files load and pin before IPC, without fetching.
The loaded bytes bind to the exact request/config/policy/helper/manifest hashes
and complete UTC interval/lease after request validation. Invalid configured
caches never fall back to the missing-cache callback. See `OCSP-CACHE.md`.
`offline-helper.nix` accepts a reviewed immutable `config` input for production
packaging; its default is explicitly a qualification fixture.

The request schema is `teeport.nvidia.request.v1`. Required fields are:

| Field | Contract |
| --- | --- |
| `request_id` | 32 lowercase hex characters |
| `evidence` / `evidence_sha256` | Exact bounded evidence string and SHA-256 |
| `nonce` | 64 lowercase hex characters supplied by the trusted caller |
| `expected_devices` | 1–8 unique exact identities |
| `policy_sha256`, `helper_sha256` | Exact configuration policy and executable |
| `profile` | `legacy-confidential-v1` |
| `mode` | `gpu-local-v4` or `nras-device-v4` |
| `time` | Integer Unix seconds `lower`, `upper`, `lease_end`; width ≤60 s and positive lease ≤180 s |

The caller must derive the UTC interval from healthy trusted host time and
freshness/challenge state, not the provider or `SystemTime` alone. The helper
requires current UTC inside that interval at entry and release, but does not
replace the parent's kernel clock-health, rollback, suspend or monotonic checks.
The request body is at most 8 MiB; decoded JSON is bounded to depth 24 and
131072 parser events. The launcher supplies AS=1 GiB, CPU=10 s and the outer
deadline. Results are at most 1 MiB. EOF and exact framing are mandatory.

The response `teeport.nvidia.findings.v1` includes the complete bounded context,
exact request/config digests, appraisal time, fixed per-property statuses,
strictly scoped report-chain validity and fixed failure codes. It explicitly
sets `admission:false`. `report_chain_validity` is **not** overall GPU validity:
unknown OCSP/RIM/state checks cannot acquire that lifetime.

## Qualification

`tests/nvat/offline-policy-tests.cpp` tests time/presence/duplicate policy and
the genuine historical RIM signature plus its mutation. Structural fixtures are
not represented as authenticated evidence.
`tests/nvat/check-offline-helper.py` sends real framed requests through the
unchanged parent launcher, including a positive authentic report/path/nonce/
device/time finding and the actual full SDK failure on unavailable offline OCSP.
`nix/nvat/offline-helper-vm.nix` runs that same executable and request suite under
the mandatory service restrictions. These tests never request service evidence,
NRAS appraisal, credentials or inference.
`nix/nvat/ocsp-helper-integration.nix` additionally runs configured-cache
denials through the unchanged launcher under the same mandatory restrictions.
Callback counters saturate at 64. Replies remain diagnostic-only: GPU
requirements are false, CPU/GPU relationship is unknown, and admission is false.
