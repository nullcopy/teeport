# Offline attestation components

`OfflineCpuVerifier` authenticates exact, unpadded v4 TDX TD10 quotes with
`dcap-qvl 0.7.1`, its production Intel root and ring backend. All applicable TCB
appraisals must be `UpToDate`; debug is forbidden. Dynamic platforms, cached
provisioning keys and SMT are retained as authenticated claims, not forbidden
by this CPU profile. The entire supplied trusted UTC uncertainty interval must
fit inside authenticated validity bounds, with no expiry grace.

Collateral and image files are administrator-selected immutable store artifacts
with exact SHA-256 checks. Evidence cannot select paths, URLs or expected digests.
Missing artifacts deny; there is no runtime acquisition or stale fallback.

The optional `measured-boot` feature uses official dstack components pinned to
`dad8326f89a76e60e5d4b61c424a3329c92f60e9` (0.6.3). It supports only legacy
image-based TDX measurements with raw VM configuration `spec_version: 1`.
A private bridge accepts only actual CPU
authentication results. Official V1/V2 preimage checks and complete RTMR3 replay
precede `CvmVerifier::verify_os_image_hash` and official app-info decoding.
Every measurement invocation gets a new private scratch tree populated only
from checked image bytes. No writable measurement cache is imported or reused.

The CPU-only dependency feature set excludes QVL's HTTP/report and rustcrypto
features. The dstack dependency closure includes upstream network-capable
components; the measured-boot helper therefore requires OS-enforced network
denial, private scratch and bounded execution. Neither dstack's full `verify`
method nor its collateral-fetching verification path is used.

`VerifiedCpu` is not deserializable or publicly constructible.
`MeasurementFindings` describes measurements, not an admitted route. Key/nonce
binding, workload/KMS approval, GPU signatures/state, CPU–GPU attachment,
protected serving paths and policy admission remain separate mandatory checks.
No diagnostic result or boolean can construct a route through this crate.

The stored corpus includes genuine Intel verification, complete published
dstack replay vectors, official image-document/VM-shape vectors and negative
artifact, collateral, signature, framing, time and event tests. It does not
contain a complete positive legacy-image/CPU/collateral bundle, a full revoked
certificate regression corpus, or GPU/serving-path acceptance evidence.
