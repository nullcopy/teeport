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
Every measurement invocation gets a new private scratch tree. Checked immutable
store files are referenced read-only; in-memory qualification material is copied.
No writable measurement cache is imported or reused.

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

`teeport-admission-worker` is a separate executable using the same pinned
production Intel verifier and complete official image/replay verification.
`broker::BootBroker` accepts only its authenticated private Runner path. Exact
request, launcher-configuration, worker-configuration, executable and collateral
digests bind the reply. Only this path reconstructs the actual CPU/measurement
objects from a worker invocation; it exposes no public raw-reply/proof
constructor. It neither accepts diagnostic replies nor decides policy.
The caller must reserve one helper slot, retain the cancellation flag until
kill/reap, and enforce the networkless 1 GiB/30-second helper sandbox. The
daemon's policy additionally matches the actual worker executable to its
selected Intel and replay-verifier pins.

The stored corpus includes genuine Intel verification, complete published
dstack replay vectors, official image-document/VM-shape vectors and negative
artifact, collateral, signature, framing, time and event tests. It does not
contain a complete positive legacy-image/CPU/collateral bundle, a full revoked
certificate regression corpus, or GPU/serving-path acceptance evidence.

## One-shot worker

The `measured-boot` feature includes the `teeport-attestation-worker`
executable. The executable accepts no arguments.
`TEEPORT_HELPER_CONFIG` selects a fixed, root-owned, read-only Nix-store launcher
configuration. That configuration identifies the configuration payload by exact
store path and SHA-256:

```json
{"version":1,"config":{"path":"<immutable store file>","sha256":"<64 lowercase hex>"}}
```

The payload is a closed record:

```json
{
  "version":1,
  "profile":"teeport-offline-tdx-v1",
  "worker_sha256":"<exact executable SHA-256>",
  "collateral":{"path":"<immutable store file>","sha256":"<SHA-256>"},
  "images":[]
}
```

Each image entry has `os_image_sha256` and `files`. Each file has `name` and
`artifact: {path,sha256}`. All paths and expected digests are launcher-owned
configuration, never request fields. Image material is limited to 100 MiB in
total. Before input, the worker creates a private working/scratch directory under
the unit's fixed private `/tmp`; configuration cannot override that path.

Input and output are exactly one `u32` big-endian byte length followed by JSON
and EOF. Input is at most 8 MiB; output is at most 1 MiB. No trailing frame or
JSON value is accepted. The request is a closed record:

```json
{
  "version":1,
  "profile":"teeport-offline-tdx-v1",
  "operation":"cpu-runtime",
  "request_id":"<32 bytes as 64 lowercase hex>",
  "context_sha256":"<caller context digest>",
  "quote_hex":"<exact quote, lowercase hex>",
  "event_log":"<exact event-log JSON string>",
  "vm_config":"<exact VM-configuration JSON string>",
  "time":{
    "basis":"caller-healthy-utc-v1",
    "utc_lower":1771500000,
    "utc_upper":1771500000
  }
}
```

The time interval is caller-owned trusted context. Its label does not establish
host clock health. The worker checks authenticated validity bounds but does not
perform clock-health or challenge-age appraisal. Quotes are limited to 64 KiB
before hexadecimal encoding, logs to 4 MiB and VM configuration to 64 KiB.
Whole-second time bounds may span at most 62 seconds to enclose the complete
30-second host-uncertainty radius with outward rounding. The actual admission
clock limit remains 30 seconds; all signed validity bounds cover the entire
rounded interval, without expiry grace.

`cpu-runtime` authenticates the CPU quote and complete runtime log. Its reply
explicitly marks OS-image identity `not-verified`. `full-boot` additionally
requires a provisioned image and official legacy OS/ACPI measurement verification.
No CPU-runtime result can be substituted for the full-boot result.

Replies bind the request ID, caller context digest, exact request-payload digest,
configuration/launcher/executable/collateral fingerprints, quote/log/configuration
digests, operation, profile and supplied UTC interval. CPU fields originate only
from actual QVL authentication. Runtime fields originate only from complete
authenticated replay. Replies are `diagnostic-only` and explicitly leave
clock health, key/nonce binding, workload policy, GPU state, CPU–GPU binding,
serving paths and admission unappraised.

All failures are silent nonzero exits without a diagnostic frame. Standard
output/error are redirected to `/dev/null` during processing, including panic
and dependency output. Only the final complete bounded reply is written through
a private duplicate of the inherited output descriptor.

The fixed launcher and dedicated unit must enforce network denial before input,
read-only system access, a private working directory, 1 GiB address-space/cgroup
memory bounds, 10 CPU seconds, 64 descriptors, zero core size, at most 64 tasks,
a 30-second deadline and whole-control-group termination. The worker does not
install or weaken these controls. Successful child exit, exact reply framing and
all expected context fingerprints are mandatory at the caller.
