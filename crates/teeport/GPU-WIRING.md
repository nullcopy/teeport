# Enrolled local GPU appraisal

The policy-selected local adapter sends only the exact raw NVIDIA evidence string,
policy-owned challenge, enrolled device identities and bounded appraisal context
to `teeport-nvidia-broker::EnrolledBroker`. Its API has no credential, transcript,
key, user endpoint or provider-selected helper path input. Local failure never
falls back to NRAS. Diagnostics cannot construct GPU proofs.

## Configuration and policy

The optional `runtime.gpu_helpers` array contains at most 16 closed records:

```toml
[[runtime.gpu_helpers]]
enrollment = { path = "/nix/store/...-enrollment.json", sha256 = "..." }
launcher = { path = "/nix/store/.../bin/worker-ipc", sha256 = "..." }
worker = { path = "/nix/store/.../bin/teeport-nvidia-offline", sha256 = "..." }
configuration = { path = "/nix/store/...-config.json", sha256 = "..." }
worker_socket = "/run/teeport-workers/nvidia.sock"
```

Every file is immutable, root-owned and exact-byte pinned. Enrollment is the
existing `teeport.nvidia.local-enrollment.v1` with production purpose and exact
devices. Duplicate enrollment digests or socket paths deny.

The selected GPU verifier uses `kind:"nvidia-helper"`,
`format_version:"nvat-local-v2"`, `ipc_version:"appraisal-v2"`, and `network_ids:[]`.
Its `artifact_sha256`/`executable` identify native worker bytes/path, not the daemon.
Its `trust_bundle_sha256` identifies enrollment bytes (inventory `trust-bundle`).
Its `claim_mapping_sha256` identifies this closed manifest (`claim-mapping`):

```json
{
  "schema": "teeport.gpu-worker-manifest.v1",
  "enrollment_sha256": "...",
  "launcher_sha256": "...",
  "worker_sha256": "...",
  "configuration_sha256": "...",
  "appraisal_policy_sha256": "...",
  "worker_socket": "/run/teeport-workers/nvidia.sock"
}
```

All digests are lowercase, nonzero SHA-256. Include launcher and native worker
bytes as `verifier` inventory; configuration bytes and the independently reviewed
appraisal subpolicy as `claim-mapping` inventory. The subpolicy must not reference
its enclosing manifest/enrollment/policy and create a hash cycle. These fingerprints
authenticate execution inputs, not CC-On/DevTools-off semantics.

Offline `check-config` checks manifest, enrollment, actual files, subpolicy and
declared serving count without opening a socket. Serving also constructs the
enrolled broker against the protected socket. Complete findings must match nonce,
evidence hash, exact enrolled identities, helper, configuration and subpolicy.
Admission independently matches their provenance against the installed policy.

## Deployment and limits

The canonical root-managed socket is below `/run/teeport-workers`, with root peer
credentials, no other-user access and root-owned non-writable ancestor directories.
The trusted unit binds the exact pinned launcher/helper/configuration inside
private network/device/filesystem/cgroup isolation. It enforces at most 10 seconds
worker wall time and 2 seconds kill/reap grace, retaining the connection until all
descendants terminate. A socket alone cannot authenticate that root deployment.

The enrolled broker shares one process-wide actual worker reservation with schema
and boot work. A successful exchange releases it only after the transport's cleanup
barrier. Errors/cancellation conservatively retain the reservation until restart.
Requests are at most 8 MiB including
escaped framing; replies are at most 64 KiB. No retry or public network acquisition
occurs in the worker. Full-runtime memory accounting reserves the shared 1-GiB
helper budget without changing schema-only foundation defaults.

## Evidence and qualification

Venice boot inputs are under `attestation.evidence`; duplicate supported aliases
must agree. Provider verification/custody/source annotations are not approval.
The bounded immutable `runtime.intel_collateral` bundle is mandatory and cannot be
overridden by provider fields. Its exact digest is pinned in both CPU/boot worker
manifests; production QVL signatures, CRLs and whole-lease validity remain mandatory.

`venice-zero70-v1` permits exactly 70 zero outer bytes after a complete v4 TD10
quote. The original inner quote must decode/re-encode exactly and authenticate
under unchanged production-root QVL. Nested extra padding cannot use this adapter.

The ignored `teeport-attestation` integration test
`actual_enrolled_socket_missing_state_never_constructs_verified_gpu` uses actual
native reports through the enrolled socket and requires incomplete appraisal to
deny. Its test-only input paths are `TEEPORT_TEST_GPU_PACKAGE` (JSON runtime helper
record), `TEEPORT_TEST_GPU_MANIFEST`, `TEEPORT_TEST_GPU_EVIDENCE` (exact raw report
payload), and `TEEPORT_TEST_GPU_NONCE` (expected fixture hex).

The analogous `teeport` library test
`production::tests::actual_enrolled_production_appraiser_missing_claims_cannot_dispatch`
uses the actual production GPU selector and checks no upstream connection. Both
require a disposable qualified VM with production-purpose enrollment and healthy
kernel-backed time. They do not prove fresh CPU binding or route admission.

Missing responder revocation and independent signed CC/DevTools semantics remain
mandatory denials. Independent workload, custody and deployment approval is still
required. No additional permitted unknowns or assurance profile exists.

## Unsupported complete state and future inputs

`teeport.nvidia.appraisal.v2` explicitly rejects CC-On/DevTools-off passes and
`gpu_requirements_established:true`. It has no supported complete-result version.
The service calls the real appraiser but cannot turn these partial findings into
`VerifiedGpu`; the local path returns a fixed `admission_denied` before inference.

A complete local adapter requires a separately reviewed protocol/version, exact
service/helper/configuration pins, authoritative signed CC-On and DevTools-off
semantics scoped to the actual report format/device/driver, authentic matching
fixtures, and every required device/RIM/responder chain and revocation proof.
An SPT enum, matching counts, shared nonce or successful partial appraisal is not
that mapping. The independent responder-revocation gaps remain separate from
the missing state semantics.

The signed NRAS verifier remains a library path for actual authenticated tokens
and an independently approved semantic mapping. The Venice adapter does not
invent `gpu_tokens` or treat an arbitrary `nvidia_payload` array as official NRAS
output. An operational NRAS path needs an approved actual token-acquisition
contract and exact official EAT/device-set/aggregate semantics; extracting device
tokens alone cannot imply aggregate or CPU attachment proof. Neither future path
removes independent workload/custody/build/log/key-sharing/worker-boundary review.
