# Partial authenticated appraisal v2 integration

This revision authenticates individual GPU predicates, not full GPU security
state. The parser rejects CC-On/DevTools-off passes and
`gpu_requirements_established: true`. Consequently `complete()` always returns
`None` for accepted replies and cannot construct `AuthenticatedGpu`. Raw-report
production integration must deny the exact required missing claims. A complete
GPU-state implementation requires independently approved official semantics,
authentic fixtures and a reviewed protocol revision. Independent approval
remains mandatory.

The broker's `Broker::appraise` accepts the same evidence, challenge, expected
devices, mode, lease and cancellation arguments as `Broker::diagnose`.
It returns `AppraisalFindings`, not diagnostics or route admission.

`AppraisalFindings::devices()` exposes `DeviceFindings::identity()`,
`status(Check)`, `code()`, `missing_predicates()` and `validity()`.
`AppraisalFindings::complete()` returns a borrowed `AuthenticatedGpu` only
when every required predicate passes for the exact expected device set.
`AuthenticatedGpu::validity()` bounds the whole appraisal, including every
device/RIM/responder certificate and revocation response. Its constructor and
the reply parser are private. No serde, public raw constructor or diagnostic
conversion exists.

The helper uses `teeport.nvidia.appraisal-request.v2` and
`teeport.nvidia.appraisal.v2`, separate from diagnostic v1. Unknown signed
CC-On/DevTools-off mappings deny both profiles. The helper never admits routes.
The service must separately check CPU/key/workload policy and selected
relationship scope; an authenticated GPU is not attachment or serving-path
proof. `Broker::new` retains administrator-pinned immutable worker/config/policy.

Production containment also requires the deployment's networkless private
worker boundary. Direct `Runner` construction alone does not provide that
boundary. A service must not run the native worker with its network privileges.

## Attestation integration

`teeport-attestation::gpu::VerifiedGpu` can be populated only within its own
verification path after `AppraisalFindings::complete()` returns a private
`AuthenticatedGpu`. That handle exposes `nonce()`, `identities()`, `validity()`,
`evidence_sha256()`, `config_sha256()`, `policy_sha256()` and `helper_sha256()`.
The parent workspace must add its broker dependency and make the wrapper
constructor private. Policy authenticates config/helper pins; no caller-supplied
boolean or diagnostic can substitute for the handle. Configuration identity
is not an approved CC-state mapping; no mapping digest is invented here.

The current protocol cannot produce the handle: all claimed CC-On or
DevTools-off passes are rejected. A scoped mapping requires a reviewed new
protocol implementation and authentic matching fixtures. NRAS remains a
separate mode, not a fallback after local appraisal fails.

## Immutable enrollment and isolated transport

`nix/nvat/local-appraiser.nix` takes administrator-approved exact device IDs,
RIM descriptors, an OCSP cache descriptor, a GPU appraisal-policy digest,
launcher and isolated worker socket. It returns `{ helper, config, enrollment }`.
The generated `teeport.nvidia.local-enrollment.v1` record contains immutable
launcher/worker/config paths, exact digests, expected devices and
`worker_socket`. It contains no evidence, inference credentials or private keys.

The service loads it with:

```text
EnrolledBroker::new(enrollment_path, administrator_digest_pin)
    .appraise(raw_official_evidence, fresh_challenge, lease, cancellation)
```

The record digest must be independently authenticated by the service's
approved policy. `EnrolledBroker::enrollment_sha256()` exposes that trust-artifact
identity. The embedded GPU appraisal-policy digest can be a separately approved
subpolicy/mapping artifact referenced by the service policy; it must not contain
the enrollment/helper digest and create a cyclic hash dependency.
`expected_device_count()` and `policy_sha256()` let startup validation compare
the enrollment with the approved route's remote-GPU count and GPU subpolicy.
That remote-GPU count is not the gateway VM's locally attached GPU count.

The endpoint must be a canonical root-owned socket below `/run/teeport-workers`
in root-owned non-group/world-writable directories, with no other-user access.
The broker requires root listening-peer credentials and nonblocking connect.
The trusted systemd socket unit must run the exact pinned helper/config in its
private network/device/filesystem/cgroup boundary, enforce at most 10 seconds
wall time and at most 2 seconds kill/reap grace, and keep the connection until
the launcher and descendants have terminated. Its executable chain is the
packaged `worker-ipc` supervisor, fixed helper launcher, then native helper and
config. The broker writes one length-prefixed frame and keeps its write half
open: subsequent readability, including EOF, is cancellation to this supervisor.
Cancellation after a complete frame sends a zero byte, then retains the
connection and caller's processing slot through cleanup confirmation and EOF.
The supervisor wrapper is a big-endian u32 payload length, payload, exact
eight-byte `TPCL 00 00 00 01` trailer, and EOF. A zero payload is a confirmed
failure or cancellation, never findings. The supervisor emits the trailer only
after confirmed launcher/tree cleanup. Clients parse it at the exact frame
boundary, never by searching payload or discarded bytes.
Deadlines and invalid replies use the same cleanup barrier. Only a truncated
input frame is write-half-closed to abort input; it cannot launch a worker.
Cleanup uses bounded memory and the worker's wall-time/kill-reap envelope.
EOF alone, reset, a missing/truncated trailer, or surplus bytes do not establish
cleanup. Unconfirmed cleanup is unavailable and retains the shared capacity.
Replies outside the original 10-second UTC envelope cannot pass.
The broker cannot authenticate a root-managed service definition by inspecting
its socket, so that binding is part of administrator deployment policy.

The socket transport owns the single process-wide
`teeport_helper::HelperSlot` shared with schema and admission Runner calls.
Enrolled appraisal does not acquire a second guard. Pre-launch denials release
capacity. Once exchange starts, only exact cleanup confirmation and EOF release
it, including for failed or cancelled requests. Unconfirmed cleanup quarantines
capacity until process restart. Aggregate daemon/worker cgroups and restart
cleanup remain mandatory backstops.

Parent integration needs `teeport-attestation` to depend on this broker and use
the local branch for actual raw reports rather than parsing them as JWTs. Its
private `VerifiedGpu` wrapper must obtain `findings.complete()`, compare nonce,
policy/enrollment identities and expected count, then carry the conservative
validity. Missing completion remains `RequiredClaimMissing`; no externally
constructible boolean/result record is introduced. The parent's Cargo lockfile
must add the existing pinned `libc` dependency to `teeport-nvidia-broker`.
The lockfile change is only `"libc"` in that package's dependency list; no new
package/version/checksum is introduced. Socket tests/clippy run in an isolated
workspace copy with that lock entry, preserving parent-owned workspace files.
