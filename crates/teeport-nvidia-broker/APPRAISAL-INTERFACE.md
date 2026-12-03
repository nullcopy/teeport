# Authenticated appraisal v2 integration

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
