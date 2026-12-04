# Attestation and admission policy

This normative contract implements ATT-01–ATT-08 in
[requirements.md](requirements.md). It specifies required behavior.
The [policy loader](../../crates/teeport-policy/README.md) validates closed
provenance records; it does not authorize inference. Authenticated proof assembly,
runtime admission and production routes require candidate-specific evidence; see
[qualification](../qualification/phase2.md).
[Threat boundaries](threat-model.md) and
[decision 0001](decisions/0001-evidence-admission.md) apply.

## Frozen minimum profile: `legacy-confidential-v1`

“Required” means missing, unknown, unsupported, contradicted or unverifiable
denies admission. “Permitted unknown” is visible in diagnostics and does not
silently become an established fact.

| Property | Minimum admission condition | Permitted unknown |
| --- | --- | --- |
| CPU identity | Independently valid Intel TDX quote, trusted chain/collateral, non-debug, all applicable TCB appraisals `UpToDate` | None |
| Challenge and key | Fresh local 32-byte challenge and exact secp256k1 inference key bound by the route's explicit legacy REPORTDATA format | None |
| Workload and custody | Explicit approved OS, measured workload/configuration, immutable serving images, key-provider/custody and confidential routing review | None for the decryption/forwarding trust boundary |
| NVIDIA GPU state | Authentic fresh appraisal of every required device, valid reference measurements and revocation checks, approved CC mode, secure boot on, debug/devtools off | None for required devices/state |
| CPU–GPU relationship | Authenticated binding of the approved CVM to its GPU evidence/set, at least approved boot-bound scope, and reviewed protected CPU–GPU channel/configuration | Runtime continuity beyond this observation is not proven |
| Gateway–worker path | Every plaintext hop enumerated; same-CVM execution or approved measured enforcement of attested worker identity/protected forwarding | Actual per-request scheduling is not cryptographically proven |
| Model | Explicit Venice model ID and reviewed route mapping; dispatch uses exactly that mapping | Exact weights/provenance and per-request hardware execution proof |
| Legacy recipient/response | Honest-Venice assumption explicit; valid encryption and parser checks | Authenticated reply recipient, request/response binding and stream finality are absent, not attestation claims |

Separate valid CPU/GPU reports, shared nonce, same hostname or a provider boolean
do not establish CPU–GPU attachment. Boot-bound observation is an acceptable
**scope**, not a bypass for missing NVIDIA authentication or unknown attachment.
The signed/replayed boot evidence must commit to underlying GPU evidence whose
device identities and required state are verifiable. Count plus an unavailable
evidence hash cannot establish that device-set binding.

`cc_mode=on` is the minimum profile's supported mode. Protected PCIe (`ppcie`)
requires a separately reviewed profile identifying fabric topology, authenticated
NVSwitch locked state, GPU/switch set and the unencrypted NVLink trust boundary.
It is not automatically equivalent to CC-on. CPU-only or missing-GPU routes do
not satisfy this GPU-required profile.

## Limited-assurance profile: `legacy-operator-trusted-route-v1`

[Decision 0006](decisions/0006-limited-assurance-operating-contract.md) defines
this separate, explicit operator-trust contract. It does not change the strict
profile above. Both profiles require independently authenticated CPU evidence,
fresh challenge/exact-key binding, independent workload/configuration/custody
approval and authentic fresh GPU appraisal with every required security state.
Neither permits stale collateral, missing revocation coverage, untrusted time,
unknown CC/DevTools mapping, self-approved workloads or optional GPU evidence.

Only `cpu_gpu_relationship` and `confidential_serving_path` become additional
permitted unknowns. The operator is trusted to attach the appraised devices to
the authenticated CPU, protect CPU–GPU transport and honor declared protected
gateway/worker routing. No authenticated attachment or complete serving-route
proof is claimed. The original four permitted unknowns remain unchanged.
Known contradictory/failed evidence is not a permitted unknown.

Measured workload verification still runs. Every declared plaintext workload
needs independent provenance-backed approval; the missing proof that actual
dispatch follows that declaration is the route concession. A gateway quote
does not authenticate an undeclared worker, and route uncertainty cannot be
used to bypass approval of a known decryptor.

Independent immutable source/container/custody approval and approval of any KMS
roots actually used as trust anchors are local policy/provenance predicates.
An unknown complete-runtime KMS path does not require a fabricated root.
Authenticated quote, full
boot/image replay and key-provider measurement matching are separate required
evidence predicates. Neither is replaced by a provider declaration.
`CpuPolicyFindings` alone proves neither actual container enforcement nor
continuous key confinement or every KMS release on the complete serving route.
Only that residual complete-runtime claim may remain unknown as
`confidential_serving_path` in the limited profile. It is not a passing
cryptographic custody/KMS finding. Missing approval artifacts, mismatched
measured values, unapproved roots, and any failed signature/root check needed
for evidence, exact-key binding or the selected attested channel still deny.
See the [predicate separation](decisions/0006-limited-assurance-operating-contract.md#workload-approval-versus-complete-runtime-enforcement).

Policy selects the profile explicitly; runtime errors never switch profiles.
The limited profile uses `minimum_relationship_scope="operator_trusted"`,
requires `cpu`, `key_nonce`, `workload`, `gpu_state`, and explicitly lists both
additional unknowns in every route. `legacy-confidential-v1` still requires all
six properties and `minimum_relationship_scope="boot_bound"`. Both retain the
measured-boot verifier, independent workload/custody approval and authenticated
CPU/replay matching. The limited profile's exact records below do not require
invented attachment/path proof digests. Changing profile
requires a reviewed new epoch. Fixed diagnostics identify profile, unknown
properties and operator trust, never `cpu_gpu_scope=boot_bound` or “verified
complete route” for the limited profile.

## Evidence acquisition and Intel verification

1. Select a route from trusted policy, not the incoming URL or model catalog.
   Generate 32 unpredictable bytes using the OS CSPRNG; on entropy failure deny.
   Encode as exactly 64 lowercase hex characters. Associate challenge, route,
   credential scope, key acquisition and monotonic start time; never reuse a
   challenge for a new acquisition. Complete acquisition/appraisal within 30 s;
   the challenge may be at most 60 s old at dispatch.
2. Parse bounded evidence with strict field types and duplicate-member rejection.
   Reject conflicting key aliases, unsupported format/version/TEE/algorithm,
    invalid base64/hex, bytes inconsistent with the route's explicit
    `quote_framing`, nested quote padding and integer/length overflow.
   Treat `verified`, `server_verification`, model names and echoed nonce as
   untrusted annotations. Echo equality is useful validation but not freshness.
3. Give the original canonical inner quote and collateral to the pinned
   unmodified DCAP verifier. Default `quote_framing="exact"` accepts no tail.
   Explicit `venice-zero70-v1` accepts only v4 TDX TD10 plus exactly 70 outer
   zero bytes after the decoder-declared complete quote, with strict inner
   decode/re-encode equality. It neither signs the outer tail nor changes QVL.
   [Decision 0008](decisions/0008-explicit-quote-envelope-framing.md) defines
   alias, length, digest and no-fallback rules.
   Authenticate the quote signature, QE report and its attestation-key binding,
   PCK chain to the explicitly trusted Intel root, certificate constraints and
   validity, signed QE identity, signed TCB information, PCK and root CRLs and
   applicable revocation coverage. Required Intel TDX module/platform/QE
   appraisals must all pass. Verify quote type/version and report structure.
   Do not treat successful parsing or a library's partial report as all checks.
4. Check TD debug attributes using the verifier's parsed report, not an
   unchecked fixed offset. Reject debug and unsupported/reserved security
   attributes unless the reviewed format explicitly defines them. Reject
   unacceptable TCB statuses even when cryptographic verification succeeds.
5. Interpret REPORTDATA only from the cryptographically verified quote.
   Independently recompute the selected legacy binding below. Replay measured
   event logs against quoted MRTD/RTMRs with an established unmodified verifier
   when the profile depends on those events; reject incomplete/mismatched logs.
   Compare the resulting identity/configuration with approved reference values.
6. Retain typed authenticated claims, evidence digests, source scope, verifier
   identity, appraisal time and earliest expiry. Produce `VerifiedEvidence`,
   not an admitted handle. A library success with missing required claims
   remains a policy denial.

Collateral origins are not trust anchors. Even collateral fetched from a trusted
PCCS must pass signatures, CRLs, freshness and chain checks. Root trust comes
from the reviewed policy/package, not the quote's supplied root certificate.

### Exact legacy binding

The supported encryption algorithm is `ecdsa` in Venice's header vocabulary:
secp256k1 ECDH, not an ECDSA signature over the request. Parse one valid nonzero
curve point; normalize only the documented 64-byte `x || y` or 65-byte
`04 || x || y` forms to the latter. Reject compressed keys, wrong lengths,
off-curve/infinity points, conflicting aliases and unsupported algorithms.

Let `K` be that exact normalized public key used for message encryption and
`X-Venice-TEE-Model-Pub-Key`. Derive Ethereum address
`A = Keccak256(K[1..65])[12..32]` (20 raw bytes; **not** SHA3-256 and not ASCII
hex). Compare a supplied signing address, if present, with this derivation.

Supported route-specific evidence encodings are:

```text
legacy-address-nonce-v1:
    REPORTDATA = A || zero[12] || N
legacy-address-spki-nonce-v2:
    REPORTDATA = SHA256(A || S) || N
```

`N` is the raw 32-byte locally generated challenge. `S` is a 32-byte SHA-256 of
leaf certificate SubjectPublicKeyInfo DER, not a certificate fingerprint string.
Compare all 64 REPORTDATA bytes. v2 additionally requires the corresponding
attested channel and TLS key custody to be established for the hop where that
binding is used. Venice TLS termination is not automatically the worker's
attested TLS endpoint.

These layouts are source-confirmed in pinned provider
`src/aggregator/service/e2ee.rs:50–143`, including address derivation from the
legacy key, rather than its canonical ACI keyset. They are **not** a claim that
every Venice route uses either layout. Freeze one encoding per approved route
after stored-fixture and fresh route validation; do not trial multiple layouts
until one passes. The source's missing-nonce and hashed-arbitrary-string nonce
compatibility branches are not supported by this profile.

An address commitment binds the exact key through the collision resistance of
Ethereum's 160-bit address construction; it is not a full 256-bit public-key
digest. Document this accepted legacy limitation. Canonical ACI keyset matching
cannot substitute for this computation. Conversely, a valid hardware quote with
legacy REPORTDATA failing a canonical ACI binding test is a binding-format
mismatch, not proof the Intel quote is cryptographically invalid.

## NVIDIA verification and relationship appraisal

Required GPU evidence must carry signed hardware reports, their certificate
chains and reference-integrity/firmware appraisal material, or a signed result
from an explicitly trusted official verifier that performed those checks.
Use established NVIDIA verification, not custom SPDM/X.509/JWT cryptography.
[Dependencies](dependencies.md) records candidate packaging and unresolved gates.

For every required GPU, require authenticated evidence identity, report
signature, trusted NVIDIA chain with applicable revocation/OCSP and validity,
reference manifest signature and measurement/driver/VBIOS appraisal, challenge
equality from signed claims, and all required state: CC-on, secure boot true,
debug disabled, devtools false. Require complete expected device count and
unique identities; reject duplicated, missing or surplus devices not explained
by the approved topology. A top-level aggregate “pass” cannot hide a failed,
unsupported or skipped required per-device check.

For remote verifier results, authenticate the inner result signature and
algorithm, approved issuer, trust chain/key, audience when defined, issuance,
not-before and expiry, nonce, evidence/device identities and required appraisal
claims. The verifier profile must map actual signed claim names/versions to
these semantic properties; absent claim mapping blocks profile enrollment.
Reject `alg=none`, HMAC with a public key, algorithm confusion, unsupported
critical headers, duplicate claims and untrusted embedded `jku`/`x5u` URLs.
JWKS retrieval is only from policy origins; token headers cannot select trust
anchors. Unknown `kid` permits one bounded trusted key refresh, never key
acceptance from the evidence. TLS alone or decoding a JWT payload is not signed
result verification. An outer SDK wrapper signed with a fixed public/shared
test secret is not a NVIDIA trust anchor.

For a local helper, authenticate invocation/output via a private inherited pipe
or owner-restricted Unix socket and a fixed immutable executable, not an
unauthenticated loopback “verified” service. Bind its response to protocol
version, request ID, evidence digest, challenge, helper/package fingerprint,
policy/profile and trusted appraisal time. If the helper receives remote signed
results it must authenticate those signatures, not merely relay decoded claims.
Remote helper services additionally require mutually authenticated transport or
a signed result verified under administrator-pinned keys with the same context.
No caller credential or conversation is sent to the helper/NVIDIA service.

For `legacy-confidential-v1`, relationship mechanisms must be explicit per route:

- **Accepted minimum scope:** quoted/replayed approved OS boot measurements bind
  the GPU evidence digest and device set before the OS's `system-ready` boundary.
  Independently authenticate the committed evidence and match fresh runtime GPU
  identities to that set. Review OS enforcement of secure attachment, protected
  transport, key release and workload startup. Quote freshness does not make old
  boot GPU evidence fresh; fresh runtime evidence is independently required.
- **Stronger scope if available:** an authenticated session/topology statement
  ties current GPU identities/protected channel to the quoted workload and
  challenge. Its signer, custody, format and validation must be reviewed before
  use; a claimed session ID alone is insufficient.
- **Not accepted:** unrelated CPU and GPU quotes, a nonce echoed by JSON,
  unbound NRAS success, or a boot event emitted by an untrusted application.

The boot-bound profile does not prove post-boot reassignment cannot occur merely
because a hash matches. Its OS/workload review must justify the trusted
attachment/channel enforcement for the admitted lifetime. Diagnostics must state
`cpu_gpu_scope=boot_bound`, `runtime_serving_proof=unknown`. If this justification
or the underlying identity link is unavailable, deny `binding_missing`.
For the limited profile that missing link is explicitly unknown under operator
trust, not a successful relationship appraisal. All GPU authenticity/state
checks above still run and failures deny.

## Policy provenance, time and revocation

Policy is administrator-controlled, credential-free, versioned data distributed
with a reviewed Teeport release/Nix closure. Configuration supplies the expected
SHA-256 of the exact policy bytes. A root-owned persistent epoch/digest record,
outside rollbackable application generations and provider control, must match
that policy. Files must not be writable by the service account or callers.
This is the minimum authenticated distribution mechanism; a future remote policy
feed must use signed envelopes under offline administrator roots, not HTTPS
alone. No trust-on-first-use or automatic measurement/model enrollment exists.

Each workload approval records source revision, immutable build/image digests,
reproduction/review evidence, reviewer and approval artifact digest. A release
tag, public hash page, measured compose hash or provider signature alone is not
independent workload approval. Review plaintext export/logging, mutable images,
secret provisioning, Host-dependent routing and every onward plaintext hop.
The inspected Phala-direct documentation notes compose integrity without image
pinning and exported logs; those are review findings, not approved behavior.
Establish boot-event support from the exact admitted OS and verifier revisions,
not a different release's documentation.

Use administrator-trusted host UTC synchronized before admission, with at most
30 s estimated uncertainty. Provider timestamps/HTTP Date cannot set trusted
time. For validity `[not_before, not_after)`, the whole uncertainty interval must
fit inside it. For maximum age, use the worst-case age. No positive expiry grace
is allowed. Use monotonic elapsed time for challenge/cache deadlines; wall-clock
rollback or unexplained wall/monotonic divergence greater than 30 s invalidates
all admissions until clock health is restored. After suspend, reappraise time
and evidence. The qualified `x86_64-linux` implementation invokes raw
`SYS_adjtimex` with `modes=0` through the pinned `libc::syscall` wrapper, not
glibc's `adjtimex` function. Reject a failed query, `TIME_ERROR`,
`STA_UNSYNC`, `STA_CLOCKERR`, negative/overflowed `maxerror`, or uncertainty above
the profile bound. Conservatively include the query's sampling interval with
the kernel's microsecond `maxerror`. Compare UTC with monotonic and boot-time
elapsed clocks to detect jumps and suspend; query again at admission, dispatch
and release. The trusted host administrator must configure a functioning
time-sync service. This trusts host clock discipline, not a provider timestamp,
and does not claim cryptographic authentication of NTP. `SystemTime::now()` alone
is insufficient. The read-only syscall permission is specified in
[operations](operations.md#service-confinement).

Only `UpToDate` is allowed for all applicable Intel TCB/QE/module status.
`OutOfDate`, `ConfigurationNeeded`, `SWHardeningNeeded`, combined variants,
`Revoked`, unknown and unavailable statuses deny. GPU required appraisal must be
pass/current with no ignored required warning. No `allow_stale_tcb`,
`skip_crl`, `skip_gpu`, insecure TLS or accept-unknown switches exist in the
production profile. Diagnostics can record other statuses but cannot admit.

Never use expired/not-yet-valid certificate, CRL, TCB information, QE identity,
reference manifest or signed verifier result. Missing next-update/expiry for a
required freshness-bearing artifact denies unless a reviewed signed format
defines its lifetime and the profile fixes a stricter bound. Failure to fetch
fresh required revocation data at its deadline denies; do not use stale-on-error.

Policy epochs increase monotonically. Changing roots, verifier, measurements,
route mapping, bindings or required properties requires a reviewed new epoch.
Maintain the root-owned epoch/digest record using the offline deployment updater
in [operations](operations.md#lifecycle-and-recovery-runbook). Lower epochs and
same-epoch/different-digest substitutions fail. Startup, dispatch and release
require an exact match with that record; a missing or unreadable record fails.
The daemon cannot write or initialize it and has no persistent writable state.
Intentional software rollback uses a new epoch reapproving reviewed older artifacts; never
resurrect known-revoked identities. A revocation update removes routes/keys/
workloads and increments a process admission generation atomically. All affected
handles and cache entries expire immediately; queued work must reappraise.
Cancel affected in-flight work and suppress unvalidated output, while reporting
no guarantee of remote cancellation/billing reversal. No update failure can
restore an earlier epoch; invalid startup policy prevents serving.

## Example policy data and strict schema

The following is a **non-admitting, syntactically concrete design fixture**.
There are no sample live measurements or implicit approved routes. Offline
diagnostics may parse it, but `serve` must reject a `design-fixture` policy and
it cannot satisfy ATT-08. A valid production policy may have an empty local
active-route selection in daemon configuration; readiness then means initialized
resources, not usable inference.
The zero digest identifies a fixture only and is prohibited in production.

```json
{
  "schema": "teeport.policy.v1",
  "profile": "legacy-confidential-v1",
  "epoch": 1,
  "purpose": "design-fixture",
  "not_before": "2026-12-01T00:00:00Z",
  "expires_at": "2027-01-01T00:00:00Z",
  "provenance": {
    "approval_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
    "reviewers": ["fixture-only"]
  },
  "limits": {
    "challenge_seconds": 60,
    "admission_seconds": 60,
    "execution_seconds": 180,
    "collateral_cache_seconds": 3600,
    "clock_uncertainty_seconds": 30,
    "evidence_bytes": 8388608,
    "collateral_object_bytes": 8388608,
    "evidence_cache_entries": 64,
    "collateral_cache_entries": 256,
    "fetch_seconds": 20,
    "total_verification_seconds": 30,
    "fetches": 16,
    "safe_fetch_attempts": 2
  },
  "intel": {"tee": "tdx", "tcb_statuses": ["UpToDate"], "debug": false},
  "gpu": {
    "required": true,
    "cc_modes": ["on"],
    "secure_boot": true,
    "debug": false,
    "devtools": false,
    "minimum_relationship_scope": "boot_bound"
  },
  "network_profiles": [],
  "verifier_profiles": [],
  "workloads": [],
  "routes": []
}
```

The normative schema is closed, typed records (all fields required unless
explicitly optional below), with duplicate keys and unknown fields rejected at
every level. A machine-readable implementation of this schema and fixture
validation are required before implementation qualification:

| Record | Fields and validation |
| --- | --- |
| Root | Exact `schema="teeport.policy.v1"` and `profile` equal to `legacy-confidential-v1` or `legacy-operator-trusted-route-v1`; positive u64 `epoch`; `serve` requires epoch and exact-byte digest to match the deployment floor record, while the offline updater permits only increasing epochs or an identical epoch/digest; `purpose` is `production` or `design-fixture`; `not_before` and `expires_at` are UTC RFC3339 whole-second timestamps, ordered with lifetime ≤31 days and valid under trusted time; provenance/limits/intel/gpu as above; `network_profiles`, `verifier_profiles`, `workloads`, `routes` are unique-ID arrays |
| Provenance | `approval_sha256`: lowercase 64-hex, nonzero in production; nonempty unique `reviewers`: bounded printable identifiers; approval artifact is independently reviewed, not an endpoint URL |
| Limits | Positive bounded integers; no floats/coercions; challenge/admission ≤60 s, execution ≤180 s, collateral cache ≤3600 s, uncertainty ≤30 s; evidence/collateral object ≤8 MiB; evidence entries ≤64, collateral entries ≤256, per fetch ≤20 s, total verification ≤30 s, aggregate fetch attempts ≤16, `safe_fetch_attempts` ≤2 including the first send; reductions allowed, infinity/overflow rejected |
| Intel/GPU | Exact minimum values above; broader statuses, debug true or GPU optional are errors in both profiles; relationship scope is exactly `boot_bound` for strict, `operator_trusted` for limited |
| Network | `id`, `role` (`venice`, `collateral`, `nvidia`, `worker`), `origin` (exact HTTPS host/port 443), `paths` (nonempty exact paths/templates with typed bounded substitutions), `trust_bundle_sha256`; no URL credentials/fragment/query wildcards, no role mixing |
| Verifier | `id`, `kind` (`intel-local`, `measured-boot-helper`, `nvidia-helper`), `artifact_sha256`, `format_version`, `trust_bundle_sha256`, `claim_mapping_sha256`, `network_ids`; helpers additionally `executable` (absolute immutable store path), `ipc_version`; measured-boot helper has no runtime network IDs; all digests nonzero; paths are trusted local config, never evidence-controlled |
| Workload | `id`, `approval_sha256`, `source_revision`, `os_image_sha256`, `compose_sha256`, nonempty `container_image_sha256s`, `measurement_profile_sha256`, `key_custody_profile_sha256`; `serving_path_profile_sha256` additionally required in strict, may be absent only in limited as specified below; independent immutable source/workload/custody approval and authenticated measured-value matching remain required |
| Route | `id`, `model` (exact bounded catalog identifier), `protocol`=`venice-legacy`, `binding` (one of the two encodings above), optional `quote_framing` (closed enum `exact` default or `venice-zero70-v1`), `network_id`, `workload_ids`, `intel_verifier_id`, `measured_boot_verifier_id`, `gpu_verifier_id`, `credential_scope`=`request-key`, `required_properties`, `permitted_unknown_properties`; limited additionally requires the `serving_devices` record below and closed `token_limits`; strict rejects both fields; referenced IDs must exist and match roles; nonempty `workload_ids` includes every declared plaintext decryptor/forwarding workload, each independently approved |
| Route properties | Strict requires `cpu`, `key_nonce`, `workload`, `gpu_state`, `cpu_gpu_relationship`, `confidential_serving_path`; its only permitted unknowns are `exact_weights`, `per_request_gpu_execution`, `post_observation_runtime_continuity`, `legacy_authenticated_exchange`. Limited requires the first four properties and explicitly permits unknown `cpu_gpu_relationship` and `confidential_serving_path` in addition to those original four; no other concessions or overlapping sets |

All identifiers are 1–128 ASCII letters/digits/`._-`, except local paths and
origins; model IDs are 1–256 under the same alphabet. Each array has at most
256 elements and the policy is at most 1 MiB with JSON depth ≤32. Approval
profiles are immutable digest-addressed reviewed data inside the same trusted
closure, never arbitrary network references. Production requires nonempty roots,
verifiers, networks, workloads and routes, no fixture purpose/sentinels, and at
least one explicitly reviewed route record. A self-published quote cannot fill these
records. A structurally valid production policy is still not acceptance evidence.

### Route token limits

Every `legacy-operator-trusted-route-v1` route requires a non-null closed
`token_limits` object with exactly these four fields:

| Field | Validation |
| --- | --- |
| `context_tokens` | Integer 1 through 9007199254740991 (2^53−1) |
| `input_tokens` | Same integer range; at most `context_tokens` |
| `output_tokens` | Same integer range; at most `context_tokens` |
| `token_estimator` | Exactly `utf8-bytes-v1` |

No defaults, unknown fields, null values, duplicate decoded keys, unsupported
estimators, zero ceilings or integers outside that range are accepted.
`legacy-confidential-v1` continues to reject `token_limits`, including null;
its schema is unchanged and it supplies no reviewed token-limit entries for
active service configuration. Synthetic fixture ceilings are not model approval.

Exact installed policy bytes supply reviewed route ceilings to offline checking
and production startup. Local configuration can narrow but cannot widen any
ceiling. Catalog metadata, caller values and successful hardware appraisal
cannot authorize a larger budget.

`utf8-bytes-v1` counts the exact encoded system instruction plus normalized
transcript UTF-8 bytes, including history, tools, schemas, escaping and wrappers,
then adds exactly **256** framing tokens. The resulting input estimate must fit
`input_tokens`; reserved `max_tokens` must fit `output_tokens`; their sum must
fit `context_tokens`. All conversions/additions are checked. If `max_tokens`
is omitted, reserve the entire configured default narrowed to the effective
route output ceiling. This conservative estimator is not a provider tokenizer.

The request boundary applies local narrowed ceilings before acquisition.
The private admitted route retains the policy's exact ceilings, checks actual
protected-transcript counts before encryption and rechecks installed-policy
ceilings and those retained counts at dispatch. Public request metadata,
ciphertext size and caller-supplied codec limits cannot replace that check.

### GPU adapter selection

The selected `nvidia-helper` verifier's `format_version` chooses signed NRAS
(`v1` or `nras-es384-v1`) or the enrolled raw-report adapter (`nvat-local-v2`).
They do not automatically fall back to each other. The local format uses
`ipc_version="appraisal-v2"`, no network IDs, exact native worker identity,
an enrollment trust artifact and a closed GPU-worker manifest referencing the
independently reviewed appraisal subpolicy. See the
[operating input contract](operations.md#gpu-trust-and-evidence-inputs).

The local raw-report service bridge is implemented, but
`teeport.nvidia.appraisal.v2` rejects CC-On/DevTools-off passes and
`gpu_requirements_established:true`. Accepted partial findings cannot construct
a complete authenticated GPU proof under either assurance profile.
A complete local implementation requires a reviewed protocol revision,
independently approved authoritative state semantics, authentic matching
fixtures and all required chain/revocation findings. Supplying a mapping
approval alone does not make the current protocol complete or enroll a route.

### Profile-specific workload artifact records

No zero hash, empty string, dummy document or asserted authenticated link may
stand in for permitted unknown attachment/serving proof. Use the following
closed schemas; their different names distinguish independent review from
cryptographic complete-route enforcement.
The new measurement/custody schemas retain the existing `measurement-profile`
and `key-custody-profile` inventory kinds respectively.

| Artifact | `legacy-confidential-v1` | `legacy-operator-trusted-route-v1` |
| --- | --- | --- |
| Measurement | Existing `teeport.measurement.v1`, including required authenticated GPU-binding method and approved KMS-root references | `teeport.measurement.cpu-replay.v1`, exact fields below; no invented GPU-binding method or KMS-root reference |
| Key custody | Existing `teeport.key-custody.v1`; all required references, lifetime semantics and actual channel/custody checks retained | Mandatory independently reviewed `teeport.key-custody-profile.v2` below with explicit local observation-use horizon, or the existing stricter record with genuine required evidence; never omit custody approval |
| Authenticated serving path | Mandatory non-null `serving_path_profile_sha256` resolving to `teeport.serving-path.v1` with genuine required records | `serving_path_profile_sha256` may be omitted or null, both meaning authenticated complete-route/attachment proof is unknown; a supplied digest must resolve and be genuine, not a placeholder or proof by implication |

Absence of the serving-path profile does not omit declared-decryptor review.
The route's `workload_ids` and referenced independent workload approval
artifacts must enumerate and approve every declared plaintext workload and its
immutable source/images. The approval describes declared forwarding and the
operator assumption, explicitly distinguishing them from an authenticated
serving path. An undeclared known decryptor or missing workload approval denies.

The limited measurement artifact has exactly these fields, all required:

| Field | Validation |
| --- | --- |
| `schema` | Exactly `teeport.measurement.cpu-replay.v1` |
| `id`, `tee`, `quote_format` | Bounded identifier; `tee="tdx"`; fixed supported TDX format for the route, never format guessing |
| `mrtd`, `rtmrs`, `td_attributes` | Same exact expected measured values and non-debug constraints as the strict measurement record; four RTMR values |
| `os_event_replay` | Nonzero digest resolving to a `verifier` artifact for the pinned full CPU/boot/image verifier |
| `vm_config_sha256`, `mr_system`, `mr_aggregated`, `key_provider_info_sha256` | Nonzero digests; authenticate/replay and match the actual quoted OS/configuration/key-provider observations against these approved expectations |
| `expected_gpu_count` | Integer 0–256 describing the local quoted CPU VM's approved boot/image topology, matched during CPU/replay verification; not the serving device count |
| `system_ready_event` | Exactly `system-ready`; complete authenticated replay still required |

`gpu_identity_binding` and `allowed_kms_roots` are **absent**, not null or fake
values, in this CPU/replay-only schema. Its only nested artifact reference is
`os_event_replay` of kind `verifier`. It does not establish GPU state, custody,
KMS-root authentication or attachment. Strict rejects this schema.

#### Local CPU topology and serving devices

For the limited profile, `expected_gpu_count` in the CPU/replay artifact is
local to the authenticated CPU VM. A quoted gateway may have zero local GPUs.
It does not follow that inference is CPU-only, that a separate worker is
authenticated by the gateway, or that GPU evidence is optional.

Every limited route has a required, non-null closed `serving_devices` record
with exactly `gpu_count`: integer 1–256. This is the independently reviewed
declared serving device count, not authenticated attachment or scheduling
evidence. The GPU appraiser receives this count, not the CPU/replay count.
All reported serving devices still require authentic fresh evidence, unique
identities, nonce binding, RIM/revocation/security-state appraisal and lease
coverage. The canonical signed-token adapter's narrower supported device limit
still applies; unsupported required counts deny.

For example, local `expected_gpu_count=0` with
`serving_devices={"gpu_count":4}` means authenticate the zero-GPU gateway's CPU/
boot observations and independently appraise four required declared serving
GPUs. The link between them remains explicitly unknown under operator trust.
Count equality, shared nonce and provider declarations cannot establish that
link. A serving count of zero or an absent/invalid GPU appraisal still denies.

The strict profile keeps its original measurement count and relationship
requirements and does not accept the limited-only `serving_devices` field.
Do not silently reinterpret a legacy CPU-policy count as a complete serving
topology. Diagnostics distinguish local quoted GPU count, declared serving
count and actual authenticated device findings.

The limited custody artifact has exactly these required fields:

| Field | Validation |
| --- | --- |
| `schema`, `id` | Exactly `teeport.key-custody-profile.v2`; bounded identifier |
| `custody_review_sha256` | Nonzero digest resolving to an `approval` artifact containing an independent review of the pinned workload/key-provider source, declared release/no-export design, local use horizon and unproven complete-runtime enforcement |
| `maximum_observed_key_use_seconds` | Integer 1–3600; each local authorization's entire chosen lease must fit the horizon anchored to its fresh challenge's trusted acquisition start; not remote key issuance/age/rotation or forward secrecy |
| `allowed_kms_roots` | Unique array of real reviewed `trust-bundle` digests, at most 256; may be empty if no KMS-root-authenticated runtime-path claim is made or used to satisfy an admission check |

This review artifact does not require a fabricated TLS-custody, protected-channel
or authenticated KMS-release proof. Every supplied KMS-root digest must resolve
to actual reviewed bytes. Empty roots do not approve arbitrary roots, establish
key custody, or permit skipping any signature/chain validation required for
CPU/GPU evidence or key binding. The selected v2 legacy binding still requires
its actual attested TLS/key-custody checks and cannot use the review-only record
as their substitute; without the stricter record and required channel evidence,
that route denies. Strict rejects the review-only schema.

[Decision 0007](decisions/0007-observed-key-use-horizon.md) defines the exact
local deadline and evidence limits. A fresh quote for the same long-lived key
does not make the key cryptographically new. The new schema rejects
`maximum_key_lifetime_seconds`; strict retains that field's existing semantics,
without substituting a local quote timestamp for required remote validity.

Profile dispatch and nested-reference validation must use the schema discriminator
before decoding its closed fields. Require the limited route's two explicit
unknown declarations when the optional authenticated serving-path record is
absent. Do not represent omitted records as successful `CpuPolicyGap` checks.
GPU RIM, revocation, signed state and authoritative CC/DevTools mapping remain
mandatory; incomplete GPU appraisal denies while implementation/material is
unavailable. No additional assurance profile or GPU-state concession is defined.

## Cache, credentials and dispatch state machine

The initial profile uses a new challenge per inference admission. A handle is
request-local and single-dispatch; it is not a bearer token exposed over HTTP.
There is no cross-request cached admission or reuse of fresh-challenge evidence.
Evidence cache entries are bounded request-local/single-flight acquisition
results, not authorization for a later challenge. Collateral can be reused only
after authentication within
`min(fetch + 3600 s, every applicable nextUpdate/expiry)`.

Any evidence/derived-state key contains route/model, normalized encryption-key
fingerprint, challenge identity, policy fingerprint/epoch/admission generation,
verifier/package identity and opaque caller credential partition. Use an
in-memory random partition indexed privately by a keyed process-local digest
of the full credential; neither raw keys nor stable credential hashes enter
logs. Remove credential-associated state after its bounded request lifetime.
Public authenticated collateral may be shared by artifact identity and trust
profile; credential-bearing HTTP client defaults/cookies must never be shared.
Do not persist caller credentials or evidence containing them.

```text
UntrustedBundle
  -> ParsedBoundedEvidence
  -> AuthenticatedClaims (CPU and GPU verifiers)
  -> VerifiedEvidence (bindings, scope, deadlines, explicit unknowns)
  -> PolicyAppraised (all required claims established under current epoch)
  -> AdmittedRoute (private constructor, one request, exact route/key/scope)
  -> DispatchChecked -> Consumed
any state -> Denied / Cancelled / Expired
```

An authentic CPU report can coexist with a failed GPU result in diagnostics,
but cannot reach `PolicyAppraised`. `DiagnosticReport` has no conversion to
`AdmittedRoute`. No inference-network API accepts `EvidenceBundle`, a boolean,
or a diagnostic report as authorization.

There are three distinct lifetimes:

1. **Acquisition:** finish verification within 30 s; challenge age at dispatch
   must not exceed 60 s. No claim is made that a quote contains a trusted
   generation timestamp merely because its challenge is fresh.
2. **Dispatch window:** handle dispatch deadline is the minimum of challenge
   start +60 s, admission time +60 s and authenticated artifact/key/policy
   validity, conservatively reduced for clock uncertainty. Cache TTL is not an
   inference execution deadline.
3. **In-flight lease:** at dispatch fix a finite execution/release budget
   (default and maximum 180 s from dispatch, or a shorter explicit request
   budget). An outer API total-request deadline still applies: with the current
   180-second total default, verification/queueing consumes part of that budget.
   Compute and record the remaining execution allowance before dispatch, never
   extend the outer deadline. Every required certificate/collateral/reference/signed-result,
   encryption-key validity bound and policy expiry must cover the **entire**
   chosen budget, including uncertainty. Otherwise deny `admission_expired`
   before sending; do not silently shorten the requested budget or refresh a
    binding mid-generation. Limited `teeport.key-custody-profile.v2` supplies a
    local observed-use horizon, not an invented remote key expiry or issuance
    time. A genuinely required strict remote-validity condition still needs
    its own authenticated or independently source-reviewed enforceable basis;
    uncertainty cannot pass as a local quote-age calculation.

At dispatch atomically check unused state, exact credential partition/model/
protocol/key, current policy and revocation generation, healthy time, dispatch
deadline and the lease-coverage condition. Sealing uses only that key.
Expiry/rotation while queued requires fresh acquisition and resealing, never
replacement under an old handle.

An accepted execution may finish after the 60-second acquisition/dispatch window.
That is not evidence-cache reuse and does not fail solely because the challenge
is now older than 60 s. Before release require completion within the fixed
in-flight lease, healthy time, unchanged accepted policy/revocation generation,
and continued required artifact/key/policy validity. Expiry at release rejects
the entire buffered result; never release partial content/tools. Known
revocation cancels/suppresses output immediately. Observing a newer provider key
does not alone revoke an old in-flight lease; an explicit key revocation or
custody policy requiring immediate rotation does. New requests must acquire and
admit the new key. These rules do not prove actual remote execution.

## Network containment and errors

Use separate inference/evidence/collateral/helper clients. Default-deny all
destinations except policy role-specific HTTPS origins and paths. Disable
redirects, proxy environment inheritance, cookies, automatic credential
forwarding and decompression unless bounded after decompression. Normal TLS
certificate/hostname validation is mandatory; never accept arbitrary AIA/CRL/
JWKS/manifest URLs from evidence. Where vendor signed collateral transport
requires HTTP, it needs an explicitly reviewed fixed-origin collateral-only
exception; absent such a profile deny, never broaden to arbitrary HTTP.

Resolve and validate destination IPs at each connection, including IPv4-mapped
IPv6; reject loopback, private, link-local, multicast, reserved, unspecified and
metadata destinations. Prevent DNS rebinding by connecting only to validated
resolved addresses while keeping TLS hostname verification. Path/template
parameters are typed and percent-encoded, not concatenated arbitrary URLs.
Bound fetch attempts to 16 per appraisal (including retries), concurrent fetches
to 4, certificate-chain depth to 8 and total evidence/collateral data to 16 MiB.
At most two total attempts (one retry) are allowed only for safe evidence/collateral GET transport
failures or transient availability responses within the same 30-second
verification deadline; authenticity, binding or policy failures are not retried
into success. Non-idempotent verifier operations require their own explicit
idempotency contract and have no automatic retry. Teeport never retries
inference, including after ambiguous acceptance. Stock OpenCode can send a new
request automatically; it requires separate admission and can incur duplicate
cost, not an idempotency guarantee. Overflow, timeout,
redirect, unexpected content type or size violation denies. A helper with its
own HTTP stack must enforce the same controls or run behind a constrained
fetch broker. No Venice Authorization goes to Intel/NVIDIA/collateral destinations.

Operational errors contain only a fixed code, phase, retryability and local
random correlation ID. Approved codes are `policy_invalid`, `policy_rollback`,
`route_unapproved`, `time_untrusted`, `evidence_missing`, `evidence_malformed`,
`format_unsupported`, `algorithm_unsupported`, `signature_invalid`,
`chain_untrusted`, `revoked`, `collateral_expired`, `tcb_unacceptable`,
`debug_forbidden`, `nonce_mismatch`, `key_binding_mismatch`, `workload_unapproved`,
`gpu_state_unacceptable`, `binding_missing`, `verifier_unavailable`,
`verifier_result_invalid`, `network_forbidden`, `resource_limit`,
`admission_expired`, `credential_scope_mismatch`, `cancelled`. No upstream body,
raw quote/token, URL query, credential, conversation, private key or decrypted
output appears in logs/errors. Diagnostics may add fixed claim names, scope and
pass/fail/unknown statuses, not untrusted free-form verifier strings.

## Required adversarial acceptance tests

These are specified tests, not completed evidence. Pre-dispatch denials instrument
the inference client and assert **zero inference sends**. Post-dispatch expiry,
revocation and cancellation assert no model content/tool release, prompt local
cancellation and no additional inference sends. They cannot undo a legitimate
initial dispatch or establish remote cancellation.

| Test | Required result | Requirement IDs |
| --- | --- | --- |
| SEC-01 | Forged quote, QE report/key binding, PCK chain or Intel root rejects despite `verified:true` | ATT-01, ATT-04, QUAL-01 |
| SEC-02 | Invalid-signature/root/PCK CRLs, expired/future CRLs, revoked PCK/intermediate and missing coverage reject; replay historical invalid-CRL regression corpus against actual chosen production verifier | ATT-01, QUAL-01 |
| SEC-03 | Every non-UpToDate/unknown TCB, debug TD, nested padding or framing mismatch rejects; `exact` rejects any tail, explicit `venice-zero70-v1` requires decoder-delimited v4 TD10 plus exactly 70 outer zeros and unchanged strict inner/QVL validation; distinct envelope/inner digests never imply signed padding | ATT-01, ATT-04 |
| SEC-04 | Wrong/replayed nonce, only echoed nonce, altered key/address/padding, SHA3 instead of Keccak, malformed point and wrong layout reject; independent v1/v2 fixtures pass only their named profile | ATT-02, PROTO-01 |
| SEC-05 | Canonical keyset match cannot mask legacy mismatch; canonical binding mismatch alone does not relabel a genuine hardware quote invalid | ATT-02, ATT-07, DOC-01 |
| SEC-06 | Unreviewed compose/OS/image/KMS, mutable image, event-log mismatch and provider self-enrollment reject | ATT-03 |
| SEC-07 | Bad GPU/NRAS signature, unknown issuer/kid, `none`/algorithm confusion, fixed-secret wrapper, expired/future token and missing nonce/state rejects | ATT-06 |
| SEC-08 | Strict rejects separate valid CPU/GPU or shared nonce without attachment; limited marks only attachment/route unknown without manufacturing a link. Both reject wrong/missing/surplus/duplicate required devices, authenticated measurement mismatch and fake boot events used as workload proof | ATT-06, ATT-07 |
| SEC-09 | Boot-bound strict fixture reports boot scope and unknown runtime proof; strict required-relationship unknown rejects. Limited requires explicit profile/unknowns and operator trust, no false boot/serving claim. Both reject omitted workload/GPU/state checks, unknown profiles and cross-profile schema confusion; original permitted unknowns do not by themselves reject | ATT-07, DOC-01 |
| SEC-10 | Unsigned/incorrect policy provenance, decreased epoch, zero fixture digests and fixture-only production policy reject; genuine rotation invalidates queued handles | ATT-03, ATT-05, ATT-08, OPS-05 |
| SEC-11 | Clock rollback, unhealthy sync, uncertainty crossing expiry, collateral expiry during queueing, inadequate full-lease coverage, suspend and stale-on-error reject; a valid 180-second generation does not fail solely when the 60-second dispatch window ends; expiry/revocation before release suppresses all output | ATT-01, ATT-05, PROTO-04 |
| SEC-12 | Key/model/policy/credential switch and repeated handle consumption reject; concurrent credentials never exchange state | ATT-04, ATT-05, CRED-01, CRED-02 |
| SEC-13 | Redirect, DNS rebinding, private/mapped IP, hostile AIA/JWKS URL, proxy env and header leakage blocked; bounded helper failure never admits | PROTO-05, CRED-03, API-03 |
| SEC-14 | Duplicate JSON fields, unsupported algorithms/versions, oversized/deep evidence, helper protocol confusion and truncated responses fail with fixed codes only | ATT-04, CONF-04, API-03, OPS-04 |
| SEC-15 | Diagnostic partial successes cannot construct handles or access production inference; expired cache cannot satisfy a fresh challenge | ATT-04, ATT-05, OPS-04 |
| SEC-16 | One explicitly approved live route establishes every property required by its named profile under separate authorization; limited retains its two additional unknowns. Absent/unrun live evidence prevents functional/live qualification, not independent daemon/package work; deny-all cannot pass ATT-08 | ATT-08, TOOL-04, QUAL-02, QUAL-03 |

## Current validation gate

Before enabling any production route: select its explicit profile and exact
legacy format; obtain independent workload/custody approval; verify current CPU,
key/challenge and all required GPU claims; settle authoritative GPU state
mapping, revocation and whole-lease validity. Strict also requires authenticated
attachment and confidential serving-path enforcement. Limited records those
two properties as unknown with the explicit operator assumption.

Offline regression and production-wiring qualification can proceed without a
live route. Authorized live results are separately required for ATT-08 and
TOOL-04/05 functional qualification. No production route is approved merely by
this contract, a structurally valid policy, or a package build.
