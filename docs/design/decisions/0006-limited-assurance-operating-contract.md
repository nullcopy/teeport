# 0006: Separate limited-assurance operation from strict serving-route assurance

Status: accepted operating contract; candidate implementation and qualification
are evaluated separately.

## Decision

Two named admission profiles exist. `legacy-confidential-v1` retains all its
strict requirements, including authenticated CPU–GPU attachment and reviewed
measured enforcement of every plaintext serving hop. The separate
`legacy-operator-trusted-route-v1` profile permits those two properties to remain
unknown under explicit operator trust. It is not an alias, a fallback, or a
configuration switch that disables verification in the strict profile.

The limited profile trusts the remote service operator to attach the reported
GPUs to the authenticated CPU workload, maintain protected CPU–GPU transport,
and honor the declared model/worker route without exporting plaintext outside
the declared confidential workloads. Independent evidence does **not** establish
these assertions. An operator able to violate them may access plaintext or run
inference elsewhere without detection. This is additional trust beyond the
legacy assumption that Venice does not actively tamper with traffic.

### Precisely permitted unknowns

| Property | Limited-profile disposition |
| --- | --- |
| `cpu_gpu_relationship` | Unknown: no authenticated link from the quoted CPU to the appraised GPU identities/set; no verified boot-time attachment, current attachment, protected channel or continued attachment claim |
| `confidential_serving_path` | Unknown: gateway evidence does not authenticate all onward workers, plaintext hops, protected forwarding, or the actual complete serving route |
| `exact_weights` | Unknown in both profiles: exact model-weight provenance |
| `per_request_gpu_execution` | Unknown in both profiles: execution of this request on the reported devices |
| `post_observation_runtime_continuity` | Unknown in both profiles: continuous enforcement after the attested observation |
| `legacy_authenticated_exchange` | Absent in both profiles: authenticated reply recipient, request/response origin binding, ordering and finality |

The first two are the complete additional concession. They do not establish a
new evidence fact. Unknown, contradicted and verified are different states:
an observed failed signature, revoked device, disallowed workload or known
unprotected route is not converted to an accepted unknown.

### Requirements retained in both profiles

- Independent CPU authenticity, trusted chain and revocation coverage, valid
  collateral, non-debug/current TCB, trusted time and fresh challenge binding.
- Binding of that challenge and the exact encryption key actually used at
  dispatch to authenticated CPU evidence under the selected legacy format.
- Independently approved measured workload, OS/configuration, immutable image
  provenance and key custody. Provider self-enrollment and a catalog entry
  remain insufficient. Approval of a known gateway does not approve an
  unknown worker. A declared onward workload needs independent approval; proof
  that the operator actually routes to it is the permitted route unknown.
- Authentic fresh NVIDIA evidence for the declared device set, including
  signatures/trust roots, revocation/time, nonce and required CC/security state.
  Unknown CC-On/DevTools semantics, missing GPU evidence or incomplete
  revocation appraisal remain denials; they are not attachment uncertainty.
- Encryption of every accepted content-bearing field, complete bounded
  decryption/tool validation before release, request-scoped caller credentials,
  no inference retry by Teeport and no plaintext or protocol downgrade.

Independent workload provenance, GPU authenticity, GPU state appraisal and
CPU–GPU attachment are separate predicates. Missing evidence for one cannot be
relabeled as uncertainty in another. New uncertainty outside the table requires
a separate explicit decision, not expansion of this profile.

### Workload approval versus complete runtime enforcement

The required `workload` property combines independently reviewed local approval
with matching authenticated CPU/boot measurements. Approval records pin source,
OS/compose/container images, key-provider/release design, the selected use bound and
KMS roots actually used as local trust anchors. An unknown complete-runtime
KMS path does not require an invented root or root-authentication claim.
Their exact bytes, provenance and policy references
must be validated. A provider's image list, compose hash or key-provider string
does not independently approve any of them.

`CpuPolicyFindings` establishes only its authenticated measurement/binding
comparisons. It does not by itself establish live clock/lease validity, actual
container enforcement, key confinement, every KMS release, GPU state or complete
serving-route execution. Admission must separately satisfy all required checks.

For the limited profile, distinguish these predicates:

| Predicate | Required handling |
| --- | --- |
| Independent container/source/custody approval and any KMS roots used as trust anchors | Required reviewed immutable local artifacts and actual policy trust pins; missing or unapproved required material denies, while no root is invented for an unestablished runtime-path claim |
| Quoted OS/configuration and key-provider measurements | Required authentication/replay and exact comparison with the approved measurement profile; mismatch denies |
| Actual complete runtime enforcement of approved image selection, custody and KMS release along the serving route | Not established by the measurement comparison; record under unknown `confidential_serving_path`, with operator trust, rather than claiming cryptographic enforcement |
| Signature or root validation used to authenticate a CPU/GPU report, key binding or required attested channel | Still independently required; neither operator trust nor approval of a root can replace verification |

Thus `ContainerImageEnforcement`, `KeyCustody` and `KmsRootAuthentication`
findings cannot simply be marked passed or silently discarded. Resolve local
approval, immutable provenance, trust-pin integrity, measured-value matching
and required signature checks independently. Only the residual claim about
complete remote runtime enforcement is the accepted serving-path uncertainty.
A known unapproved image, conflicting key-provider measurement, invalid
signature, revoked root or demonstrated custody violation is not an unknown.
The v2 legacy binding's attested TLS/key-custody prerequisites also remain
required when that binding is selected.

The concession does not approve unestablished build correspondence, key sharing,
plaintext/log export or worker-selection assertions. Those retain independent
review/approval under ATT-03. A shared key socket is not a gateway-only custody
boundary, credential redaction is not prompt redaction, and an empty/dynamic
upstream seed is not an approved worker set. Approve the finite declared source/
configuration and recipient-selection boundary; only actual complete-runtime
execution of that approved design remains unknown. The
[GLM dossier](../../qualification/glm-enrollment.md) identifies concrete remaining
approval inputs without resurrecting the accepted attachment gate.

This interpretation does not permit unknown GPU RIM/measurement matching,
revocation, CC mode or DevTools state. Those remain part of required
`gpu_state`, not complete-route enforcement.

### Policy and reporting

The policy root selects exactly one named profile. Route records retain closed
`required_properties` and `permitted_unknown_properties` sets. The limited
profile requires `cpu`, `key_nonce`, `workload`, `gpu_state`, and explicitly
lists `cpu_gpu_relationship` and `confidential_serving_path` as permitted
unknowns. The GPU `minimum_relationship_scope` is `operator_trusted` only in
that profile; the strict profile remains `boot_bound`. The measured-boot
verifier and independent workload/custody approval remain required: relaxing
attachment does not relax authenticated CPU/replay matching. The limited
profile uses the separate closed CPU/replay measurement and custody-review
records in the [artifact contract](../attestation-policy.md#profile-specific-workload-artifact-records).
Its authenticated `serving_path_profile_sha256` may be absent, without omitting
review of any declared decryptor. Unknown attachment/forwarding proof must not
be replaced with invented approval hashes. Strict retains its original
measurement/custody/serving records and requirements. Schema and policy tests must
reject cross-profile property sets, omitted concession declarations, unknown
profiles and any attempt to make GPU evidence optional.

The CPU/replay measurement's GPU count describes only the quoted local VM and
may be zero for a gateway. The limited route's separate
`serving_devices.gpu_count` is positive and supplies the required GPU-appraisal
count. Authenticating a zero-GPU gateway does not authenticate its declared
serving GPUs or waive their real evidence; their attachment to the gateway
remains unknown under the accepted operator assumption.

The limited custody artifact is `teeport.key-custody-profile.v2` with
`maximum_observed_key_use_seconds`, explicitly bounding local post-observation
authorization, not remote issuance/age/rotation or forward secrecy.
[Decision 0007](0007-observed-key-use-horizon.md) preserves the separate strict
`maximum_key_lifetime_seconds` semantics and required independent source/custody
review. Requoting an old key does not make it cryptographically new.

Profile changes require a new reviewed policy epoch/digest and invalidate
admission. Diagnostics, qualification records and startup summaries identify
the profile and the established/unknown properties using fixed content-free
fields. Limited admission cannot report `cpu_gpu_scope=boot_bound`, a
verified complete route, or unqualified “confidential serving verified.”
Model listing, readiness, successful deployment and HTTP success do not confer
those claims. An admission handle carries the selected assurance scope.

## Stock client and inference execution

Use unmodified, pinned OpenCode. No OpenCode patch or upstream retry fix is a
prerequisite for the operating MVP. Stock OpenCode may automatically reexecute
requests after missing headers/timeouts, replay loss, or continuation handling,
incurring duplicate inference cost and potentially repeated tool activity.
Response retry hints reduce some retries but cannot prevent all of them.
There is no end-to-end exactly-once, deduplication or idempotency guarantee.

Teeport itself sends each admitted inference at most once, including when
transport fails before acceptance can be determined. It never automatically
retries inference, changes model, or downgrades. Each new client HTTP request
is a separate request requiring fresh admission; body equality is not authority
to suppress or reuse a completion. Client retries remain visible in synthetic
fault tests and live attempt/spending ledgers. No manual retry is implied by
an error. Remote cancellation and billing reversal remain unknown.

## Delivery and acceptance

Implement all independently executable daemon, client and deployment work
without waiting for complete serving-route evidence or an OpenCode change.
G2 separates offline component/admission engineering from live qualification;
missing live evidence does not prohibit HTTP/package/VM development.

Report these statuses independently:

1. **Packageable engineering:** runnable daemon, stock client setup,
   package/module and offline-reviewed fail-closed production wiring. Missing
   public policy/approval inputs are explicit actionable prerequisites.
   Engineering completion alone is not deployable-for-use or a usable MVP.
2. **Deployable-for-use limited-assurance MVP:** engineering prerequisites plus
   at least one enabled, independently approved usable route, complete public
   policy/approval/verifier inputs and positive route-specific evidence that all
   required admission checks can pass. A user may supply reviewed public
   artifacts; until supplied and validated, ready-for-use is not established.
   A structurally valid configuration, synthetic bypass, empty route selection
   or universally denying policy cannot satisfy this outcome. Fresh evidence
   and request-scoped caller credentials are still required at each inference.
3. **Offline qualification:** exact candidate tests/reviews/VM/build evidence,
   including positive controlled dispatch and negative security cases.
   Synthetic proof injection remains test-only; it never approves a route.
4. **Live model/tool compliance:** three-/twenty-workflow results under real
   admission and explicit budget. Unrun tests remain `NOT RUN`, not passed,
   waived or replaced with synthetic repairs.
5. **Deployed:** an actual authorized installation and observed service state,
   not a package build, example configuration, VM test or readiness assertion.

A functional limited-profile route still requires reviewed workload approval
and complete independent CPU/GPU appraisal. An initialized universally denying
daemon can be packaged but cannot be called deployable-for-use, satisfy ATT-08
or claim functional/live qualification. Missing usable configuration or approval
material is not the same as unrun paid model/tool tests: missing inputs prevent
ready-for-use; absence of paid workflow results prevents live compliance.
Neither prevents independent engineering work.
Full qualification retains all mandatory evidence for the selected profile.
No live inference authorization or host deployment follows from this decision.

## Traceability

This decision changes the profile-dependent interpretation of ATT-06/07 and
API-04/OC-04 and the sequencing/status interpretation of ATT-08, TOOL-04/05,
QUAL-03/04 and DOC-01/02. It supplements
[decision 0001](0001-evidence-admission.md), superseding its rejection of
unrelated reports **only for the explicitly named limited profile**. The strict
profile's negative cases stay intact. Tests must add profile-difference and
stock-client risk oracles; deleting old strict checks is not implementation.
The [acceptance matrix](../acceptance.md) and
[verification procedures](../verification.md) retain every requirement ID.
