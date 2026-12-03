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

### Policy and reporting

The policy root selects exactly one named profile. Route records retain closed
`required_properties` and `permitted_unknown_properties` sets. The limited
profile requires `cpu`, `key_nonce`, `workload`, `gpu_state`, and explicitly
lists `cpu_gpu_relationship` and `confidential_serving_path` as permitted
unknowns. The GPU `minimum_relationship_scope` is `operator_trusted` only in
that profile; the strict profile remains `boot_bound`. The measured-boot
verifier and workload approval records remain required: relaxing attachment
does not relax measured workload verification. Schema and policy tests must
reject cross-profile property sets, omitted concession declarations, unknown
profiles and any attempt to make GPU evidence optional.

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
