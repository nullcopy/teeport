# Acceptance and independent grading

[Requirements](requirements.md) are the frozen normative contract. Every ID in
the matrix below is mandatory for full qualification of the named profile.
This document defines grading, not a claim of
implementation. [Verification](verification.md) defines the named procedures,
evidence schema, fixture rules, workflow suite and proposed budgets.

## Separate decisions and delivery statuses

**Design completeness** asks whether each requirement has an unambiguous owner,
interface, test oracle, evidence plan and independent reviewer, with assumptions
and blockers visible. Phase 1 review also checks repository/banner/README and
the complete linked design set. The [G1 review record](review.md) identifies the
approved design revision. Design approval is permission to attempt the next
phase, not runtime acceptance or route approval.

**Full runtime qualification** evaluates the exact candidate, dependencies,
policy profile, platform and stock OpenCode version. No complete release
grading or live route approval follows from this document. Until candidate-specific grading,
every matrix score defaults to **0** and the complete release suite is
**NOT RUN**. These defaults do not erase the
[partial component test results](../qualification/phase2.md). Neither those
results, G1 approval nor documentation CI constitute a complete runtime
qualification bundle.

**Packageable engineering** means the independently implementable
daemon, production wiring, stock-client setup and package/module are complete
and offline-reviewed for installation, including clean package/config/module
builds and controlled service VM safety checks. Report required public policy/workload
inputs separately. This level does not require unavailable authenticated
attachment/complete serving-route evidence, an OpenCode patch, or live model
execution; it must retain every independent admission check. A diagnostic-only
or hardwired-deny implementation does not satisfy production wiring.

**Deployable-for-use limited-assurance MVP** additionally requires at least one
enabled, independently approved usable route with complete public policy,
workload approval, verifier/trust/collateral inputs and supported required
claim mappings. Positive route-specific admission-eligibility evidence is
required; structural parsing and synthetic dispatch alone are insufficient.
A user may supply reviewed public inputs, but missing or unvalidated material
prevents ready-for-use. Empty routes and universally denying configurations
cannot satisfy this outcome. This does not require paid three-/twenty-workflow
execution; each real request still obtains fresh evidence and caller credentials.

**Offline qualification** records candidate-specific test, review, VM and
independent-build results. Existing authentic-fixture gaps remain visible;
synthetic positives do not authenticate hardware or approve workloads.
**Live model/tool compliance** records the separately authorized V13/V14
three-/twenty-workflow results. **Deployed** requires an authorized actual host
installation and observation. Neither offline status entails either live status.
All statuses must be stated independently; no unused budget is permission
to run a live test or deploy.

## Rubric and non-compensating gates

| Score | Meaning |
| --- | --- |
| 0 | Required behavior/evidence absent, required check failed, or not run |
| 1 | Partial implementation or insufficient/inconclusive evidence; a blocked/skipped subcheck can achieve no more than this |
| 2 | All clauses have requirement-specific passing evidence for the candidate and independent reviewer approval |

Track implementation and execution separately from scores. Use execution
states `NOT RUN`, `PASS`, `FAIL`, `BLOCKED`, `SKIPPED`; neither `BLOCKED` nor
`SKIPPED` can pass. An observed failure in a required subcase is 0 even when
other subcases pass. Score 1 is not “mostly passed.”

**Full qualification requires score 2 for every mandatory ID**, no unresolved required
finding, and all phase gates complete. Do not average scores or compensate
with unrelated passing checks. A total may summarize progress but never decide
release. An offline unit requirement may receive 2 entirely from decisive
independent offline evidence: live testing is not a universal substitute or
universal prerequisite. Rows marked live, OpenCode, VM or rebuild need those
specific environments as well as any listed offline/review checks.

Separate the implementation assignment from its reviewer assignment. The
implementer can supply evidence; the reviewer checks test oracles/provenance,
reproduces decisive checks and independently records the grade. A fresh final
evaluator reconciles all rows and reproduces critical integrated paths. Neither
an implementer's assertion, provider boolean, synthetic admission bypass nor
universally denying policy is sufficient.

## Requirement matrix

Reviewer roles are assignment constraints, not permission to self-review:
**SEC** independent security/attestation reviewer; **CRYPTO** independent
protocol/cryptography reviewer; **CODEC** independent conversation/schema
reviewer; **API** independent HTTP/runtime reviewer; **OC** independent OpenCode
integration reviewer; **NIX** independent packaging/operations reviewer;
**QA** independent qualification/documentation evaluator.

Evidence column names the decisive artifacts in addition to the common record
schema. `O` = offline test, `R` = source/design review, `L` = admitted live
route, `C` = real isolated OpenCode, `V` = NixOS VM, `B` = independent rebuild.
The current status/score/evidence defaults above apply to **every** row.
The matrix is not filtered or deleted for offline delivery: each unexecuted
live subcase remains `NOT RUN`. Review applicability against the named profile,
not a silent waiver of strict-profile tests. V01–V12/V15/V16 can be developed
and executed offline without V13; V14's stock-client controlled-transport cases
are offline compatibility evidence, not live model compliance.

| ID | Procedure | Required evidence / environment | Reviewer |
| --- | --- | --- | --- |
| SCOPE-01 | V01, V09, V15 | Boundary/deployment review; actual loopback bind and VM isolation (R/O/V) | SEC |
| SCOPE-02 | V01, V06, V16 | Legacy assumptions/exclusions and truthful active-tampering probes (R/O) | CRYPTO |
| SCOPE-03 | V01 | Ownership map and production dependency/call-graph audit (R) | SEC |
| SCOPE-04 | V01, V05, V08, V09 | Accepted-field contract; supported text/tool and rejected modality tests (R/O) | API |
| ATT-01 | V02 | Authentic/invalid chain/CRL/quote/TCB/debug corpus; explicit framing/tail/nested-padding negatives, distinct envelope/inner digests and unchanged QVL; dependency audit (O/R) | SEC |
| ATT-02 | V03 | Fresh challenge/exact used key binding and substitution tests (O/R); fresh binding in route gate (L) | SEC |
| ATT-03 | V03 | Independent immutable source/build, key-sharing, plaintext/logging, custody and finite worker-selection approval plus authentic measurement matching; missing approval denies even under limited; actual complete-route enforcement remains visibly unknown (R/O) | SEC |
| ATT-04 | V02, V03, V04 | Dispatch-level zero-send counters for each required failure; bypass audit (O/R) | SEC |
| ATT-05 | V03, V10 | Freshness/collateral/policy/key/model/credential cache invalidation; limited local-horizon whole-lease bounds and no key-age/rotation inference from same-key requotes; strict validity remains independently required (O/R) | SEC |
| ATT-06 | V04 | Authentic GPU corpus in both profiles; strict relationship positives/denials retained, limited unknown classification with no GPU/state bypass (O/R); current profile-required evidence (L) | SEC |
| ATT-07 | V01, V03, V04 | Named-profile scope register; strict required-unknown denial and limited explicit two-property concession/no false verified claims (R/O); actual admitted scope (L) | SEC |
| ATT-08 | V03, V13 | Approved configuration plus at least one genuinely admitted functional route (R/O/L) | SEC |
| CONF-01 | V05, V14 | Every accepted sensitive-field canary, independent decrypt oracle and auxiliary-route checks (O/C) | CODEC |
| CONF-02 | V05, V09 | Complete field dispositions; nested unknown-field rejection tests (R/O) | CODEC |
| CONF-03 | V06, V07 | Plaintext/malformed/mismatch and no-fallback negative tests (O) | CRYPTO |
| CONF-04 | V10, V12, V15 | Sanitized leak scans across errors/panics/logs/state/crashes (O/V/R) | SEC |
| CONF-05 | V08, V11 | Independent transcript/order oracle and encoded-context accounting (O/R) | CODEC |
| PROTO-01 | V06 | Independent legacy vectors and pinned unmodified primitives (O/R) | CRYPTO |
| PROTO-02 | V06, V10 | Randomness/reply-key lifecycle tests; zeroization/formatting audit and limitations (O/R) | CRYPTO |
| PROTO-03 | V07, V11 | Fragmentation/bounds/truncation/cancel corpus and explicit legacy limits (O/R) | CRYPTO |
| PROTO-04 | V07, V08 | No-early-release counters; complete result validation; JSON/SSE equality (O) | API |
| PROTO-05 | V09 | Origin/path/header/model and redirect/SSRF sink assertions (O/R) | SEC |
| PROTO-06 | V06 | Explicit selection, unsupported-v2.1 errors, zero downgrade sends (O/R) | CRYPTO |
| TOOL-01 | V05, V08 | Encrypted schemas/history/results and no tool execution in relay (O/R) | CODEC |
| TOOL-02 | V07, V08 | Framing/name/ID/JSON/schema/choice adversaries; zero partial calls (O) | CODEC |
| TOOL-03 | V08 | Supported semantics contract, unsupported rejection, reference/depth bounds (R/O) | CODEC |
| TOOL-04 | V13 | Frozen S01–S03: three workflows, each ≥3 real tool-result rounds (L) | QA |
| TOOL-05 | V13, V14 | Frozen 20-workflow ledger, ≥19 first-attempt correct, zero malformed calls released (L/C) | QA |
| API-01 | V07, V09, V14 | Models/chat contract, errors/usage/finish reasons, buffered SSE (O/C) | API |
| API-02 | V09, V15 | Listener, Host/Origin/auth/content-type/CORS negative matrix (O/V) | SEC |
| API-03 | V08, V11 | Finite validated limits, threshold/saturation/allocation tests (O) | API |
| API-04 | V11, V14 | Cancellation/shutdown accounting; at most one inference send per Teeport request; stock-client duplicate attempt/continuation traces and residual cost warning (O/C) | API |
| CRED-01 | V10, V14 | Keyless startup, per-request active-key sink checks, no persisted key (O/C/R) | SEC |
| CRED-02 | V03, V10, V14 | Concurrent cross-account/cache/switch isolation (O/C) | SEC |
| CRED-03 | V09, V10, V14 | Distinct sanitized auth errors and zero authorization at collateral/verifier sinks (O/C) | SEC |
| OC-01 | V14 | Shipped provider config, real `/connect`, approved models and key propagation (C) | OC |
| OC-02 | V10, V14 | Isolated account addition/switch and missing/invalid-key checks (C) | OC |
| OC-03 | V05, V14, V16 | Compaction/auxiliary routing canaries and documented routing limits (C/R) | OC |
| OC-04 | V11, V14 | Unmodified pinned client tools/SSE/context/cancel/retry traces with accepted duplicate-cost risk (C); admitted model compliance separately (L) | OC |
| OPS-01 | V12, V15 | Rust daemon, exact locks, flake/dev shell/package/module/service builds; pinned runtime inventory and complete immutable helper/image/policy-artifact closure (O/B/R) | NIX |
| OPS-02 | V15 | VM identity/bind/sandbox/core/resource/outbound assertions (V) | NIX |
| OPS-03 | V10, V15 | Store/config/argv/state secret-canary scan (O/V/R) | SEC |
| OPS-04 | V03, V12 | Scoped CLI findings/exit codes and no diagnostic admission (O/R) | SEC |
| OPS-05 | V03, V12, V15 | Rotation/expiry/outage recovery tests and runbook walkthrough (O/V/R) | NIX |
| OPS-06 | V15 | Clean advertised-platform builds; x86_64-linux VM and equal independent outputs (V/B) | NIX |
| QUAL-01 | V02–V08 | Independent offline corpus including CRL/GPU/parser and zero-dispatch attacks (O/R) | QA |
| QUAL-02 | V13, V14 | Approved current-price preflight, synthetic suite and capped complete attempt ledger (L/C/R) | QA |
| QUAL-03 | V16 | Exact candidate evidence index, full ID/subclause coverage, blocked/unrun grading (R) | QA |
| QUAL-04 | V16 | Separate reviewers and independent decision for each claimed level; full qualification all-mandatory-2, no unrun-live pass (R) | QA |
| DOC-01 | V01, V12, V16 | README/design/deployment/CLI consistency; design/runtime distinction (R/O) | QA |
| DOC-02 | V16 | Decision/change records, requirement/test trace and no weakened gates (R) | QA |
| DOC-03 | V16 | Offline credentialless example/link/config checks; pinned checks/actions (O/R) | QA |

## Gate decisions

| Gate | Required decision and blocking evidence |
| --- | --- |
| G1 — Design | Complete reviewed documents, stable ID coverage, dependencies/policy interfaces and ownership, README/banner truthful; no runtime claim |
| G2-O — Offline slice | Required offline crypto/attestation/codec and controlled positive/negative dispatch cases; production wiring review; authentic-fixture gaps visible, no invented route |
| G2-L — Live slice | Independently admitted named-profile route plus TOOL-04; no authority to run without a budget |
| G3 — HTTP/OpenCode | Supported local contracts, isolated stock OpenCode/provider/credential/compaction/auxiliary checks; Teeport never retries, client reexecution risk explicit; no plaintext fallback |
| G4 — Packaging | x86_64-linux clean package, hardened NixOS VM, secrets checks and independent rebuild-output equality |
| G5-O — Offline engineering | Independently reviewed daemon/stock-client/package/module, controlled runtime tests, explicit remaining public policy inputs; report VM/rebuild gaps individually; not ready-for-use by implication |
| G5-U — Deployable-for-use | Engineering criteria plus an enabled usable approved route, complete validated public approval/verifier/configuration inputs and positive route-specific admission-eligibility evidence; no always-deny demonstration or invented approvals |
| G5-L — Full qualification | Fresh independent candidate evaluation; G2-L and full 20-workflow gate, all mandatory IDs at 2, exact dependency/profile/policy/environment evidence |

G2-L is not a dependency of independently executable G3/G4/G5-O work.
G5-U requires usable approval/configuration material, not paid model/tool
workflow results. Unrun live compliance and missing usable inputs are distinct
findings; the former must not conceal the latter.
Authenticated attachment and complete route proof remain strict-profile gates;
the limited profile records those two unknowns under operator trust instead.
Missing workload provenance, CPU/GPU authenticity or required state still denies
real admission in either profile. No OpenCode modification is a gate.

The evaluator names the level in every `ACCEPT`, `REJECT` or `BLOCKED` decision.
Only full `ACCEPT` with the complete matrix establishes full qualification.
An offline engineering decision lists every missing usable input and every
unrun/blocked live requirement; it cannot approve a route, ready-for-use or
deployed claim by implication. Preserve failures, strict-profile
tests and cost records; rerun affected checks for each changed candidate.
