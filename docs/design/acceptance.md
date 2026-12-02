# Acceptance and independent grading

[Requirements](requirements.md) are the frozen normative contract. Every ID in
the matrix below is mandatory. This document defines grading, not a claim of
implementation. [Verification](verification.md) defines the named procedures,
evidence schema, fixture rules, workflow suite and proposed budgets.

## Two separate decisions

**Design completeness** asks whether each requirement has an unambiguous owner,
interface, test oracle, evidence plan and independent reviewer, with assumptions
and blockers visible. Phase 1 review also checks repository/banner/README and
the complete linked design set. The [G1 review record](review.md) identifies the
approved design revision. Design approval is permission to attempt the next
phase, not runtime acceptance or route approval.

**Runtime release acceptance** evaluates the exact candidate, dependencies,
policy, platform and OpenCode version. The current bootstrap has no inference
runtime and no approved route. Every matrix row currently has implementation
status **UNIMPLEMENTED**, execution status **NOT RUN**, evidence **none**, and
score **0** in the runtime matrix. These defaults apply individually to every
row until candidate-specific release grading. The separate G1 review and
documentation CI record do not constitute a runtime qualification bundle.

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

**Release requires score 2 for every mandatory ID**, no unresolved required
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

| ID | Procedure | Required evidence / environment | Reviewer |
| --- | --- | --- | --- |
| SCOPE-01 | V01, V09, V15 | Boundary/deployment review; actual loopback bind and VM isolation (R/O/V) | SEC |
| SCOPE-02 | V01, V06, V16 | Legacy assumptions/exclusions and truthful active-tampering probes (R/O) | CRYPTO |
| SCOPE-03 | V01 | Ownership map and production dependency/call-graph audit (R) | SEC |
| SCOPE-04 | V01, V05, V08, V09 | Accepted-field contract; supported text/tool and rejected modality tests (R/O) | API |
| ATT-01 | V02 | Authentic/invalid chain, CRL, quote, TCB/debug corpus; dependency audit (O/R) | SEC |
| ATT-02 | V03 | Fresh challenge/exact used key binding and substitution tests (O/R); fresh binding in route gate (L) | SEC |
| ATT-03 | V03 | Versioned approval and independent measurement provenance; mismatch denial (R/O) | SEC |
| ATT-04 | V02, V03, V04 | Dispatch-level zero-send counters for each required failure; bypass audit (O/R) | SEC |
| ATT-05 | V03, V10 | Freshness/collateral/policy/key/model/credential cache invalidation (O) | SEC |
| ATT-06 | V04 | Authenticated GPU/relationship corpus and route-specific required claims (O/R); live required evidence (L) | SEC |
| ATT-07 | V01, V03, V04 | Route scope/unknown-property register and required-unknown denial (R/O); actual admitted scope (L) | SEC |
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
| API-04 | V11, V14 | Cancellation/shutdown resource accounting and ambiguous-send count (O/C) | API |
| CRED-01 | V10, V14 | Keyless startup, per-request active-key sink checks, no persisted key (O/C/R) | SEC |
| CRED-02 | V03, V10, V14 | Concurrent cross-account/cache/switch isolation (O/C) | SEC |
| CRED-03 | V09, V10, V14 | Distinct sanitized auth errors and zero authorization at collateral/verifier sinks (O/C) | SEC |
| OC-01 | V14 | Shipped provider config, real `/connect`, approved models and key propagation (C) | OC |
| OC-02 | V10, V14 | Isolated account addition/switch and missing/invalid-key checks (C) | OC |
| OC-03 | V05, V14, V16 | Compaction/auxiliary routing canaries and documented routing limits (C/R) | OC |
| OC-04 | V11, V14 | Real synthetic coding tools, SSE, context, cancel/timeout/retry traces (C/L) | OC |
| OPS-01 | V15 | Rust daemon, exact locks, flake/dev shell/package/module/service builds (O/B/R) | NIX |
| OPS-02 | V15 | VM identity/bind/sandbox/core/resource/outbound assertions (V) | NIX |
| OPS-03 | V10, V15 | Store/config/argv/state secret-canary scan (O/V/R) | SEC |
| OPS-04 | V03, V12 | Scoped CLI findings/exit codes and no diagnostic admission (O/R) | SEC |
| OPS-05 | V03, V12, V15 | Rotation/expiry/outage recovery tests and runbook walkthrough (O/V/R) | NIX |
| OPS-06 | V15 | Clean advertised-platform builds; x86_64-linux VM and equal independent outputs (V/B) | NIX |
| QUAL-01 | V02–V08 | Independent offline corpus including CRL/GPU/parser and zero-dispatch attacks (O/R) | QA |
| QUAL-02 | V13, V14 | Approved current-price preflight, synthetic suite and capped complete attempt ledger (L/C/R) | QA |
| QUAL-03 | V16 | Exact candidate evidence index, full ID/subclause coverage, blocked/unrun grading (R) | QA |
| QUAL-04 | V16 | Separate reviewer assignments and independent all-mandatory-2 decision (R) | QA |
| DOC-01 | V01, V12, V16 | README/design/deployment/CLI consistency; design/runtime distinction (R/O) | QA |
| DOC-02 | V16 | Decision/change records, requirement/test trace and no weakened gates (R) | QA |
| DOC-03 | V16 | Offline credentialless example/link/config checks; pinned checks/actions (O/R) | QA |

## Gate decisions

| Gate | Required decision and blocking evidence |
| --- | --- |
| G1 — Design | Complete reviewed documents, stable ID coverage, dependencies/policy interfaces and ownership, README/banner truthful; no runtime claim |
| G2 — Thin slice | Required offline crypto/attestation/codec cases plus independently admitted legacy route and TOOL-04; blockers halt expansion rather than bypass checks |
| G3 — HTTP/OpenCode | Supported local contracts, isolated real OpenCode/provider/credential/compaction and auxiliary routing checks; no hidden plaintext fallback |
| G4 — Packaging | x86_64-linux clean package, hardened NixOS VM, secrets checks and independent rebuild-output equality |
| G5 — Final release | Fresh independent candidate evaluation; full 20-workflow gate, all mandatory IDs at 2, exact dependency/policy/environment evidence |

Phase gates permit sequenced development; they do not waive incomplete release
requirements. G2's useful admitted slice is a positive functionality gate in
addition to negative security tests. A missing approvable serving property may
make the project blocked: record the exact missing evidence and upstream action
needed, not a fabricated allowlist entry or a passing always-deny “MVP.”

The final evaluator issues `ACCEPT` only with the complete matrix. Otherwise
issue `REJECT` for failed behavior or `BLOCKED` for missing execution/evidence,
listing affected IDs, reproducible findings, and the next bounded action. Both
prevent release. After a fix, rerun affected tests and integrated gates under
the new candidate; preserve earlier failures and cost records.
