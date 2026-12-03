# Implementation roadmap

This plan sequences implementation of the frozen [requirements](requirements.md)
under the [architecture](architecture.md). [Acceptance](acceptance.md) governs
independent grading; [verification](verification.md) specifies tests and
evidence. [Phase 2 qualification](../qualification/phase2.md) records implemented
components, test results and blocked gates. No live route is qualified by this
roadmap. The milestones below define deliverables and
dependencies, not completed capabilities.

## Implementation constraints

`EvidenceBundle` is untrusted; `VerifiedEvidence` is not admission. Only policy
constructs `AdmittedRoute`, and only `ValidatedCompletion` can release content.
Protocol, verification, policy, codec and client API have separate interfaces.
Dependencies and CI actions must be exactly pinned; cryptographic and
attestation implementations remain unmodified.

Default tests are offline and credential-free. Live qualification uses
predefined synthetic inputs and aggregate request/token/cost limits.
Each milestone requires evidence tied to a candidate revision and independent
review under the [acceptance rubric](acceptance.md). Failed or blocked checks
identify the affected requirement IDs; self-reported scores are insufficient.

[Decision 0006](decisions/0006-limited-assurance-operating-contract.md) separates
offline production delivery from live qualification. Complete all independently
implementable work without waiting for authenticated attachment/complete route
evidence or a stock OpenCode retry change. This is not permission to waive
independent workload approval, GPU appraisal or any other required predicate.

## Phase 1 — Complete reviewed design

Goal: a public repository whose banner/README state actual capability, complete
design, reviewed dependency choices and frozen acceptance procedures. No daemon
implementation, deployment, credential access or inference is needed.

| Task | Dependencies | Component and paths | Deliverable and acceptance |
| --- | --- | --- | --- |
| P1-01 | None | Repository, README, CONTRIBUTING, design index, requirements, architecture | Repository/banner truthfully state current runtime/qualification status; stable normative IDs and architecture interfaces; independent consistency review |
| P1-02 | P1-01 frozen contract | `docs/design/threat-model.md`, `attestation-policy.md`, `dependencies.md` | Trust/legacy exclusions, route scope register, measurement provenance/approval rules, exact unmodified dependency choices, revocation/GPU/binding procedures; SEC review |
| P1-03 | P1-01; policy interface from P1-02 | `docs/design/venice-legacy.md`, `conversation-codec.md` | Exact wire construction/key lifecycle; complete field dispositions/transcript/tool/schema semantics and bounded parser contracts; CRYPTO/CODEC review |
| P1-04 | P1-01; field/interface contracts from P1-03 | `docs/design/local-api.md`, `opencode.md`, `operations.md` | Local auth/errors/limits/SSE, isolated V2 setup and auxiliary routing limits, Nix hardening/recovery contracts; API/OC/NIX review |
| P1-05 | P1-01; reconcile P1-02–P1-04 | `docs/design/verification.md`, `acceptance.md`, `execution.md` | Every mandatory ID mapped once, independent grading/evidence and milestone dependencies; QA review distinguishes design from runtime |
| P1-06 | P1-02–P1-05 | Checker, CI and shared links/examples | Offline standard-library documentation checks, pinned CI/actions, exact ID coverage, valid internal links/config examples; independent review on integrated commit |

Companion specifications: [threat model](threat-model.md),
[attestation policy](attestation-policy.md), [dependencies](dependencies.md),
[legacy protocol](venice-legacy.md), [conversation codec](conversation-codec.md),
[local API](local-api.md), [OpenCode](opencode.md), [operations](operations.md).
These are integration prerequisites; a missing file or unresolved contradiction
blocks G1.

**G1 exit:** all P1 packages independently reviewed, links/examples/ID coverage
pass on integrated commit, open design decisions resolved or explicitly block
the next package. A completeness review cannot certify a not-yet-approved
route or count as runtime acceptance.

## Phase 2 — Thin admitted route/crypto/codec slice

Build the smallest reusable fixture-backed library/slice before a full HTTP
daemon. Dependency review and interface contracts are prerequisites. Start with
offline authentic fixtures and independent vectors; only after required
verification works attempt fresh admission, then the bounded live slice.

| Task | Dependencies | Component and paths | Deliverable and acceptance |
| --- | --- | --- | --- |
| P2-01 | G1 | Workspace manifests/locks and shared interfaces | Minimal Rust workspace and reproducible offline test entry points; reviewer confirms pins, no patched cryptography and no public admission constructor |
| P2-01a | P2-01 | Dependency and configuration fixtures | DEPS-LOCK and DEPS-CONFIG-CLOCK: clean Rust 1.88 closure, exact features/licenses, typed TOML rejection and effective read-only clock-query behavior |
| P2-01b | P2-01a | Canonicalization/schema fixtures | DEPS-JCS and DEPS-SCHEMA: independent RFC/decimal vectors, actual compiler/meta-schema preflight bounds, preserved supported dialect and built-in OpenCode schema inventory |
| P2-01c | P2-01a | Verifier helper packaging and fixtures | DEPS-BOOT and DEPS-NVIDIA: selected dstack/NVAT closures, bounded private IPC, no runtime image fetching, signed-claim mapping and negative relationship fixtures |
| P2-02 | P2-01c; approved dependency design | `src/verification/`, `tests/attestation/`, scoped synthetic fixtures | Real pinned Intel/NVIDIA verification, legacy nonce/key claims and scoped findings; V02/V04 positives and negatives including invalid-CRL regression; independent SEC reproduction |
| P2-03 | P2-01; P2-02 claims interface | `src/policy/`, `tests/policy/`, reviewed policy data | Versioned provenance-backed approvals and admission/expiry/cache scope; V03 zero-dispatch negatives and functional fixture positive; SEC review; no invented route evidence |
| P2-04 | P2-01; P1-03 | `src/protocol/`, `tests/protocol/` | Legacy seal/open, fixed transport origins, bounded stream parser and request-local keys; V06/V07/V09 independent vectors/adversaries; CRYPTO review |
| P2-05 | P2-01b; P1-03 | `src/codec/`, `tests/codec/` | Transcript/field/tool/schema validation and independent oracles; V05/V08 complete accepted-field canaries, no execution/network; CODEC review |
| P2-06 | P2-02–P2-05 | `tests/slice/`, test-only slice entry point | Wire real components through typed admission to fake transport; V03 dispatch counters on all failures, V07 no partial release and actual approved-fixture success; independent security/integration review |
| P2-07 | P2-06 and approved route/evidence/budget | Versioned suite and sanitized slice evidence | Freeze S01–S03 fixtures/oracles; independently approve fresh actual route; bounded V13 run; all three workflows ≥3 rounds, no malformed release; QA/SEC independent verification |

Independent review is required for P2-02 and P2-03.
No live test can use mocked required verification. If fresh admission is
impossible, P2-07 reports exact missing properties, affected IDs and required
inputs; that live task is **BLOCKED**, not independent daemon/package work.
Do not spend inference budget to bypass
admission. A route allowlist does not create a valid CPU/GPU relationship or
measurement provenance.

**G2-O:** reviewed reusable crypto/verifier/codec slice, controlled positive
dispatch and zero-send negative cases, production proof/admission assembly and
explicit authentic-fixture gaps. This work enables daemon/package integration;
unavailable live evidence does not halt independently executable work.

**G2-L:** fresh admitted named-profile route and three preregistered useful
workflows meeting TOOL-04. A safe always-deny library does not satisfy this
functional milestone. Strict requires attachment/complete serving-path proof;
limited explicitly retains those two unknowns, not fake proof. Both retain
workload provenance and all independent CPU/GPU/state requirements.

## Phase 3 — Local HTTP daemon and OpenCode compatibility

| Task | Dependencies | Component and paths | Deliverable and acceptance |
| --- | --- | --- | --- |
| P3-01 | P2 component interfaces; no G2-L dependency | Runtime crate and runtime tests | Bounded cache/queue/lifecycle, request-local secrets, cancellation/shutdown/no inference retry; V10/V11 concurrency, panic/error leak and ambiguous-send tests; API/SEC review |
| P3-02 | P3-01 lifecycle interface; no G2-L dependency | API/service crates and HTTP tests | Loopback chat/models API, auth/Host/Origin/content type, stable errors, buffered JSON/SSE; V07/V09–V11 contract and limits; API/SEC review |
| P3-03 | P3-01/P3-02 contracts | `src/diagnostics/`, `tests/diagnostics/` | Content-free CLI verification/policy findings and useful exit codes; V12 recovery tests and no admission conversion; SEC review |
| P3-04 | P3-01–P3-03 | Binary entry point and shared wiring | Real daemon, validated credential-free configuration, end-to-end typed boundary and no diagnostic bypass; independent source/call-path review plus offline integration tests |
| P3-05 | P3-04; pinned OpenCode and integration budget | Provider examples and `tests/opencode/` | Real isolated V2 `/connect`, accounts/credentials, supported auxiliary/compaction routing, context/cancel/timeout/SSE; V14 evidence with synthetic projects and no hidden fallback; OC/SEC review |

P3-05 supplies fixtures and run recipes usable by final qualification. It does
not reuse credentials or unrelated user repositories. Development compatibility
mocks may run offline and qualify real stock-client transport/tool compatibility,
but cannot satisfy admitted model compliance. If extra
live development calls are needed beyond the approved slice, request a separate
capped budget before use; the proposed final budget is reserved for frozen
candidate evaluation, not open-ended development.

**G3 exit:** documented supported HTTP/OpenCode contracts independently tested,
account-switch isolation and all supported content-bearing model requests stay
on Teeport, finite limits and no automatic inference reexecution by Teeport.
Stock-client retries/continuations and duplicate-cost risk are accepted and
measured, not “fixed” by modifying OpenCode. Unsupported
forms fail predictably; no plaintext auxiliary provider is silently selected.

## Phase 4 — Nix packaging, hardening and reproducibility

| Task | Dependencies | Component and paths | Deliverable and acceptance |
| --- | --- | --- | --- |
| P4-01 | P3 public binary/config contracts; no live-gate dependency | `nix/package.nix`, `nix/devshell.nix`, flake/locks | Pinned x86_64-linux package/dev shell and clean build; reviewer reproduces V15 and verifies actual source/dependency closure |
| P4-02 | P4-01; operations contract | `nix/module.nix`, `tests/nixos/` | `nixosModules.default` / `services.teeport` hardening and credential-free examples; V15 VM bind/identity/sandbox/core/resource/connectivity and secret scans; independent NIX/SEC review |
| P4-03 | P4-01/P4-02 frozen inputs | Rebuild evidence | Second clean x86_64-linux builder compares recursive output hashes/bytes, records exact versions/settings, investigates differences; NIX reviewer approves equality, not just matching locks |
| P4-04 | P4-02; P3-03 | Operations verification | Isolated VM runbook walkthrough for startup/rotation/expiry/outage/shutdown; V12/V15 fail-closed recovery and secrets checks |

VM tests use controlled transports by default; live inference is a separate
approved gate, not a side effect of Nix tests. No deployment to an existing
machine/service is included. Additional advertised platforms require separate
clean-build and applicability evidence.

**G4 exit:** hardened NixOS VM passes, package/module examples agree, secret
material stays outside store/config/argv/state, and independent output
comparison succeeds. Lockfiles alone do not prove reproducibility.

## Phase 5 — Fresh independent qualification

| Task | Dependencies | Component and paths | Deliverable and acceptance |
| --- | --- | --- | --- |
| P5-01 | G4 | Release candidate/evidence index | Freeze clean candidate, exact locks/policy/route/OpenCode/target, suite variants/oracles and approvals; no unresolved required findings |
| P5-02 | P5-01 | Independent qualification records | Reproduce decisive V01–V12/V15/V16 checks, inspect all negative assertions and fixture provenance; every required subcase accounted for |
| P5-03 | P5-02 security/admission pass and final budget | Sanitized final ledger/oracle summaries | Fresh real admission; V13/V14 twenty frozen workflows with ≥3 rounds, ≥19 correct first attempts, zero malformed call release; compaction/auxiliary/cancel/context/retry subchecks; preserve failures/retries/costs |
| P5-04 | P5-02/P5-03 | Independent grading artifact | Exact per-ID scores/evidence, reviewer identities and all-mandatory-2 decision; V16 independent consistency/coverage check |

**G5-O:** report separately whether the limited-assurance daemon, stock-client
setup and package/module are installable and offline-reviewed, with required
public policy inputs and all offline/VM/rebuild results named. This is not
deployable-for-use, G2-L, model compliance or authorization to deploy.

**G5-U:** establish a usable enabled approved route, complete validated public
policy/workload/verifier inputs and positive route-specific admission-eligibility
evidence before calling the MVP deployable-for-use. Missing approval material
is an actionable prerequisite, not just an unrun paid workflow. A package,
initialized always-denying daemon or synthetic positive cannot satisfy G5-U.
User-supplied reviewed artifacts are permitted but cannot be presumed present.

**G5-L exit:** full `ACCEPT` only if every mandatory requirement for the named
profile has score 2. Failed,
blocked, skipped, insufficient or unrun evidence prevents release regardless of
aggregate score. No implementation assignment can be its sole evaluator.
Fixes create a new candidate, retain failure history, and rerun impacted
procedures/integration gates under the appropriate remaining or newly approved
budget. Updating docs or an allowlist cannot convert missing evidence into pass.

## Evidence and scope

Every milestone records:

- Candidate revision and affected components.
- Stable requirement IDs addressed and named verification subcases.
- Commands, exit codes and sanitized evidence record/artifact digests.
- Independent reviewer and findings, unresolved unknowns and blocked dependencies.
- Remaining blockers and required qualification.

Future v2.1 work may document its separate adapter/admission/completion interface
but is not part of this roadmap. Unsupported selection fails explicitly;
no implementation or downgrade is authorized. External evidence is scoped in
[verification](verification.md#external-evidence-boundary); it does not replace
candidate-specific acceptance evidence or change the legacy scope.
