# Delegable execution plan

This plan sequences implementation of the frozen [requirements](requirements.md)
under the [architecture](architecture.md). [Acceptance](acceptance.md) governs
independent grading; [verification](verification.md) specifies tests and
evidence. Current state: documentation bootstrap only, **no runtime, no approved
route, all implementation checks UNIMPLEMENTED / NOT RUN**. Work packages below
are planned assignments, not claims of completed work or authority to access
credentials, run inference or deploy.

## Assignment and integration rules

1. The integrator freezes a base commit and assigns one owner per package and a
   reviewer who is not that implementation assignee. Assign reviewers before
   work begins. Each handoff lists owned paths, interface version, dependencies,
   required tests/evidence and blocking questions.
2. Follow [CONTRIBUTING](../../CONTRIBUTING.md) for gwt. The repository layout is
   `.bare/`, `main/`, and sibling branch worktrees, not a nested clone. Work from
   the assigned branch/worktree; never edit another owner's worktree.
3. One writer owns a file at a time. Suggested module boundaries below become
   exact assigned paths after the integrator accepts the workspace layout.
   Parallel work uses stubs or agreed interfaces, not concurrent shared edits.
4. The **main integrator owns shared manifests, lockfiles, CI, documentation
   checker, README/index and integration commits**. Component owners propose
   needed dependency/configuration changes; they do not race edits to
   `Cargo.toml`, `Cargo.lock`, `flake.nix`, `flake.lock` or shared CI. Nix owners
   provide reviewed fragments/patch proposals for integrator application.
   Dependencies/actions must be exactly pinned and crypto/verifiers unmodified.
5. Make atomic, logically coherent commits: contract/tests, implementation, and
   integration changes can be reviewed separately. No unsolicited push.
   Report commit IDs, owned paths, commands/results, findings and conflicts.
   Never resolve a conflict by discarding another owner's work.
6. Review public typed interfaces before coding: `EvidenceBundle` is untrusted,
   `VerifiedEvidence` is not admission, only policy constructs `AdmittedRoute`,
   and only `ValidatedCompletion` can release content. Keep protocol,
   verification, policy, codec and client API separate. Changes need a decision
   record, affected stable IDs and test updates; no unilateral scope reduction.
7. Default test execution is offline and credentialless. Integration runs at a
   pinned commit. Public source/evidence acquisition follows the bounded task
   scope. Credential use, paid inference and deployment require an execution
   assignment covering those actions; live inference also has aggregate limits.
   Authorization already present in that assignment need not be requested again.
8. Reviewers reject evidence lacking the verification record schema. Authors
   supply test results; reviewers inspect/reproduce rather than accept
   self-reported scores. Failed/blocked packages return explicit affected IDs.

## Phase 1 — Complete reviewed design

Goal: a public repository whose banner/README state actual capability, complete
design, reviewed dependency choices and frozen acceptance procedures. No daemon
implementation, deployment, credential access or inference is needed.

| Task | Dependencies | Owner and exclusive file boundary | Deliverable and assignment acceptance |
| --- | --- | --- | --- |
| P1-01 | None | Main integrator: repository/bootstrap, README, CONTRIBUTING, design index, requirements, architecture | Repository/banner truthfully state no runtime; gwt instructions; stable normative IDs and architecture interfaces; independent consistency review |
| P1-02 | P1-01 frozen contract | Security designer: `docs/design/threat-model.md`, `attestation-policy.md`, `dependencies.md` | Trust/legacy exclusions, route scope register, measurement provenance/approval rules, exact unmodified dependency choices, revocation/GPU/binding procedures; SEC reviewer resolves design findings |
| P1-03 | P1-01; policy interface from P1-02 | Protocol/codec designer: `docs/design/venice-legacy.md`, `conversation-codec.md` | Exact wire construction/key lifecycle; complete field dispositions/transcript/tool/schema semantics and bounded parser contracts; CRYPTO/CODEC review |
| P1-04 | P1-01; field/interface contracts from P1-03 | API/operations designer: `docs/design/local-api.md`, `opencode.md`, `operations.md` | Local auth/errors/limits/SSE, isolated V2 setup and auxiliary routing limits, Nix hardening/recovery contracts; API/OC/NIX review |
| P1-05 | P1-01; reconcile P1-02–P1-04 | Verification designer: `docs/design/verification.md`, `acceptance.md`, `execution.md` | Every mandatory ID mapped once, independent grading/evidence and fully assigned phases; QA review distinguishes design from runtime |
| P1-06 | P1-02–P1-05 | Main integrator: checker, CI and shared links/examples | Offline standard-library documentation checks, pinned CI/actions, exact ID coverage, valid internal links/config examples; independent reviewer runs checks on integrated commit |

Companion specifications: [threat model](threat-model.md),
[attestation policy](attestation-policy.md), [dependencies](dependencies.md),
[legacy protocol](venice-legacy.md), [conversation codec](conversation-codec.md),
[local API](local-api.md), [OpenCode](opencode.md), [operations](operations.md).
These are integration prerequisites; a missing file or unresolved contradiction
blocks G1. Package owners report interface conflicts to the integrator rather
than editing another owner's document or changing requirements.

**G1 exit:** all P1 packages independently reviewed, links/examples/ID coverage
pass on integrated commit, open design decisions resolved or explicitly block
the next package. A completeness review cannot certify a not-yet-approved
route or count as runtime acceptance.

## Phase 2 — Thin admitted route/crypto/codec slice

Build the smallest reusable fixture-backed library/slice before a full HTTP
daemon. Dependency review and interface contracts are prerequisites. Start with
offline authentic fixtures and independent vectors; only after required
verification works attempt fresh admission, then the bounded live slice.

| Task | Dependencies | Owner and exclusive file boundary | Deliverable and assignment acceptance |
| --- | --- | --- | --- |
| P2-01 | G1 | Integrator: workspace manifests/locks and agreed shared interfaces | Minimal Rust workspace and reproducible offline test entry points; reviewer confirms pins, no patched cryptography and no public admission constructor |
| P2-02 | P2-01; approved dependency design | Attestation owner: `src/verification/`, `tests/attestation/`, scoped synthetic fixtures | Real pinned Intel/NVIDIA verification, legacy nonce/key claims and scoped findings; V02/V04 positives and negatives including invalid-CRL regression; independent SEC reproduction |
| P2-03 | P2-01; P2-02 claims interface | Policy owner: `src/policy/`, `tests/policy/`, reviewed policy data | Versioned provenance-backed approvals and admission/expiry/cache scope; V03 zero-dispatch negatives and functional fixture positive; SEC review; no invented route evidence |
| P2-04 | P2-01; P1-03 | Protocol owner: `src/protocol/`, `tests/protocol/` | Legacy seal/open, fixed transport origins, bounded stream parser and request-local keys; V06/V07/V09 independent vectors/adversaries; CRYPTO review |
| P2-05 | P2-01; P1-03 | Codec owner: `src/codec/`, `tests/codec/` | Transcript/field/tool/schema validation and independent oracles; V05/V08 complete accepted-field canaries, no execution/network; CODEC review |
| P2-06 | P2-02–P2-05 | Slice integrator: `tests/slice/`, test-only slice entry point | Wire real components through typed admission to fake transport; V03 dispatch counters on all failures, V07 no partial release and actual approved-fixture success; independent security/integration review |
| P2-07 | P2-06 and explicit route/evidence/budget approval | Live slice executor: versioned suite and sanitized slice evidence directory | Freeze S01–S03 fixtures/oracles; independently approve fresh actual route; perform only proposed/approved bounded V13 run; all three workflows ≥3 rounds, no malformed release; QA/SEC independent verification |

An owner can implement P2-02 and P2-03 sequentially but cannot review their own
work. No live test can use mocked required verification. If fresh admission is
impossible, P2-07 reports exact missing properties, affected IDs and required
upstream evidence; stop at **BLOCKED**. Do not spend inference budget to bypass
admission. A route allowlist does not create a valid CPU/GPU relationship or
measurement provenance.

**G2 exit:** independently reviewed reusable crypto/verifier/codec slice, passing
relevant offline security tests, fresh admitted legacy route, and three
preregistered useful workflows meeting TOOL-04. A safe always-deny library is
not this functional milestone. No broad daemon or deployment effort should
substitute for resolving this gate.

## Phase 3 — Local HTTP daemon and OpenCode compatibility

| Task | Dependencies | Owner and exclusive file boundary | Deliverable and assignment acceptance |
| --- | --- | --- | --- |
| P3-01 | G2 | Runtime owner: `src/runtime/`, `tests/runtime/` | Bounded cache/queue/lifecycle, request-local secrets, cancellation/shutdown/retry rules; V10/V11 concurrency, panic/error leak and ambiguous-send tests; API/SEC review |
| P3-02 | G2; P3-01 lifecycle interface | HTTP owner: `src/api/`, `tests/api/` | Loopback chat/models API, auth/Host/Origin/content type, stable errors, buffered JSON/SSE; V07/V09–V11 contract and limits; API/SEC review |
| P3-03 | P3-01/P3-02 contracts | Diagnostics owner: `src/diagnostics/`, `tests/diagnostics/` | Content-free CLI verification/policy findings and useful exit codes; V12 recovery tests and no admission conversion; SEC review |
| P3-04 | P3-01–P3-03 | Main integrator: binary entry point and shared wiring | Real daemon, validated credential-free configuration, end-to-end typed boundary and no diagnostic bypass; independent source/call-path review plus offline integration tests |
| P3-05 | P3-04; pinned OpenCode and explicit integration/live approval | OpenCode owner: provider examples and `tests/opencode/` (exact example path assigned by main) | Real isolated V2 `/connect`, accounts/credentials, supported auxiliary/compaction routing, context/cancel/timeout/SSE; V14 evidence with synthetic projects and no hidden fallback; OC/SEC review |

P3-05 supplies fixtures and run recipes usable by final qualification. It does
not reuse credentials or unrelated user repositories. Development compatibility
mocks may run offline, but cannot satisfy real OpenCode requirements. If extra
live development calls are needed beyond the approved slice, request a separate
capped budget before use; the proposed final budget is reserved for frozen
candidate evaluation, not open-ended development.

**G3 exit:** documented supported HTTP/OpenCode contracts independently tested,
account-switch isolation and all supported content-bearing model requests stay
on Teeport, finite limits and no ambiguous automatic reexecution. Unsupported
forms fail predictably; no plaintext auxiliary provider is silently selected.

## Phase 4 — Nix packaging, hardening and reproducibility

| Task | Dependencies | Owner and exclusive file boundary | Deliverable and assignment acceptance |
| --- | --- | --- | --- |
| P4-01 | G3 | Nix package owner: `nix/package.nix`, `nix/devshell.nix`; main integrates flake/locks | Pinned x86_64-linux package/dev shell and clean build; reviewer reproduces V15 and verifies actual source/dependency closure |
| P4-02 | P4-01; operations contract | NixOS owner: `nix/module.nix`, `tests/nixos/` | `nixosModules.default` / `services.teeport` hardening and credential-free examples; V15 VM bind/identity/sandbox/core/resource/connectivity and secret scans; independent NIX/SEC review |
| P4-03 | P4-01/P4-02 frozen inputs | Independent rebuild operator: sanitized rebuild evidence only | Second clean x86_64-linux builder compares recursive output hashes/bytes, records exact versions/settings, investigates differences; NIX reviewer approves equality, not just matching locks |
| P4-04 | P4-02; P3-03 | Operations reviewer: review evidence and proposed corrections to document owner | Isolated VM runbook walkthrough for startup/rotation/expiry/outage/shutdown; V12/V15 fail-closed recovery and secrets checks |

VM tests use controlled transports by default; live inference is a separate
approved gate, not a side effect of Nix tests. No deployment to an existing
machine/service is included. Additional advertised platforms require separate
clean-build and applicability evidence.

**G4 exit:** hardened NixOS VM passes, package/module examples agree, secret
material stays outside store/config/argv/state, and independent output
comparison succeeds. Lockfiles alone do not prove reproducibility.

## Phase 5 — Fresh independent qualification

| Task | Dependencies | Owner and exclusive file boundary | Deliverable and assignment acceptance |
| --- | --- | --- | --- |
| P5-01 | G4 | Integrator and independent evaluator: release candidate/evidence index | Freeze clean candidate, exact locks/policy/route/OpenCode/target, reviewer assignments, suite variants/oracles and approvals; no unresolved required findings |
| P5-02 | P5-01 | Fresh evaluator, not implementation assignee: qualification records | Reproduce decisive V01–V12/V15/V16 checks, inspect all negative assertions and fixture provenance; every required subcase accounted for |
| P5-03 | P5-02 security/admission pass and explicit final budget approval | Fresh live/OpenCode evaluator: sanitized final ledger/oracle summaries | Fresh real admission; V13/V14 twenty frozen workflows with ≥3 rounds, ≥19 correct first attempts, zero malformed call release; compaction/auxiliary/cancel/context/retry subchecks; preserve failures/retries/costs |
| P5-04 | P5-02/P5-03 | Independent grader: candidate grading artifact; acceptance doc owner integrates any status publication | Exact per-ID scores/evidence, reviewer identities and all-mandatory-2 decision; V16 independent consistency/coverage check |

**G5 exit:** `ACCEPT` only if every mandatory requirement has score 2. Failed,
blocked, skipped, insufficient or unrun evidence prevents release regardless of
aggregate score. No implementation assignment can be its sole evaluator.
Fixes create a new candidate, retain failure history, and rerun impacted
procedures/integration gates under the appropriate remaining or newly approved
budget. Updating docs or an allowlist cannot convert missing evidence into pass.

## Handoff, blockers and scope control

Every task returns:

- Atomic commit IDs and exact owned paths; uncommitted or conflicting changes.
- Stable requirement IDs addressed and named verification subcases.
- Commands, exit codes and sanitized evidence record/artifact digests.
- Independent reviewer and findings, unresolved unknowns and blocked dependencies.
- Next bounded action and any separate permission/budget needed.

Future v2.1 work may document its separate adapter/admission/completion interface
but is not part of these assignments. Unsupported selection fails explicitly;
no implementation or downgrade is authorized. External evidence is scoped in
[verification](verification.md#external-evidence-boundary); it does not replace
candidate-specific acceptance evidence or change the legacy scope.
