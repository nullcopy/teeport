# Teeport design contract

**Status: [G1 review](review.md) is revision-scoped; implementation and live
qualification are separate.** See [qualification](../qualification/phase2.md)
for observed results and [acceptance](acceptance.md) for status criteria.
The limited-assurance operating contract does not approve a live route.
The daemon/CLI, isolated CPU/boot worker and test-only encrypted socket backend
exist; scoped unit/stock-client VM results remain separate from production,
actual-daemon integration and live model qualification.

## Read in this order

1. [Requirements](requirements.md): stable mandatory requirement IDs.
2. [Threat model](threat-model.md): trust boundaries and legacy limitations.
3. [Architecture](architecture.md): component ownership and admission lifecycle.
4. [Attestation policy](attestation-policy.md): evidence, bindings, and acceptance.
5. [Legacy protocol](venice-legacy.md): wire formats and upstream handling.
6. [Conversation codec](conversation-codec.md): encrypted transcripts and tools.
7. [Local API](local-api.md): HTTP, authentication, limits, and buffered SSE.
8. [OpenCode](opencode.md): provider configuration and integration verification.
9. [Operations](operations.md): CLI, NixOS deployment, and recovery.
10. [Dependencies](dependencies.md): reviewed implementation inputs.
11. [Verification](verification.md): tests and evidence procedures.
12. [Acceptance](acceptance.md): final grading and release gates.
13. [Implementation roadmap](execution.md): milestones and dependencies.

## Decisions

- [Evidence and admission](decisions/0001-evidence-admission.md)
- [Encrypted transcript codec](decisions/0002-encrypted-transcript-codec.md)
- [Buffered local API](decisions/0003-buffered-local-api.md)
- [Integrated serial profile](decisions/0004-integrated-serial-profile.md)
- [Bounded schema evaluation](decisions/0005-bounded-schema-evaluation.md)
- [Limited-assurance operating contract](decisions/0006-limited-assurance-operating-contract.md)
- [Limited observed-key-use horizon](decisions/0007-observed-key-use-horizon.md)
- [Explicit quote-envelope framing](decisions/0008-explicit-quote-envelope-framing.md)

## Reading a security result

Verification authenticates evidence and identifies its scope. Policy decides
whether those claims satisfy the required route properties. A diagnostic
report does neither by implication.

Separate valid CPU/GPU reports are not a complete serving-path proof. Unknown
required properties deny admission; explicitly permitted unknown properties
remain visible. The legacy protocol still assumes Venice does not actively
tamper, even when all required hardware checks pass.
`legacy-operator-trusted-route-v1` explicitly trusts the operator for attachment
and complete routing, never presents those properties as verified, and retains
independent CPU/workload/GPU admission. Stock OpenCode reexecution/duplicate
cost risk is accepted; Teeport itself never retries inference.

## Change control

Requirements are stable references, not implementation progress claims.
Normative changes need a decision record, affected requirement IDs, and updated
verification procedures. The independent evaluator grades the candidate
against a named specification revision; it cannot infer a pass from document
coverage or from a fail-closed service that never performs useful inference.
