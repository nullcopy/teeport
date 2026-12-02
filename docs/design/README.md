# Teeport design contract

**Status: [G1 design approved](review.md); implementation pending.**
The daemon, admitted live model route, OpenCode
integration, and NixOS package are not implemented or qualified. The
[acceptance matrix](acceptance.md) is the authority for implementation results.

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

## Reading a security result

Verification authenticates evidence and identifies its scope. Policy decides
whether those claims satisfy the required route properties. A diagnostic
report does neither by implication.

Separate valid CPU/GPU reports are not a complete serving-path proof. Unknown
required properties deny admission; explicitly permitted unknown properties
remain visible. The legacy protocol still assumes Venice does not actively
tamper, even when all required hardware checks pass.

## Change control

Requirements are stable references, not implementation progress claims.
Normative changes need a decision record, affected requirement IDs, and updated
verification procedures. The independent evaluator grades the candidate
against a named specification revision; it cannot infer a pass from document
coverage or from a fail-closed service that never performs useful inference.
