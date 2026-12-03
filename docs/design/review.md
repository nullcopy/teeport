# G1 design review

**Verdict: APPROVE — design completeness only.**

This review applies only to the revision below. The current limited-assurance
profile, stock-client residual-risk contract and independent delivery sequence
are specified in [decision 0006](decisions/0006-limited-assurance-operating-contract.md);
this record does not claim an independent review of those changes.

Reviewed revision:
[`6156f313f1ce3fc16c40a4b8bb9d2f532cf403c0`](https://github.com/nullcopy/teeport/commit/6156f313f1ce3fc16c40a4b8bb9d2f532cf403c0).
The independent review covers the linked design contract, all 52 mandatory
requirements, their acceptance procedures, dependency selections, configuration
examples, license and banner. No unresolved design finding blocks G1.

## Validation

- Local links, configuration-example syntax and requirement-matrix coverage:
  **PASS**, 23 documents and 52 requirements at the reviewed revision.
- Whitespace validation: **PASS**.
- [Documentation CI](https://github.com/nullcopy/teeport/actions/runs/46816452650):
  **PASS** at the reviewed revision.
- Project license: **AGPL-3.0-or-later**.
- Banner: **1200 × 400**, without black letterboxing.

The approved contract distinguishes dispatch freshness from in-flight validity,
requires deployment-owned policy rollback protection, and selects a raw
read-only clock-health syscall compatible with the specified sandbox.
The codec preserves supported sensitive fields, rejects lossy numeric
canonicalization, and requires conservative schema-work preflight before
invoking the selected unmodified validator.

## Remaining qualification

G1 approval permits implementation against this contract. It does not approve
a live route or establish runtime security, interoperability or release readiness.
The reviewed revision's early
[Phase 2 milestones](execution.md#phase-2--thin-admitted-routecryptocodec-slice)
identify these qualification obligations:

1. A complete pinned dependency closure that builds on Rust 1.88.
2. Actual configuration and raw clock-query behavior under the service sandbox.
3. Independent JCS/numeric vectors and source-backed bounds for schema
   compilation, meta-validation and instance validation.
4. Compatible, bounded dstack and NVIDIA verifier integrations with authenticated
   claims and the required CPU/GPU relationship.
5. Fresh admission of a reviewed legacy route and three predefined encrypted
   workflows with at least three tool-call/result rounds each.

The full stock OpenCode, NixOS, reproducibility and twenty-workflow qualification
requirements remain; attachment and serving-path obligations depend explicitly
on the selected profile. Offline daemon/client/package work does not depend
on live G2 qualification. The [acceptance matrix](acceptance.md) defines current
separate delivery levels; design approval and documentation CI do not raise
runtime grades.
