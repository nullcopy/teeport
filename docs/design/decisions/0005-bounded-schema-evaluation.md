# 0005: Bound schema work before invoking the validator

Status: design contract; dependency qualification pending.

## Decision

Use unmodified `jsonschema 0.64.0` with exact-number support and the supported
Draft 2020-12 dialect in the [codec](../conversation-codec.md#bounded-schema-dialect).
Keep bounded local references, combinators, tuple prefixes and uniqueness.
Do not strip constraints or substitute a smaller tool schema to achieve a pass.

The validator has no general interruptible work counter. Bound compilation
and validation through conservative preflight charges over the acyclic expanded
schema-application graph and each bounded instance. Shared reference paths
count repeatedly; empty and boolean branches count as schema applications.
First-use `allOf` name merging has a quadratic name charge; uniqueness includes
worst-case pairwise deep comparisons. Reject cycles, arithmetic overflow and charges over
the configured limit before invoking the corresponding library operation.

Use the selected RFC 8785 canonicalizer only after verifying that each numeric
token's exact decimal value survives its JCS spelling. Retain original tokens
for schema validation. Reject lossy numbers explicitly rather than changing
constraints or tool arguments. Ordinary decimal fractions such as `0.1` remain
supported; the numeric domain and all resource ceilings are part of the API.

Compilation and boolean validation run in a one-shot Linux x86_64 worker.
Cold built-in meta-schema initialization is inside the same 64 MiB cumulative
allocation, 256 MiB address-space and 2 CPU-second ceilings as caller-schema
work. The worker installs its syscall allowlist before reading input; no file
opens or network are available. A supervised child deadline kills and reaps the
process rather than timing out an uncancellable in-process compiler. One active
schema-worker slot reserves the complete address-space ceiling. Exhaustion,
crash, malformed output or failed confinement is denial, never a partial pass.

## Qualification

DEPS-SCHEMA must inspect actual compiler/meta-schema/validation paths and prove
the chosen charge covers them. DEPS-JCS must check independent RFC vectors and
loss-sensitive numeric inputs. These are implementation qualification gates,
not a claim that a timeout alone bounds synchronous work.

Regressions include negative fractional multiples, just-outside numeric bounds,
decimal equality, lossy canonicalization, cyclic and exponentially shared
references, overlapping combinators, nested uniqueness and charges immediately
below/at/above the limit. Unsupported or exhausted work must neither dispatch
inference nor release a generated call.

Real OpenCode built-in schemas and the unchanged three-workflow and twenty-
workflow acceptance gates remain mandatory. If the actual client workload
cannot fit the supported dialect and bounds, qualification fails.

Traceability: CONF-05, TOOL-02–03, API-03, QUAL-01, DOC-02.
