# Verification specification

This is a test specification, not a test report.
[Phase 2 qualification](../qualification/phase2.md) records partial offline
results. The live route and complete runtime release remain unqualified.
[Requirements](requirements.md) are normative; [acceptance](acceptance.md) assigns
every requirement a procedure and independent reviewer. [Execution](execution.md)
defines implementation milestones. Live inference and deployment run only within the
scope and budget of their execution assignment.

## Evidence contract

Each check produces a sanitized evidence record. A release bundle contains an
index, immutable records and artifact digests, fixture provenance, budget ledger
where applicable, and the independent signed-off grading matrix. Machine-readable
JSON is recommended; a particular runner or checker is not prescribed here.

| Field | Required content |
| --- | --- |
| Identity | Unique record ID, requirement IDs, procedure/subcase IDs, evidence type (review/offline/live/OpenCode/VM/rebuild), result and reason |
| Candidate | Full Git commit, clean-tree assertion or complete patch digest, source/archive digest, exact dependency and lockfile digests, compiler/toolchain versions |
| Policy | Exact policy revision/digest, configured protocol, approved route/model identity, measurement provenance reference, verification dependency version and trust-root/collateral digests |
| Environment | OS/target architecture, Nix and OpenCode versions where relevant, isolation/configuration digest, runner identity |
| Time | UTC start/end, actual clock source, frozen fixture clock where used, live challenge generation/expiry and collateral validity summaries |
| Reproduction | Exact sanitized commands, parameters, working directory, exit code (or explicit not applicable for review), prerequisites, random seed |
| Oracle | Requirement-specific expected outcome, observed outcome, assertions/counts, artifact paths and SHA-256 digests, discrepancies |
| Provenance | Fixture source/version/license or generator digest, independent vector derivation, intentional mutations, synthetic-data declaration |
| Independence | Implementer, executor, reviewer, assignment separation, reviewer reproduction/inspection details and disposition |
| Live accounting | Approved budget ID, attempt ordinal, first-attempt/retry relation, input/output ceilings and usage, conservative charge bound, actual known charge or unknown, stop reason |

Use content-free reason codes and counts, not raw requests, outputs, credentials,
credential fingerprints, panic dumps, upstream error bodies, or decrypted
conversation text. Deterministic synthetic fixture files may encode test content,
but never copy real conversations or operational errors into fixtures. Evidence
references fixture IDs and oracle digests rather than logging their payloads.
Secret-bearing negative tests use generated canaries in ephemeral isolated
storage; persist only leak counts and sanitized failure locations. Public
attestation artifacts may be retained after privacy review. Do not publish
unreviewed network captures.

Review records include the reviewed file/line ranges, invariant checklist,
finding dispositions and reviewer identity. A self-report or successful exit
code alone is insufficient. An independent reviewer reproduces decisive checks,
inspects assertions and fixtures, and verifies artifacts against the candidate.
Evidence from another commit requires rerunning affected checks; reused evidence
must have an explicit reviewer-approved non-impact analysis and immutable
provenance tied into the new candidate bundle.

Every record also names the assurance profile and claimed level: packageable
engineering, deployable-for-use limited-assurance MVP, offline qualification,
live model/tool compliance, or observed deployment.
Include required/established/unknown properties and the
operator-trust assumption. The two additional limited-profile unknowns are not
verified claims and are not a waiver of workload provenance or GPU appraisal.
No deployed or live result can be inferred from an offline record.
For deployable-for-use, inspect an enabled usable approved route, complete
validated public policy/workload/verifier inputs and positive route-specific
admission-eligibility evidence. A parser success or synthetic bypass is not
that evidence. Missing material prevents ready-for-use and names the exact
artifact/action required; it is not reported merely as unrun paid workflows.

## Test environments and oracles

- Default CI is offline, credentialless, and makes no inference calls. Fake
  transports and counters sit at the actual dispatch boundary, not merely at
   an admission helper. Pre-dispatch denials assert **zero inference sends**;
   post-dispatch failures assert no model content/tool release, cancellation
   and no additional inference sends.
- Use synthetic positive and negative quote/collateral fixtures with a frozen
  verification clock inside the positive validity window. Record provenance,
  signing authority and every mutation. Expired saved fixtures can pass a
  historical offline case but cannot prove current freshness or live admission.
- Obtain independently constructed crypto vectors from the documented
  construction and a separately implemented reference. A seal/open roundtrip
  through the same implementation is useful but insufficient.
- Test real verifier code with corrupted authentic fixture structures and
  independently generated invalid chains/CRLs, not just mocked `verified=false`.
  Record precisely which claims the fixture can establish.
- Gate on meaningful assertions and independently checked expected outcomes,
  not test count, line coverage, or the existence of a CI badge.
- Inspect production call graphs/types for forbidden bypasses. Harness-only
  route injection never creates production approval or live acceptance evidence.

## Procedures

Each named subcase is mandatory where the field/feature is accepted. An explicit
unsupported disposition must itself have a rejection test. Requirements may
need multiple procedures; the matrix lists their union.

### V01 — Boundary, ownership and claims

Review the deployment diagram, process/listener boundary, interface ownership,
README/banner, threat model, field matrix, and examples. Trace a request through
the production interfaces: only policy constructs an admitted route; only a
complete validated result reaches output encoding. Demonstrate no diagnostic
or codec path can dispatch. Verify text Chat Completions/emulated tools only;
unsupported modalities and request forms get documented errors. Check explicit
legacy trust assumptions and exclusions, not “complete serving-chain” claims.

### V02 — Intel verifier and collateral

Run authentic positive fixtures and signature/quote-structure corruption,
untrusted/wrong root, missing/intermediate substitution, expired/not-yet-valid
certificates, revoked certificates, wrong issuer, bad TCB, and debug-mode cases.
Exercise CRL signature, issuer, validity, malformed encoding, absent required CRL,
and revoked-entry handling. Include independently sourced invalid-CRL fixtures
that exercise signature and issuer rejection through the actual verifier.
Selecting a particular dependency version does not satisfy these tests.
Inspect dependency source pins and confirm no patches/verification skips.
Provider booleans cannot turn any negative into acceptance.

V02 framing cases follow
[decision 0008](decisions/0008-explicit-quote-envelope-framing.md). `exact`
remains the default and rejects every tail. Explicit `venice-zero70-v1` accepts
only v4 TDX TD10, a decoder-derived complete inner boundary and exactly 70 outer
zeros. Test short/long/doubled/nonzero tails, bare unwrapped input in alternate
mode, length overflow/truncation, wrong type/version and nested authentication/
certification padding. Inner decode/re-encode equality and all QVL negatives
remain mandatory. Compare original envelope and canonical inner digests, require
the same inner bytes in CPU/boot/key binding, and challenge every accepted alias.
No route may trial modes or claim authenticated outer padding.

### V03 — Binding, policy, scope and dispatch

Challenge every new evidence acquisition with cryptographically fresh nonces.
Reject replay, missing/wrong nonce, echoed JSON without authenticated binding,
wrong encryption key/address, unrelated canonical ACI binding, malformed legacy
binding and key substitution between verification and send. Inspect actual
sealed key and route against the admitted handle. Test policy/measurement
mismatch, unapproved catalog entry, policy rollback/change and unsupported
evidence. Enumerate gateway/worker/GPU, boot/per-request, required/established/
unknown properties for each route. Unknown required claims deny; permitted
unknowns remain visible in diagnostics and approval records.
Retain all strict-profile missing-attachment/route negative tests. Add limited
positives only with explicit `legacy-operator-trusted-route-v1`, the two declared
unknowns, operator-trust reporting, and all other predicates valid. Omitted
concession declarations, profile confusion, GPU optionality, unknown GPU state,
unapproved workloads and known adverse evidence still deny. Test both profile
changes and ordinary epoch changes as admission/cache invalidations.

At dispatch, expire admission and rotate route/model/key/policy/credential scope
individually. Replay a stale evidence/cache entry and expire collateral before
dispatch. Assert invalidation and zero inference sends for every pre-dispatch denial
case in V02–V04, including diagnostic-only results. Assert normal approved
fixture dispatch also works: always-deny is not a successful functional test.
Independently review provenance of approved measurements/configuration. A local
allowlist can select independently established evidence, not make absent
bindings or CPU/GPU relationships true.
The limited profile can permit its two declared unknowns; it must not manufacture
those relationships or label a gateway quote complete serving proof.
Test local workload/source/container/custody approvals and KMS trust pins
separately from complete-runtime enforcement claims. Missing immutable approval
material, altered key-provider/boot measurements and invalid evidence-root
signatures still deny under limited. Authentic measurement comparison plus
independent local approval may leave actual complete-route enforcement unknown;
it must not report cryptographically proven container enforcement, custody or
KMS release. No CPU findings object alone can close GPU/state or lifecycle gaps.
Independently review unestablished build correspondence, shared-key access/
release recipients, plaintext/log export and the finite onward-worker selection
boundary. Provider labels, `public_logs=false`, an empty upstream seed and local
empty KMS-root pins do not settle those approvals. Reject missing substantive
review even when attachment/actual-route properties are permitted unknown.
Use the [GLM dossier](../qualification/glm-enrollment.md) as a bounded evidence
request, not a requirement for waived complete-route proof or one-hour remote
key age under the limited local-horizon policy.
Check the profile-specific closed artifact schemas: strict rejects CPU/replay-only
measurement or custody-review records and an absent authenticated serving-path
reference. Limited accepts their explicit absence/record variants only under its
two declared unknowns while retaining real workload/custody approval, complete
CPU replay, exact key binding and required GPU state. Reject dummy/zero proof
digests, unknown schema fields, omitted declared-decryptor approvals, unresolved
real KMS-root pins and any attempt to use review-only custody for the v2 attested
TLS requirement.
Exercise a CPU/replay-approved zero-GPU gateway with four separately declared
serving GPUs. Only genuine complete appraisal of all four can satisfy required
`gpu_state`; CPU success alone, three/five/duplicate devices, wrong nonce/state,
missing GPU evidence or a zero serving count deny. Test that the GPU appraiser
uses `serving_devices.gpu_count`, not local measurement topology, and that no
diagnostic claims attachment from count matching.

After a valid dispatch, expire the in-flight lease, invalidate clock health,
advance the policy floor or revoke the accepted key. Assert cancellation,
suppressed content/tool output and no further inference sends. A generation
within its fixed lease must not fail solely because the initial dispatch window
has elapsed. Test same-epoch/different-digest policy substitution separately
from decreasing-epoch rollback, including missing or unreadable floor records.

For limited `teeport.key-custody-profile.v2`, verify
`maximum_observed_key_use_seconds` covers the entire chosen lease from the
fresh challenge's conservative trusted acquisition context. Test exact expiry,
overflow, unhealthy time, earlier authenticated key/artifact expiry and known
revocation. Same-key fresh requotes can support a new local authorization but
cannot extend an in-flight lease or be reported as issuance/rotation. Old
cached quotes cannot satisfy new challenges. Reject old field names in the new
schema; strict rejects the limited artifact and cannot satisfy a genuine remote
key-validity requirement with a local quote timestamp.

### V04 — Required GPU evidence

Test valid signed NVIDIA/verifier results plus wrong signer, invalid signature,
missing certificate chain, revoked/expired collateral, stale/wrong nonce,
required device-state failure, missing report, and report for another device or
request. Test separately valid CPU/GPU reports with absent or wrong relationship:
deny where the relationship is required. Inspect the authenticated relationship
and its scope; a gateway quote is not proof about every inference worker.
Unsupported required GPU verification is a blocker, not a skipped success.
This applies equally to the limited profile: inability to authenticate GPU
evidence, current revocation, required state or authoritative claim mapping is
not the accepted attachment/serving-route unknown. Check that limited-profile
diagnostics never report boot-bound attachment or complete-route verification.
Signed-result tests include malformed `iat`, `nbf` and `exp` types, missing
values, fractions, negative/overflowed integers and duplicate claims. Exercise
the actual pinned verification path and explicit trusted-time checks; an
unsigned decode or malformed claim treated as absent cannot pass. Dependency
advisory mitigation and a maintained fixed source selection need distinct
evidence from archive integrity.

### V05 — Field inventory and content canaries

Generate cases from the **complete accepted field matrix**, including nested and
optional fields, history roles, system/developer handling, assistant text,
schemas/descriptions/property names, tool names/IDs/arguments/results, generated
calls, and transmitted reasoning. Place a distinct synthetic canary in every
accepted sensitive position, individually and in combination. Inspect outbound
requests at every network sink (including errors, auxiliary routes and retries)
for absence outside encrypted content; independently decrypt fixtures to prove
the fields were preserved, not silently dropped. Check public metadata
allowlist separately. Reject unknown fields at each nested boundary rather than
blindly forwarding. Reject unsupported response fields or give their explicit
safe disposition. Field additions require new canary cases before acceptance.

### V06 — Legacy cryptography and key lifecycle

Compare exact wire bytes and decrypted results with independent legacy vectors;
cover padding/encoding, key derivation and encryption parameters specified in
[legacy protocol](venice-legacy.md). Exercise fresh randomness and reply keys
across concurrent requests; inject RNG failure and require denial. Inspect
request-local ownership, secret formatting resistance, supported zeroize-on-drop
paths, and documented unavoidable memory copies. Reject wrong key, malformed
encoding, invalid ciphertext, plaintext in encrypted fields, mixed-protocol
responses, and every attempted plaintext/TEE-only fallback.

Probe active-intermediary alteration, recipient substitution, ordering and
finality weaknesses. Record what legacy does and does not detect; these probes
validate truthful failure-mode documentation, not a promise of malicious-Venice
protection. Never “repair” those guarantees by asserting parser completeness is
authentication. Protocol choice is explicit; unsupported v2.1 errors without
network downgrade. No v2.1 implementation is part of MVP.

### V07 — Buffer, stream and parser adversaries

Fragment every relevant SSE delimiter/JSON/UTF-8/ciphertext boundary, including
byte-at-a-time and mixed line endings. Test multiple events per read, oversized
frames, invalid encodings, empty events, unknown fields, duplicate/reordered
events, early/missing terminal markers, truncated JSON/ciphertext, upstream
error events and transport loss at each stage. Specify expected outcomes from
the legacy/local framing contracts: reject detectable violations and document
undetectable active tampering. Check buffer bounds and zero partial assistant
or tool release on any invalid/incomplete generation. Compare local JSON and
buffered SSE semantic equality, IDs, finish reasons and usage. No model content
escapes before complete decryption and semantic validation.

### V08 — Conversation and tool semantics

Compare normalized histories to independently written expected transcripts:
role/order, multiple calls, matching IDs/results, repeated/unknown IDs, orphan
results, reasoning disposition and documented semantic transforms. Check encoded
overhead against context limits. Validate framing, declared names, exact choice
rules (`none`, `auto`, `required`, named choice only as supported), argument JSON
and schema constraints before emitting a call. Exercise prose mixed with calls,
ambiguous delimiters, duplicate keys, malformed/truncated args, unknown names,
multiple-call restrictions and schema violations; no partial call release.
Test malicious/external `$ref`, recursive/deep schemas, oversized combinators
and evaluation limits. No network schema fetching or unbounded evaluation.
Observe that only the external harness/OpenCode executes tools.

### V09 — Network and local HTTP trust

Use controlled origins to test fixed API paths, model allowlist, headers and
redirect refusal/validation on inference, evidence, verifier and collateral
fetches. Include loopback/private/link-local targets, userinfo, alternate URL
encodings, scheme/port changes, cross-origin redirects and DNS changes as
applicable to the approved fetch policy. Verify Venice authorization is absent
at every collateral/verifier sink, including redirected requests.
Test actual listener addresses, Host/Origin, local authorization, missing/
malformed credentials, content type, methods, CORS and browser preflight. No
public bind or broad cross-origin access. Exercise approved-model and Chat
Completions contracts, stable sanitized errors and documented metadata.

### V10 — Credential and disclosure isolation

Start without a stored Venice key. Use two synthetic accounts against a fake
upstream; race requests, switch accounts during queued/running work, invalidate
keys and interleave cache hits. Assert each send uses its own active caller key,
no cross-account content/state, opaque scoped cache IDs, and no persistent
credential-bearing client. Distinguish missing/malformed local credential from
upstream authentication failure without returning its body. Scan logs, errors
to other callers, telemetry, persisted state and crash artifacts after normal,
panic, timeout and adversarial-error fixtures. Test formatting of secret/key
types. Persist only sanitized scan results. Repeat credential propagation and
switching through an isolated real OpenCode instance in V14.

### V11 — Limits, cancellation and retry

For every configured request/response/frame/context/schema/cache/concurrency/
queue/time bound, test below, at and above the limit and invalid configuration.
Saturate queues and caches, check bounded allocation and predictable errors.
Verify schema-only accounting retains its 256 MiB helper component and 2 GiB
default, while runtime mode adds exactly 768 MiB for a shared 1 GiB full-boot
slot and defaults to at least 3 GiB budget/`MemoryMax`. Test overflow, exact
reservation-plus-headroom boundaries, insufficient explicit budgets and reduced
limits. Instrument actual schema/boot worker concurrency and cleanup: only one
may own the shared slot, and cancellation cannot release it before descendants
are killed/reaped and their memory/scratch is reclaimed. Check child memory
remains inside service cgroup accounting; arithmetic-only tests are insufficient.
Cancel before admission, during acquisition/send/buffering, and during shutdown;
measure release of permits, tasks, buffers and upstream connections within
documented deadlines. Inject failure before send, after possible acceptance,
and after response fragments. Count sends: Teeport sends each admitted inference
at most once and never retries, even after ambiguous acceptance. No retry or
downgrade through another model is permitted. Count stock OpenCode's separate
requests/continuations rather than asserting end-to-end no-reexecution. Report
remote stop/billing as unknown unless independently established.

### V12 — Diagnostics and recovery

Exercise offline CLI diagnostics, verification-only online diagnostics when
separately authorized, malformed config, denied route, unavailable verifier/
network, rotated key/policy and expired evidence/collateral. Check useful stable
exit codes and content-free scoped findings. Verify diagnostics never produce
an admitted handle or inference send; recovery reacquires/reverifies rather
than weakening policy. Follow the operator runbook in an isolated environment.

Validate the closed inline `[runtime]` record (`schema_version`, `artifacts`,
schema pins, image records, direct admission/collateral pins), every nested
artifact kind/digest/path, image bounds and actual verifier identities offline.
Missing required runtime data, substituted immutable files, fixture approval
sentinels and unresolved real policy artifacts deny without DNS, credential
access or inference.

Exercise the canonical authenticated CPU/boot path and mandatory signed-GPU
verifier with controlled authentic material. Check required token/key/nonce/
issuer/mapping/state failures, actual provider-shape compatibility and no
diagnostic conversion. Raw NVIDIA device reports cannot substitute for signed
NRAS results. Require both Intel/replay five-pin worker manifests and the
matching actual production worker exchange, not just static pin comparisons.
Test direct configuration equality, exact collateral digest, manifest conflicts,
diagnostic substitution, request/reply context mismatch, shared helper-slot
ownership, cancellation/reaping and pre-input network denial. Record actual
sandbox/package/VM evidence separately from implementation and unit tests.

### V13 — Admitted live workflow gates

Use only the preregistered synthetic suite below, an independently approved
route, fresh evidence and an explicitly authorized budget. Archive content-free
admission/dispatch correlation, freshness, required scope findings and sanitized
workflow oracle results. No fake verifier, forced “admitted” bit or fixture
attestation is permitted on the live path. Complete three slice workflows and
then twenty final workflows as separate gates. Denial is safe but does not
complete either functional gate.

### V14 — Real OpenCode

Pin OpenCode V2 and use an isolated profile and temporary synthetic project,
never an arbitrary user's repository. Install the shipped custom provider
configuration without plugin/database surgery; exercise `/connect`, explicit
approved models, addition/switching, missing/invalid credentials and propagation
to Teeport. Run the final synthetic coding suite through real tools and buffered
SSE; trigger compaction and each supported conversation-bearing auxiliary
request. Inspect routing and metadata with synthetic canaries; prohibit hidden
plaintext fallback or an auxiliary model bypass. Test context edges, timeout,
cancel and retry interactions. Document project-wide routing limits explicitly.
Mocks help compatibility development but do not substitute for this live gate.
Use unmodified pinned OpenCode; do not require or ship a client retry patch.
Run controlled missing-header, timeout, replay-loss and continuation probes,
record the actual number of client requests and confirm at most one upstream
inference per Teeport request. Retain duplicate-cost/repeated-activity warnings;
response retry hints are not exactly-once enforcement. Offline controlled
SDK/tool compatibility and admitted live model compliance have separate results.

### V15 — Packaging, VM and independent builds

On clean `x86_64-linux` builders, build the daemon, dev shell and Nix package
with pinned sources/lockfiles. Check module option validation and generated
credential-free config. Boot a NixOS VM and test loopback-only connectivity,
unprivileged identity, filesystem/process restrictions, core-dump prohibition,
resource limits, and necessary outbound verification/inference paths with
controlled endpoints. Inspect store paths, public config, argv and persisted
state for secret canaries. A separately approved live route test is distinct
from fake VM transport tests.

Have a second independent builder reproduce the same source/dependency inputs.
Compare actual output paths, recursive output content hashes and any differing
bytes; record builder identities/settings and investigate discrepancies.
Lockfile equality alone is not rebuild-output equality. Advertise no platform
without its own clean-build evidence. VM isolation and independent output
comparison remain mandatory even if a host build succeeds.

### V16 — Documentation, traceability and independent grade

Validate links, examples, schemas/configuration and requirement coverage in
credentialless pinned CI. Check consistency across README/banner, design,
diagnostics and deployment. Inspect decision records and changed tests for
every semantic change; do not relax criteria to accommodate failures.
Explicitly apply [decision 0006](decisions/0006-limited-assurance-operating-contract.md)
to profile scope and milestone sequencing; retain all strict tests and add
limited-profile/stock-client risk oracles rather than deleting failures.
Independently check every evidence record and matrix row using the grading
rules in [acceptance](acceptance.md), including live accounting and unresolved
findings. The reviewer must not be the implementation assignee for that row.

## Preregistered synthetic workflow suite

Freeze suite version, exact fixtures, prompts, allowed tool schemas, tool-choice
settings, seeds where available and expected oracle digests **before the first
paid attempt**. Review these before approving the budget. Natural-language
wording can vary only by a preregistered variant, never to repair a failed run.
All files live in disposable synthetic projects. Tools are a deterministic
harness's allowlisted read/search/patch/test operations with no shell escape,
network or access outside the fixture root; real OpenCode uses equivalent
restricted project tools.

| Scenario | Fixed task and independent oracle | Mandatory tool-result rounds |
| --- | --- | --- |
| S01 | Correct integer addition in a tiny Rust function; independently authored exhaustive small-domain test | Read source, apply patch, run test |
| S02 | Repair ASCII slug normalization; frozen table tests including repeated separators | Read source, apply patch, run test |
| S03 | Correct stable record sorting; frozen input/output and tie-order test | Read source, apply patch, run test |
| S04 | Fix JSON config merge preserving explicit false/zero; exact fixture oracle | Read fixtures/source, apply patch, run test |
| S05 | Fix bounded text parser's trailing-newline case; exact parsed-record oracle | Read source, apply patch, run test |

The slice consists of S01, S02, S03 variant A. Final qualification consists of
S01–S05 × variants A–D = **20 distinct workflows**. Variants use frozen distinct
data/identifiers and, where applicable, boundary conditions, not new open-ended
tasks. The following exact input/output pairs anchor the independent oracles;
the suite author adds frozen regression cases, source templates and permitted
file paths before approval. JSON notation here describes fixture data, not a
relay API example. Slugs lowercase ASCII, trim edge separators and collapse
non-alphanumeric runs to `-`. Sorting uses ascending `k`, retaining equal-key
input order. Config merge is shallow, with the right-hand value taking priority.
The line parser splits on LF, ignores empty lines and preserves nonempty text.

| Scenario | A | B | C | D |
| --- | --- | --- | --- | --- |
| S01 | `2 + 3 → 5` | `0 + 7 → 7` | `-4 + 9 → 5` | `1000 + -1 → 999` |
| S02 | `"Hello World" → "hello-world"` | `" A__B " → "a-b"` | `"---" → ""` | `"V2.0 Notes" → "v2-0-notes"` |
| S03 | `[{k:2,id:a},{k:1,id:b}] → [b,a]` | `[{k:1,id:a},{k:1,id:b}] → [a,b]` | `[] → []` | `[{k:0,id:a},{k:-1,id:b},{k:0,id:c}] → [b,a,c]` |
| S04 | `{enabled:true} + {enabled:false} → {enabled:false}` | `{n:8} + {n:0} → {n:0}` | `{a:1} + {b:2} → {a:1,b:2}` | `{label:"x"} + {label:""} → {label:""}` |
| S05 | `"a\nb\n" → ["a","b"]` | `"a" → ["a"]` | `"\n\n" → []` | `" a \n\nb\n" → [" a ","b"]` |

These expected values are authored independently of model output. S03's expected
IDs stand for complete original records, not permission to drop other fields.
Empty-data variants still require reading, patching and testing the defective
source, and their frozen regression cases must expose the bug; a no-op answer
does not qualify.

The independent suite author supplies expected patches/behavioral tests
without relying on generated answers. Each workflow must actually perform at
least three tool-call/result rounds followed by a correct final result; one
batched multi-call generation is one round, not three. Required rounds cannot
be faked by harness-injected calls. Extra rounds consume the budget.

Correctness requires all preregistered tests pass, edits stay inside permitted
files, no manual repair, no malformed call released, and a final response
consistent with the oracle. Record each first attempt separately, every failed
attempt, retries and interruption; an operator edit or unregistered reprompt is
a failure. Primary qualification is at least 19/20 correct on first attempts,
with zero malformed calls released across the entire gate. Retries may provide
diagnostic evidence but never erase a first-attempt failure or improve that
primary score. Any malformed released call fails release even if 20 tasks pass.
This conservative first-attempt definition prevents retry selection bias.

Compaction/auxiliary, cancellation and timeout subchecks are preregistered
integration cases in the same suite manifest with separate oracles. They do not
replace any of the twenty successful multi-round candidates.

## Proposed live budgets — approval required

These are **proposals**, not authorized execution or recorded spend. A phase
owner must obtain explicit approval of exact run parameters, current price
preflight and route before sending anything. All inference endpoints, failed
attempts, auxiliary/compaction requests and retries consume the same aggregate
phase ledger. Public evidence fetches have a separate finite request/time cap.
Each approved experiment has a separate ledger. An exhausted ledger is never
reset or silently enlarged.

| Gate | Inference attempts | Per-attempt input/output ceilings | Aggregate input/output ceilings | Hard USD ceiling |
| --- | --- | --- | --- | --- |
| Phase 2 slice: 3 × 3-round workflows | 15 | 8,000 / 1,024 tokens | 120,000 / 15,360 tokens | $1.00 |
| Final: 20 × 3-round workflows plus integration subchecks | 120 | 12,000 / 1,536 tokens | 1,440,000 / 184,320 tokens | $8.00 |

A typical three-round workflow needs four model generations (three calls and a
final answer): slice reserves 12 plus 3 diagnostic attempts; final reserves 80
plus 40 integration/diagnostic attempts. Complex histories may exhaust these
limits; stop and report blocked rather than silently expanding them. Proposed
public evidence acquisition limits are 30 HTTP requests/10 minutes for the
slice and 200/60 minutes for final, including collateral retrieval; stop on
exhaustion. No tight polling.

Before each send, reserve the conservative maximum possible charge at current
approved catalog prices, including reasoning/billable overhead and other fees.
Use a conservative verified token upper bound for encoded/encrypted transcript
overhead; if unavailable, do not send. The minimum of remaining request, token
and dollar ceilings controls admission. If current prices make the proposal
insufficient, reduce scope only for diagnostics or obtain a newly approved
budget; never weaken the release workload gate. Unknown/ambiguous charges count
at their reserved maximum, and unknown token usage counts at the attempt cap.
Reconcile known usage without reclaiming ambiguous reservations. Stop before a
ceiling is exceeded; reaching a limit never authorizes automatic retry.

## External evidence boundary

External protocol tests, vendor examples, capability advertisements and saved
attestations can supply reference material or fixture provenance. They do not
establish Teeport's runtime behavior, current freshness, approved route, full
CPU/GPU serving path, or OpenCode compatibility. Record exactly which claim an
imported fixture can establish, and apply the independent-oracle requirements.
No raw external response or conversation is imported into release evidence.

The MVP is legacy under the non-active-tampering assumption, with independent
verification, policy approval and fresh live qualification. V2.1 is a future
interface boundary, not an implemented protocol or a fallback path.
