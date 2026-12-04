# Requirements

This is the normative implementation contract for the Teeport MVP. MUST and
MUST NOT identify mandatory release requirements. All requirements below are
mandatory for full qualification unless explicitly designated future work.
[Decision 0006](decisions/0006-limited-assurance-operating-contract.md) defines
profile-dependent admission and separate delivery/qualification statuses.
Their presence is not evidence that an implementation exists or passes verification.

Requirement IDs remain stable. A change in meaning requires an explicit
specification change and updated acceptance evidence, not an implementation's
unilateral reinterpretation. The acceptance matrix records results for a
specific commit, dependency set, policy, platform, and OpenCode version.

## Scope and trust

| ID | Requirement |
| --- | --- |
| SCOPE-01 | Teeport MUST run beside the OpenCode server within the same trusted plaintext boundary. The documented deployment MUST use a loopback-only local API. |
| SCOPE-02 | The MVP MUST use Venice's documented legacy E2EE protocol and explicitly assume Venice does not actively tamper. It MUST NOT claim authenticated protection against a malicious Venice intermediary. |
| SCOPE-03 | Protocol, evidence verification, admission policy, conversation translation, and client API handling MUST have separate ownership and interfaces. |
| SCOPE-04 | The MVP MUST support text-based Chat Completions and emulated tools. Unsupported modalities, protocols, and request forms MUST be rejected according to the documented field matrix. |

`legacy-confidential-v1` is the strict assurance profile.
`legacy-operator-trusted-route-v1` is a separately selected limited-assurance
profile, not a strict-profile success or downgrade. Only authenticated CPU–GPU
attachment/protected channel and complete confidential serving-route evidence
may be unknown under explicit operator trust. Workload approval/provenance and
CPU/GPU authenticity, security-state, binding, time and revocation checks are
not waived. Known adverse evidence is not a permitted unknown.

The MVP does not promise exact model-weight provenance, remote hardware without
vendor trust, legacy forward secrecy, native encrypted tools, or authenticated
legacy stream ordering/finality. Multimodal input, a Responses API, additional
providers, and an operational v2.1 adapter are future work.

## Attestation and admission

| ID | Requirement |
| --- | --- |
| ATT-01 | Intel evidence MUST be verified independently using pinned, unmodified dependencies: signatures, trusted chain/revocation/time, quote structure, TCB appraisal and debug rejection. Route `quote_framing` MUST be explicitly policy-selected (`exact` default, or exact `venice-zero70-v1` wrapper); strict inner decode/re-encode equality and QVL verification remain mandatory. Outer padding MUST NOT be reported as signed. Provider booleans MUST NOT confer trust. |
| ATT-02 | A fresh cryptographic challenge and the exact encryption key used for inference MUST be bound to verified evidence using the applicable legacy evidence format. Echoed JSON fields and unrelated canonical ACI fields MUST NOT substitute for that binding. |
| ATT-03 | Workload measurements/configuration MUST satisfy versioned independent approval/provenance. Unestablished build correspondence, key sharing, plaintext/log export and onward-worker selection assertions MUST retain independent review/approval; the limited attachment/actual-route concession MUST NOT waive them. Catalog discovery or self-published measurements MUST NOT approve a workload. |
| ATT-04 | Every required admission check MUST pass before any inference request is sent. Missing, malformed, expired, unsupported, or unverifiable required evidence MUST deny admission. Diagnostic results MUST NOT authorize inference. |
| ATT-05 | Cached evidence and admission MUST be bounded by freshness, collateral expiry, policy version, model/route identity, key identity and credential scope. Limited `teeport.key-custody-profile.v2.maximum_observed_key_use_seconds` MUST bound each authorization's whole lease from its fresh observation context, not establish remote key issuance/age/rotation. Strict lifetime semantics MUST NOT be silently reinterpreted. Key or policy changes MUST invalidate affected admission. |
| ATT-06 | Required NVIDIA evidence MUST be authenticated, including the verifier's signed results when used, freshness and nonce binding, and required device state, in both profiles. Strict requires an evidenced CPU/GPU relationship; separate valid reports MUST NOT satisfy it. Limited MUST report attachment/channel unknown under operator trust, never infer a relationship or skip GPU appraisal. |
| ATT-07 | Each candidate route MUST name its profile and enumerate required, established, and unknown properties, distinguishing gateway, worker, GPU, boot-time and per-request scope. Unknown required properties MUST deny. Only the limited profile MAY additionally permit unknown `cpu_gpu_relationship` and `confidential_serving_path`; these and the operator assumption MUST remain visible and MUST NOT be reported verified. |
| ATT-08 | The shipped configuration MUST select only explicitly reviewed routes. Functional/live qualification MUST demonstrate at least one genuinely admitted route under its selected profile. An empty or universally denying policy MUST NOT count as functional qualification; missing live evidence MUST NOT prohibit independently executable daemon/client/package/VM work or offline delivery. |

## Content protection and conversation translation

| ID | Requirement |
| --- | --- |
| CONF-01 | Every accepted content-bearing field MUST be encrypted before leaving the local trusted boundary, including system/user/assistant history, tool schemas/names/arguments/results, and transmitted reasoning. |
| CONF-02 | Every accepted request and response field MUST have an explicit disposition: encrypted, locally consumed, deliberately exposed as documented metadata, or rejected. Unknown fields MUST NOT be blindly forwarded. |
| CONF-03 | Plaintext responses in expected encrypted fields, invalid ciphertext, and protocol mismatch MUST fail closed. No automatic plaintext or TEE-only fallback is allowed. |
| CONF-04 | Credentials, conversation content, decrypted output, and upstream error bodies MUST NOT appear in operational logs, errors returned to unrelated callers, telemetry, fixtures, or crash artifacts. Test evidence MUST use synthetic data and sanitized summaries. |
| CONF-05 | Transcript translation MUST preserve the documented role/order/tool-result associations and explicitly describe any semantic transformation. Encoded transcript overhead MUST be included in size/context admission. |

## Legacy protocol

| ID | Requirement |
| --- | --- |
| PROTO-01 | Legacy cryptography MUST interoperate with documented Venice construction using pinned, unmodified established cryptographic primitives and independently constructed test vectors. |
| PROTO-02 | Fresh encryption randomness and client reply keys MUST follow the specified lifecycle. Private keys MUST be request-local, protected from accidental formatting/logging, and erased on drop where supported; memory-erasure limitations MUST be documented. |
| PROTO-03 | Upstream streaming MUST handle arbitrary network fragmentation, bounded frames, ciphertext failures, cancellation, and interrupted/truncated transport with defined errors. Parsing completeness MUST NOT be represented as cryptographic authenticity. |
| PROTO-04 | Complete upstream generations MUST be buffered and validated before assistant content or tool calls are released. Local JSON and SSE outputs MUST represent the same validated result. |
| PROTO-05 | Upstream origins, API paths, headers, model selection, and redirects MUST be constrained by trusted configuration. Requests and evidence URLs MUST NOT create an arbitrary forwarding or SSRF facility. |
| PROTO-06 | Protocol selection MUST be explicit. Selecting an unsupported protocol MUST error; a future v2.1 failure MUST NOT silently downgrade to legacy. |

## Tools

| ID | Requirement |
| --- | --- |
| TOOL-01 | Schemas, historical calls, and results MUST travel in encrypted text. Teeport MUST translate validated generated calls to the local API without executing tools itself. |
| TOOL-02 | Tool output framing, names, call IDs, argument JSON, schema constraints, and tool-choice rules MUST be validated before release. Invalid, ambiguous, or truncated calls MUST fail without releasing partial calls. |
| TOOL-03 | Supported `tool_choice`, multiple-call, and schema semantics MUST be specified. Unsupported semantics, external schema fetching, and unbounded schema evaluation MUST be rejected. |
| TOOL-04 | The vertical slice MUST complete three predefined synthetic workflows, each with at least three tool-call/result rounds, through an admitted live legacy route. |
| TOOL-05 | Qualification MUST use twenty predefined workflows of at least three tool-call/result rounds. At least nineteen MUST complete correctly without manual repair, and no malformed tool calls may be released. First-attempt failures, retries, and spending MUST be reported. |

## Local API and credentials

| ID | Requirement |
| --- | --- |
| API-01 | The local API MUST provide the documented Chat Completions and approved-model contracts, including stable errors, usage behavior, finish reasons, and buffered SSE framing. |
| API-02 | Local HTTP access MUST validate listener binding, host/origin rules, authorization, and content type. Browser cross-origin access MUST NOT be broadly enabled. |
| API-03 | Request/response size, concurrent requests, queueing, schema complexity, cache size, and execution time MUST have finite validated limits. Limit exhaustion MUST fail predictably. |
| API-04 | Cancellation and shutdown MUST release local resources and close upstream work promptly. Teeport MUST NOT automatically retry inference, including ambiguous sends. Stock OpenCode automatic reexecution/continuation and duplicate-cost risk MUST be disclosed and tested separately; no client patch, end-to-end exactly-once, remote cancellation or billing-reversal guarantee is required or claimed. |
| CRED-01 | The active caller's Venice API key MUST be used for that request. The daemon MUST start without a stored Venice key and MUST NOT persist caller credentials. |
| CRED-02 | Credential-dependent state MUST be isolated under concurrent calls and account switching. Cache identifiers MUST NOT expose credentials; unscoped credential-bearing client state is forbidden. |
| CRED-03 | Missing or malformed local credentials and upstream authentication failures MUST have sanitized, distinguishable behavior. Authorization MUST NOT be forwarded to collateral/verifier destinations. |

## OpenCode integration

| ID | Requirement |
| --- | --- |
| OC-01 | A shipped OpenCode V2 custom-provider configuration MUST support `/connect`, explicit approved models, and request credential propagation without a plugin or manual database edits. |
| OC-02 | Integration checks MUST cover account addition/switching and missing/invalid credentials using an isolated OpenCode instance. |
| OC-03 | The documented setup MUST route supported conversation-bearing compaction and auxiliary model requests through Teeport, and document the limits of project-wide routing configuration. |
| OC-04 | Unmodified pinned OpenCode workflows MUST exercise multi-round tools, buffered SSE, cancellation, context handling and timeout/retry interactions. Automatic client reexecution and duplicate cost MUST remain explicit residual risks, not a prerequisite to modify OpenCode; model compliance still requires admitted live tests. |

## Packaging and operation

| ID | Requirement |
| --- | --- |
| OPS-01 | The repository MUST provide a Rust daemon, pinned dependency lockfiles, Nix flake and lockfile, development shell, package, `nixosModules.default`, and `services.teeport`. |
| OPS-02 | NixOS deployment MUST run unprivileged, bind only to loopback, restrict filesystem/process access, disable core dumps, enforce resource bounds, and retain necessary outbound verification/inference connectivity. |
| OPS-03 | Secrets MUST remain outside the Nix store, generated public configuration, command-line arguments, and persisted relay state. |
| OPS-04 | CLI diagnostics MUST expose content-free verification and policy findings with useful exit codes. They MUST be incapable of converting an incomplete diagnostic into admission. |
| OPS-05 | Policy/key rotation, evidence expiry, configuration validation, and verifier/network failures MUST have documented recovery behavior that preserves fail-closed admission. |
| OPS-06 | Every advertised platform MUST pass a clean build. The initial release target is `x86_64-linux` on NixOS; VM isolation and independent rebuild-output comparisons are required. Additional platforms require their own evidence. |

## Verification and documentation

| ID | Requirement |
| --- | --- |
| QUAL-01 | Offline tests MUST include independent crypto vectors, malformed quote/collateral/CRL cases, binding failures, required GPU failures, stream/parser attacks, and zero-inference-on-denial checks. |
| QUAL-02 | Live tests MUST use synthetic data, predefined workflows, and explicit aggregate request/token/cost limits. Ambiguous calls count against the budget; costs, retries, and failure outcomes MUST be retained as sanitized evidence. |
| QUAL-03 | Every requirement MUST map to a procedure and exact-candidate evidence. Packageable engineering, deployable-for-use limited-assurance MVP, offline qualification, live model/tool compliance and actual deployment MUST be reported separately. Missing usable approval/configuration inputs MUST prevent ready-for-use, not be conflated with unrun paid workflows. Blocked, skipped or unrun checks MUST NOT pass or prevent independent implementation work. |
| QUAL-04 | A reviewer separate from the implementation assignment MUST grade each claimed qualification level. Full qualification requires all mandatory requirements for the named profile to pass; aggregate scores cannot compensate for failure. Offline delivery MUST NOT be labeled full/live qualification or deployed. |
| DOC-01 | README, deployment examples, diagnostics, and design MUST agree on current capabilities and legacy's trust assumptions. Design acceptance and implementation verification MUST be distinguished. |
| DOC-02 | Design changes MUST preserve traceability through decision records and updated tests. Acceptance criteria MUST NOT be weakened merely to match a failing implementation. |
| DOC-03 | Documentation and configuration examples MUST be validated in CI without credentials or live inference. Dependencies and actions used in checks MUST be pinned. |

## Release sequence

1. Reviewed contract, dependency choices and traceable acceptance matrix.
2. Offline crypto/verifier/codec and production-admission engineering.
3. Complete independently executable daemon, stock OpenCode and package/module
   work, with controlled transport/VM tests and reproducibility checks.
4. Separately authorized route admission and three-/twenty-workflow live
   qualification; unrun results stay unrun.
5. Independent full qualification for the selected profile; actual host
   deployment requires a separate authorization and observed result.

Items 2–3 proceed without unavailable complete serving-route evidence or a
client modification. Independent workload approval and CPU/GPU appraisal still
gate real inference. A package can be installable while no route is approved;
that is packageable engineering, not deployable-for-use or a functional
admitted-route result. Deployable-for-use requires a usable enabled approved
route, complete validated public policy/approval/verifier inputs and positive
route-specific evidence of admission eligibility; this does not by itself prove
live model/tool compliance.
