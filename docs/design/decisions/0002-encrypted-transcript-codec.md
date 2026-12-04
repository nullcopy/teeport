# 0002: Encrypt a complete transcript and emulate serial tools

Status: normative codec contract; implementation evidence is recorded in
[qualification](../../qualification/phase2.md), not inferred from this decision.

## Context

CONF-01 requires protection of all accepted content-bearing fields, including
assistant/tool history, tool schemas/names/arguments/results and reasoning.
Venice's documented legacy examples encrypt user/system content and leave
other roles alone. The official repository's
[issue #715](https://github.com/veniceai/api-docs/issues/715), including
[contributor comment](https://github.com/veniceai/api-docs/issues/715#issuecomment-6375982475),
does not establish native E2EE tools. Native tool schemas are documented as
unencrypted. Catalog capabilities are not a confidentiality guarantee.

The chosen scope trusts Venice not to actively tamper and uses legacy E2EE.
Attestation does not authenticate legacy request structure, bind the client
reply header, or authenticate stream finality. A different codec cannot fix
those protocol properties.

## Decision

Use version `teeport.transcript/1` specified in
[conversation-codec.md](../conversation-codec.md). Normalize all supported
sensitive values into deterministic JCS JSON. Send exactly two independently
encrypted fields: the fixed codec instruction as system content and the entire
ordered transcript/tool definitions/tool choice as user content. No plaintext
outer tools, helper fields, history names, arguments, results or reasoning.
Construct public upstream parameters from a whitelist, not raw forwarding.

This explicitly transforms native role semantics into model-interpreted data.
Preserve original positions and describe system/developer/user precedence;
do not claim native role equivalence or prompt-injection immunity.

Use strict root wrappers for useful assistant text or exactly one tool call.
Never interpret quoted call-looking text, historical reasoning or generated
reasoning as a call. Validate choice, current tool name, argument object and
bounded draft-2020-12 schema subset locally. Generate call IDs locally only
after validation. Require serial complete histories with exact call/result
association. Teeport never executes tools.

Buffer the full upstream generation. Require transport completion, valid
ciphertexts and finish stop, then validate codec framing. Only
`ValidatedCompletion` can reach local JSON or SSE encoders. Invalid, ambiguous,
truncated, length-limited or unsupported output fails without partial release,
automatic repair or fallback.

## Alternatives not selected

* Native tool forwarding: leaks schemas/metadata and lacks an established
  complete legacy encrypted-tool contract.
* Encrypt only user/system strings and forward assistant/tool history:
  violates CONF-01.
* Flatten tool results to user messages but preserve other outer roles:
  leaves sensitive metadata exposed or depends on undocumented decrypt paths.
* Heuristic fenced/substring tool parsing: cannot unambiguously distinguish
  useful assistant text from executable call syntax.
* Plaintext or TEE-only fallback: violates SCOPE-02 and CONF-03.
* v2.1 implementation: future protocol with distinct admission and completion
  requirements, not a legacy compatibility option.

## Consequences and gates

The representation protects supported sensitive values from passive inspection
on the client-to-approved-decryption path; approved serving workload/custody
properties remain separate policy obligations. It increases context use and
may reduce model instruction/tool reliability. Models are not deterministic
parsers: local validation guarantees only that malformed calls are withheld,
not that a valid call is wise or that a workflow completes.

The MVP supports a declared serial/schema/text subset, not arbitrary OpenAI
or OpenCode payloads. Integration must prove the supported subset actually
covers useful OpenCode workflows; mismatches are blockers or require reviewed
version changes. It must not silently weaken the field matrix.

Acceptance requires independent crypto vectors and adversarial parser/schema
fixtures, exact byte/context admission, confidentiality canaries, JSON/SSE
equivalence, and the unchanged TOOL-04/TOOL-05 multi-round thresholds.
Plaintext-reasoning routes are not eligible. No successful live workflow is
claimed by this decision.

Requirement mapping: SCOPE-02–04, CONF-01–05, PROTO-03–06, TOOL-01–05,
API-01/API-03, QUAL-01–04, DOC-01–02. Full source pins and evidence boundaries
are in [venice-legacy.md](../venice-legacy.md#sources-and-evidence-boundaries).
