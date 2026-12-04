# Policy-owned token limits

Every `legacy-operator-trusted-route-v1` route requires a closed `token_limits`
object containing `context_tokens`, `input_tokens`, `output_tokens`, and
`token_estimator: "utf8-bytes-v1"`. All ceilings are positive integers at most
2^53−1; input and output ceilings must each fit context. There are no defaults,
additional fields, tokenizer substitutions, or configurable framing allowances.
`legacy-confidential-v1` does not accept this field and exposes no reviewed
token-limit entries for active service configuration.

The exact installed policy bytes supply `ReviewedRouteLimits`. Offline config
checking and production startup reject unknown routes/estimators and any local
context, input, or output ceiling above its policy ceiling. Local configuration
may narrow each ceiling. Model discovery and caller metadata supply no approval.

`utf8-bytes-v1` counts the fixed system instruction plus the normalized encoded
transcript in UTF-8 bytes, then adds exactly 256 framing tokens. This includes
encoded history, tools, schemas, escaping and transcript wrappers, not merely
the original user message length. It is a conservative estimator, not a claim
about a provider tokenizer.

The estimated input must fit `input_tokens`. Requested `max_tokens` must fit
`output_tokens`. Estimated input plus the full reserved `max_tokens` must fit
`context_tokens`. All additions and integer conversions are checked. When the
caller omits `max_tokens`, the service uses the configured default narrowed to
the effective route output ceiling; that entire default is reserved.

The HTTP request boundary enforces local narrowed budgets before acquisition.
An `AdmittedRoute` privately retains the policy's exact ceilings and checks the
actual protected transcript before encryption. The actual dispatch observation
rechecks those ceilings against the installed policy and checks counts from the
retained protected transcript, not public request metadata or ciphertext size.
Neither caller-supplied codec limits nor a successful hardware appraisal can
widen these budgets.

Token ceilings used by regression fixtures are public synthetic values, not
actual model, workload, GPU-state, or production-deployment approval.
