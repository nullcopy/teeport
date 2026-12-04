# Local API contract

This is a target specification, not evidence of implemented or qualified behavior.
It implements API-01–04, CRED-01–03, CONF-01–05 and PROTO-03–05 in
[requirements](requirements.md). Admission and codec semantics remain separate
contracts under [architecture](architecture.md#component-ownership).

## HTTP boundary

The default listener is `127.0.0.1:8787`. Additional listeners require explicit
numeric loopback addresses; `::1` is supported with `IPV6_V6ONLY`. Reject wildcard,
non-loopback, IPv4-mapped IPv6, zone identifiers and hostname bind addresses.
Validate every configured listener before binding any; never silently widen or
partially apply configuration. A loopback peer is mandatory but is not user
isolation: other local processes are inside this deployment's threat boundary.

Use HTTP/1.1, origin-form targets, exact paths below and no query parameters.
Reject absolute-form targets, malformed percent encoding, encoded separators,
duplicate sensitive headers, ambiguous framing, conflicting Content-Length /
Transfer-Encoding, HTTP upgrades and request trailers. Header names are
case-insensitive. Require one Host containing the listener's numeric address and
explicit port (`127.0.0.1:8787` or `[::1]:8787`); no `localhost`, suffix matching,
forwarded-host override or arbitrary DNS name. Reject every Origin header,
including `null`, before processing credentials. No CORS headers or preflight
support; OPTIONS returns 405. Never trust `Forwarded` or `X-Forwarded-*`.

POST requires `application/json`, optionally `charset=utf-8`, UTF-8 JSON, and
identity Content-Encoding. Reject duplicate JSON keys, nonfinite numbers and
unknown fields at every structured level. Schema property names inside a tool's
declared schema are data, not API extensions. No multipart or compressed bodies.
GET accepts no body; `Accept` must allow the endpoint's representation (otherwise
406). POST `stream: true` selects SSE and otherwise selects JSON; incompatible
Accept returns 406. All responses use `Cache-Control: no-store` and
`X-Content-Type-Options: nosniff`; no reflected user strings in headers.

| Method/path | Authorization | Successful result |
| --- | --- | --- |
| GET `/healthz` | None | 200 `{"status":"ok"}` while event loop is live |
| GET `/readyz` | None | 200 `{"status":"ready"}` when config, policy parser and resource pools are initialized; 503 `{"status":"not_ready"}` during startup/draining |
| GET `/v1/models` | Required | 200 OpenAI list of explicitly configured eligible model aliases |
| POST `/v1/chat/completions` | Required | 200 JSON completion or buffered SSE |

Health/readiness never contact upstream, validate a caller key, report secrets,
or imply that any route is presently admitted. Unknown paths return 404;
known paths with wrong methods return 405 with a fixed Allow header.
No model-detail, responses, embeddings, upload, token-count or admin endpoint.

## Credentials and models

Require exactly one `Authorization: Bearer <key>` on protected endpoints.
The scheme is case-insensitive; the key is a nonempty opaque visible-ASCII token
without whitespace, commas or controls, bounded by `credential_bytes`.
Missing and syntactically invalid values return distinct 401 codes. Syntax does
not prove Venice account validity. Do not accept keys in URLs, JSON, cookies or
other headers. `/v1/models` performs syntax validation only and no account probe.

Each request owns a non-formatting secret wrapper and a credential-specific
HTTP request; shared HTTP clients must have no default Authorization header,
cookie jar or credential-bearing middleware. Only the fixed Venice API origin
and paths requiring that caller credential receive it. Zeroize supported secret
and reply-private-key buffers on drop; allocator/runtime copies and the trusted
OS prevent any absolute erasure guarantee.

The model list is `{"object":"list","data":[...]}`; each entry has only `id`,
`object:"model"`, `created:0`, `owned_by:"teeport"`. IDs are configured local
aliases, never automatically imported catalog names. Entries require an
explicitly reviewed route eligible under the installed policy; they are not a
promise of current credential-specific admission. An unqualified initial
configuration has no eligible routes and returns an empty list. No upstream
catalog `tools` flag establishes E2EE tool support. Unknown or ineligible model
IDs return 404 `model_not_available`; a configured eligible route that fails
fresh admission returns 503 `admission_denied` before inference.

## Request fields and codec handoff

The conversation codec is authoritative for nested message/tool forms, schema
subset, tool-choice rules, reasoning fields and semantic transformations.
The API must use the same typed field-disposition registry, not a second
permissive parser. An unsupported codec feature returns 400
`unsupported_field` or `invalid_conversation` before admission. A codec contract
not yet approved is a release blocker, not permission to pass fields upstream.

| Field | Local disposition |
| --- | --- |
| `model` | Required exact alias; exposed route-selection metadata |
| `messages` | Required nonempty transcript; all accepted content encrypted by codec |
| `tools`, `tool_choice`, `parallel_tool_calls` | Serial codec only: parallel flag absent/false, one call per assistant message; schemas, names, choices and history encrypted, not native upstream tools |
| `stream` | Boolean, default false; local response mode only |
| `stream_options` | Only `include_usage` boolean, valid only with stream true |
| `max_tokens` | Positive integer; public output budget. Absent means the lower of `default_output_tokens` and the route output cap; an explicit over-cap value is rejected |
| `temperature`, `top_p` | Optional public numeric controls within the codec ranges and the narrower qualified route ranges |
| `n` | Omitted or exactly 1 |
| All other fields | Rejected, including `max_completion_tokens`, `stop`, `user`, `metadata`, `store`, cache keys, URLs, modalities, native response formats, logprobs and arbitrary provider options |

Never silently drop content-bearing fields. Context admission counts the complete
encoded transcript, framing, schemas and reserved output, not OpenCode's raw
history estimate. Each eligible route must declare independently justified
context/input/output limits and a validated tokenizer or conservative upper-bound
estimator. No route is eligible without these. Use the lower of route and local
limits. A zero/unknown provider limit is not infinity; overflow returns 400
`context_length_exceeded` without inference.

## Completion and buffered SSE

A successful JSON result contains `id` (random local opaque ID),
`object:"chat.completion"`, `created` (local Unix seconds), `model` (local alias),
one choice with `index:0`, validated assistant `message`, and `finish_reason`.
Message content/tool-call shape is defined by the codec. Never echo upstream
IDs, error bodies, fingerprints or unrecognized response fields.

Successful local finish reasons are `stop` and `tool_calls`. Both require upstream
`stop` and complete codec validation; use `tool_calls` only for a fully validated
serial call. Every upstream `length` result fails, even when its wrapper appears
complete. EOF alone, missing finish reason, missing protocol
terminator, invalid ciphertext, plaintext in an encrypted field, data after a
terminal marker, conflicting terminals or malformed usage fail validation.
Complete parsing does not authenticate legacy finality or response origin.

When present on an approved encrypted-reasoning route, validated reasoning is
returned as `message.reasoning_content` in JSON and `delta.reasoning_content`
in SSE. Reasoning deltas precede the content or tool deltas during local replay.
Reasoning is never interpreted as a tool call. The MVP has no discard-reasoning
option; replayed assistant reasoning follows the codec's encrypted-history rules.

Usage, when available, is a nonnegative bounded integer
`prompt_tokens`, `completion_tokens`, `total_tokens` tuple with consistent sum,
representing the upstream encoded request and generation, not the decoded
conversation. It remains unauthenticated provider accounting metadata. Never
invent zero usage or exact local token costs: JSON uses `usage:null` if absent.
With `include_usage`, SSE ends with a `choices:[]` usage chunk whose usage may be
null. Otherwise omit that chunk; ordinary chunks have `usage:null`.

SSE headers are deliberately delayed until the entire upstream result is
buffered, decrypted and validated. There are **no prevalidation headers, comment
keepalives, role deltas, partial text or tool-call deltas**. Thus every upstream
or validation failure can still return an ordinary non-200 JSON error.
This trades latency for one unambiguous pre-release failure boundary; configure
OpenCode's header timeout accordingly.

After validation emit UTF-8 `text/event-stream`, ordered `data: <JSON>\n\n`
chunks with object `chat.completion.chunk`, stable id/created/model, one initial
assistant-role delta, bounded content/tool deltas, then an empty delta carrying
the finish reason, optional usage chunk, and exactly `data: [DONE]\n\n`.
Tool deltas include index, ID, function name and argument fragments that
reassemble to the already validated call. JSON and SSE represent identical
results. Bounded replay can split text only on UTF-8 boundaries.
Serialize and size-check the entire replay before writing headers; release must
not discover a late semantic error. On local write failure close the socket;
never send a fabricated success or a second error/completion after `[DONE]`.
Clients must require a terminal finish reason and `[DONE]`; a disconnect during
replay is not success even if earlier content arrived.

## Stable failures

Except fixed health bodies, errors use
`{"error":{"message":"<fixed safe text>","type":"teeport_error","code":"<code>","param":null}}`.
Messages are an enum mapping, never interpolation of request data or nested
library errors. An independently random `X-Request-ID` permits sanitized
correlation; never echo caller-supplied IDs. Errors have no usage or content.
401 adds `WWW-Authenticate: Bearer`; no upstream challenge details.

| HTTP | Stable code(s) |
| --- | --- |
| 400 | `invalid_request`, `unsupported_field`, `invalid_conversation`, `context_length_exceeded` |
| 401 | `missing_credential`, `invalid_credential`, `upstream_authentication_failed` |
| 403 | `host_rejected`, `origin_rejected` |
| 404 / 405 / 406 | `not_found`, `model_not_available` / `method_not_allowed` / `not_acceptable` |
| 408 / 413 / 415 / 431 | `request_timeout` / `request_too_large` / `unsupported_media_type` / `headers_too_large` |
| 429 | `capacity_exceeded`, `upstream_rate_limited` |
| 502 | `upstream_failed`, `invalid_completion`, `response_too_large` |
| 503 | `admission_denied`, `verification_unavailable`, `not_ready` |
| 504 | `deadline_exceeded` |
| 500 | `internal_error` |

No upstream body, headers or Retry-After are reflected. Capacity and rate-limit
errors do not assert retry safety; omit Retry-After. Every error response
(status >=400), including readiness 503, adds the locally generated fixed
`X-Should-Retry: false` header; successful responses omit it. This instructs
compatible clients not to retry a received error response; it cannot prevent
ambiguous retries after a timeout or transport loss without a response. It
provides no cross-request idempotency or deduplication guarantee. Verification
denial reasons are content-free enums in diagnostics, not raw evidence in API
errors. If framing is too broken to safely respond, close the connection.
Validation order:
transport/framing and origin/host, route/method/media negotiation, authentication,
bounded JSON/codec/model validation, queue, admission, inference, release.

## Finite limits

These are configurable local safety defaults, **not Venice protocol maxima or
qualified model capacities**. TOML `[limits]` keys use the names below. Byte
counts include encoded overhead; MiB = 1,048,576 bytes. All integer values must
be positive except `queue_requests`, which may be zero (no waiting). No
unlimited/null sentinel. Durations are positive integer milliseconds.

| Keys | Default |
| --- | --- |
| `header_bytes`, `header_count`, `credential_bytes` | 16384, 64, 4096 |
| `body_bytes`, `json_depth`, `messages`, `tools` | 2097152, 64, 1024, 64 |
| `message_bytes`, `tool_definitions_bytes`, `schema_bytes` | 262144 per message, 262144 aggregate tool definitions, 65536 per schema |
| `schema_nodes`, `schema_nodes_per_tool`, `schema_depth`, `schema_validation_steps` | 16384 aggregate, 1024, 32, 100000 per call |
| `schema_properties`, `schema_collection_entries`, `schema_reference_edges`, `schema_reference_hops` | 128 per object schema, 128 per enum/combiner/prefixItems, 64 per tool, 32 |
| `argument_bytes`, `argument_depth`, `argument_nodes` | 65536 per argument object, 32, 4096 |
| `schema_string_bytes`, `argument_string_bytes`, `argument_container_entries` | 8192 per decoded schema string/key, 65536 per decoded argument string/key, 128 |
| `number_token_bytes`, `number_mantissa_digits`, `number_exponent_abs` | 256, 64, 64 |
| `transcript_bytes`, `context_tokens`, `default_output_tokens`, `output_tokens` | 1048576 including codec instruction, 32768, 4096, 8192 |
| `upstream_bytes`, `plaintext_bytes`, `local_response_bytes` | 16777216, 1048576 across decrypted channels, 33554432 |
| `http_frame_bytes`, `sse_event_bytes`, `sse_line_bytes`, `sse_events`, `replay_chunk_bytes` | 1048576, 2097152, 2097152, 16384, 16384 |
| `connections`, `concurrent_requests`, `queue_requests` | 32, 4, 8 |
| `header_ms`, `body_ms`, `queue_ms` | 5000, 15000, 2000 |
| `connect_ms`, `upstream_header_ms`, `upstream_idle_ms` | 5000, 30000, 30000 |
| `verification_ms`, `request_ms`, `release_ms`, `shutdown_ms` | 30000, 180000, 10000, 10000 |
| `catalog_bytes`, `evidence_bytes`, `collateral_bytes` | 4194304, 8388608, 8388608 |
| `verification_bytes`, `certificate_chain_depth` | 16777216 aggregate acquisition bytes, 8 |
| `evidence_entries`, `evidence_cache_bytes`, `evidence_ttl_ms` | 64, 33554432, 60000 |
| `collateral_entries`, `collateral_cache_bytes`, `collateral_ttl_ms` | 128, 67108864, 3600000 |
| `verification_fetches`, `verification_fetch_concurrency`, `safe_fetch_attempts` | 16 per request, 4 process-wide, 2 |

Read headers/bodies incrementally and bound pre-auth connections; declared
Content-Length is not the sole bound. Count full SSE events across arbitrary
HTTP fragmentation, with bounded line accumulation. Bound HTTP decompression
or request identity upstream; compressed bytes never evade decoded limits.
Schema compilation/evaluation must pass the codec's conservative
`schema_validation_steps` preflight and numeric-domain checks, with no remote
references or unsafe regular-expression evaluation. Cap pending releases under the same request
permit; do not free a permit at upstream EOF.

This table is the single source of configurable limits for the API, codec, and
wire parser. Route/policy limits may be stricter. Byte/schema/count limits in
the serial codec may be lowered; increasing that codec's supported ceilings
requires a versioned profile change and qualification. Timing and cache settings
remain configurable within the policy's trust and expiry bounds.

Configuration validation must check integer conversion/overflow, depth and byte
relationships (frame/event <= upstream; replay <= local response; per-entry
evidence/collateral <= respective cache), default output <= output <= context,
queue and phase deadlines <= request deadline, and checked worst-case memory
reservation for concurrent body/transcript/wire/plaintext/replay buffers plus
caches, connection buffers and verifier allocations. It must fit the configured
service memory budget with explicit runtime headroom. Lower limits may make a
route ineligible; never truncate inputs, schemas or evidence to fit.
The base reservation includes one 256 MiB schema worker. Runtime full-boot
verification uses a single shared schema/boot-helper slot with a 1 GiB
maximum, adding 768 MiB once to the base reservation. Runtime defaults therefore
use at least a 3 GiB service budget and `MemoryMax`; schema-only defaults remain
2 GiB. Reduced budgets require a passing checked reservation with reduced
limits and explicit headroom. Helper memory remains charged through actual
cancellation/descendant cleanup, not merely until a future is dropped.
The [operating memory equation](operations.md#nix-interface) governs module
and daemon validation consistently.
Headers/body have separate receive deadlines; `request_ms` starts after complete
bounded body reception and includes queue, verification, inference and release.
Every network operation uses the lesser of its phase budget and remaining total.
Evict bounded caches by expiry then LRU; no stale-on-error extension.

Credential-dependent evidence/admission entries are keyed by a process-local
keyed digest of the secret, never a logged or persisted identifier, plus
route/model, protocol, policy generation, encryption-key and evidence identity.
Partitioning must isolate account switches and simultaneous accounts; bound all
partitions together. Cached acquisition expiration is the minimum of configured
TTL, evidence/collateral expiry, policy deadline, actual required key validity
and the limited profile's explicitly local observed-use horizon. A local quote
timestamp is not a remote key-issuance timestamp. The
initial profile issues a fresh challenge per request and does not reuse admission
across requests. A separate fixed in-flight lease governs an already dispatched
generation; the
[policy](attestation-policy.md#cache-credentials-and-dispatch-state-machine)
defines its validity and pre-release checks.
Only independently validated public collateral may cross credential partitions.
No response, prompt, transcript or conversation cache exists.

## Outbound confinement, retries and cancellation

Trusted protocol configuration fixes HTTPS origins, ports and exact API paths
for Venice and approved verifiers/collateral services. No caller-controlled URL,
proxy, redirect or model alias can change them. Disable ambient HTTP proxy
variables, redirects, cookies and automatic authorization forwarding.
Validate evidence-supplied collateral URLs against a reviewed exact-origin/path
allowlist before resolution; reject userinfo, fragments and unauthorized queries.
Resolve through trusted DNS, reject all non-public destinations (loopback,
private, link-local, multicast, reserved, metadata endpoints and mapped forms),
and pin a checked address for that connection with original-host TLS/SNI
verification. Revalidate every reconnect/address; never resolve again unchecked.
No redirect is followed even to the same origin. TLS certificate failures deny.
Local stubs require a separate test-only transport, never a production bypass.

Bounded safe GET evidence/collateral retries may occur before inference within
`safe_fetch_attempts` and the original deadline. No automatic inference retries,
including after 401/429/5xx or an ambiguous partial write. Zero requests sent
before admission; dispatch rechecks handle/policy expiry. Teeport provides no
inference idempotency or cross-request deduplication. A stock OpenCode retry or
continuation is a new potentially billable operation requiring fresh admission.
Its automatic reexecution and duplicate-cost risk is accepted, not a requirement
to patch the client: see [integration qualification](opencode.md#qualification)
and [decision 0006](decisions/0006-limited-assurance-operating-contract.md).

Disconnect/cancellation closes associated upstream bodies/connections, cancels
verification waits, drops reply keys/buffers and releases permits. Queued
disconnects must not dispatch. On SIGTERM stop accepting, mark unready, cancel
queued and active requests, and exit within `shutdown_ms`; do not drain by
starting new inference. Closing local/upstream transport cannot guarantee
remote cancellation or cessation of billing.
