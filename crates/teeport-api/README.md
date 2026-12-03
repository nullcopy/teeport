# Local API contract component

This crate prepares the offline HTTP boundary and local response bytes. It is not
a server, a deployment, or evidence of an admitted production route.

## Integration obligations

- Incrementally bound original HTTP head/body reception and deadlines. Own
  sensitive receive buffers in zeroizing, non-formatting containers. Call
  `validate_head` on the complete **original** head before an HTTP engine performs
  normalization. A parsed header map cannot prove absence of duplicate framing.
- Supply the actual accepted socket's listener and peer addresses. Validate all
  bind configuration before opening any socket; IPv6 requires `IPV6_V6ONLY`.
- Accept only the audited Content-Length framing. Transfer-Encoding, trailers,
  upgrades, forwarding overrides, queries and percent-encoded targets are
  rejected. The body must contain exactly the audited length; GET has no body.
  Close on framing discrepancies. Audit each pipelined request independently,
  or disable pipelining. Never reuse a successful audit for different bytes.
- `AuditedHead::parse_chat` consumes a bounded private body and delegates nested
  validation to the codec's single `ValidatedRequest` parser. Select the local
  representation from that request's options. Incompatible selected Accept is
  checked after JSON parsing; neither mode may enter admission before this check.
- Protected endpoints require one syntax-valid bearer credential. It remains
  request-scoped. The explicit Venice handoff is for a trusted fixed-origin
  network client only, never a shared default header, auxiliary verifier,
  redirect, log, cookie jar or credential database.
- Populate `ModelAliases` only from administrator-selected policy-eligible
  routes. The default list is empty. `require` rejects unknown/ineligible aliases
  with 404; a configured eligible route denied by fresh admission uses 503
  `admission_denied`. Listing never probes an account or establishes admission.
- Route/method failures precede authentication. For a 405 response, pass the
  exact endpoint (obtainable with `Endpoint::for_path`) to prepare fixed `Allow`.
  Health/readiness have no upstream/admission dependency.
- Feed only an actual `ValidatedCompletion` into `encode_completion`, using the
  codec's local stream/usage options. The entire serialized JSON or SSE replay
  is finite and prepared before a `PreparedResponse` exists. Size/serialization
  failures have no headers or partial body to send.
- Keep request permits and the fixed admission lease until replay ends. Recheck
  clock, policy floor, revocation and lease at actual release. Bound release
  time and writes; close the connection on cancellation or write failure. Never
  append a second completion/error, retry inference, or treat a prepared response
  as a release capability.

Only `stop` and `tool_calls` can be encoded. Reasoning precedes content/calls in
SSE, exactly one initial role delta is emitted, and a serial call's ID/name are
each emitted once. Argument fragments join to the codec's canonical string.
Usage is optional untrusted provider accounting; absent usage remains null.
Each response has a fresh local random request ID and fixed security headers.
No input IDs, upstream errors, challenges or Retry-After values are accepted by
the response builder. Private credential, request-body and response-body wrappers
have no formatting implementations and zeroize their owned byte buffers.
Allocator/runtime copies are not an absolute erasure guarantee.
Completion responses privately retain the actual codec request-object binding.
Health, model and error responses do not have one. The policy lease checks that
binding before content release; response serialization is not authorization.

## Offline verification and remaining gates

Unit tests cover raw framing/Host/Origin/auth/media/Accept rejection, codec body
handoff, fixed errors, finite serialization writes, and an independent fragment
consumer comparing private serializer fixtures with JSON. These fixtures test
serialization, not construction of validated completions.

The ignored `tests/isolated.rs` suite uses actual wire encryption, fragmented
wire parsing/decryption, the production `SchemaWorker`, and private codec
validation context to create real completions. Run it with reviewed immutable
launcher/worker artifacts supplied through `TEEPORT_TEST_SCHEMA_LAUNCHER` and
`TEEPORT_TEST_SCHEMA_WORKER` in the qualified Linux sandbox:

```sh
cargo test --locked -p teeport-api
cargo test --locked -p teeport-api --test isolated -- --ignored --test-threads=1
```

No test opens listeners, executes tools or performs inference. Actual HTTP
engine/route dispatch, admission, credential isolation under concurrency,
cancellation, lease release, real OpenCode, two-VM sandbox execution, independent
review and production-route qualification remain runtime/release gates.
