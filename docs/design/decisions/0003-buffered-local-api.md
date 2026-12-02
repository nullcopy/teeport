# 0003: Buffer and validate before local release

Status: accepted design contract; implementation qualification pending.

## Decision

Both local JSON and SSE require a complete `ValidatedCompletion`. Teeport buffers
the full upstream generation under finite byte/time bounds, decrypts it, validates
protocol termination and conversation/tool semantics, and serializes a bounded
local result before emitting any response headers or model content.

Local SSE is replay, not incremental inference. It sends no speculative headers,
role deltas or comment keepalives while upstream work runs. Errors before replay
retain meaningful non-200 JSON status codes. A terminal finish reason and exactly
one `[DONE]` mark successful local replay; a broken replay is a transport failure,
not a second opportunity to announce success.

## Rationale and consequences

Partial tool output cannot be safely executed before framing, argument JSON and
schema checks complete. Exposing early text also defeats a uniform fail-closed
response-validation boundary. JSON and SSE therefore have identical admission
and content-validation semantics.

The cost is bounded memory proportional to complete generations and time to
first byte equal to full verification/inference/validation latency. OpenCode must
use finite header/total timeouts larger than Teeport's bound, and qualification
must examine its timeout retries. No speculative keepalive hides an upstream
stall. Limits reject, never truncate, an oversized generation.

Buffering does not authenticate legacy response origin, ordering or finality.
Legacy encryption assumes Venice does not actively tamper. Required independent
attestation still precedes inference; buffering is not an admission substitute.
Transport cancellation does not promise that remote generation or billing stops.

## Alternatives

- Streaming decrypted text/calls before validation violates PROTO-04 and can
  release malformed tool actions.
- Early SSE headers plus comment keepalives retain the no-content boundary but
  lose HTTP error status after commitment; the MVP chooses delayed headers.
- JSON-only operation avoids replay complexity but does not satisfy the supported
  OpenCode streaming integration.

## Verification and traceability

Maps API-01, API-03–04, PROTO-03–04, TOOL-02, CONF-03 and OC-04 to
[local-api](../local-api.md#completion-and-buffered-sse) and
[OpenCode qualification](../opencode.md#qualification).
Tests must show no successful completion headers or model content released before
complete validation; fixed non-200 errors remain permitted. Check failures at every
fragment boundary, bounded allocation/deadlines, JSON/SSE result equivalence,
no success on truncated transport, cancellation cleanup and real client timeout
behavior. A separate reviewer grades evidence for the exact candidate revision.
