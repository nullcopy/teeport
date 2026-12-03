# Pure Venice legacy request pairing

This component prepares an encrypted wire DTO. It performs no network I/O,
credential handling, admission, evidence verification, tool execution or retries.
The recipient passed to `prepare` is **explicitly unauthenticated**. A canonical
curve key is not an admitted key. Preparation is not permission to send inference.

## Typed path

1. The caller resolves a local alias to trusted public wire-model configuration.
   Independently enforce approved policy/key/route identity, tokenizer/context
   budgets and qualified sampling/output caps. No catalog entry establishes
   eligibility. No token estimator or route qualification is inferred here.
2. Pass an actual codec `ProtectedTranscript`, a canonical recipient key, the
   configured wire model, validated finite foundation limits and the separately
   qualified reasoning channel to `prepare`. Use the same effective codec limits
   when constructing the protected transcript; its private schema/history
   validation bounds are retained, not reparsed or replaced here.
3. Borrow `PendingGeneration::request()` only for an explicitly admitted trusted
   transport handoff. The DTO has no dispatch method. It accepts no credential,
   URL, raw headers, tool options or arbitrary provider extension.
4. Before response parsing, the HTTP adapter enforces HTTP 200, exactly one
   `text/event-stream` content type (optional UTF-8 charset), identity encoding,
   valid bounded HTTP framing and deadlines. Disable automatic decompression,
   redirects, ambient proxies, credential defaults and automatic inference retry.
5. Start this pending pair's one `response_parser`, feed transport buffers under
   its fixed frame/body/event/line/record bounds, and call `finish` only after clean
   actual HTTP EOF. Incomplete or malformed streams return no completed object.
6. Consume `pending.complete(completed)` or use `complete_cancellable` to retain a
   request cancellation flag through schema evaluation. The completed wrapper records which
   pending pair supplied its parser; a foreign wrapper is rejected. Decryption
   uses only the pending private reply key, configured field/plaintext/envelope
   limits and reasoning channel. The original protected transcript supplies
   the current tool schemas, choice and historical ID context for validation.
   No replacement key, plaintext or validation context can enter this method.
7. Only the resulting actual `ValidatedCompletion` can proceed to local encoding.
   Runtime admission/policy-floor/revocation/clock/lease checks at release remain
   mandatory. Keep resource permits through buffered release. Cancellation
   drops the pending request; no retry or fallback is implemented here.

The serialized body has exactly `model`, two `messages`, `stream:true`,
`max_tokens`, optional `temperature`/`top_p`, and the fixed
`venice_parameters` object:

```json
{"include_venice_system_prompt":false,"enable_web_search":"off","enable_e2ee":true}
```

The outer messages are exactly encrypted codec system instruction and encrypted
JCS user transcript, each with only `role` and hex `content`. All content-bearing
history, schemas, choices and reasoning remain inside those two fields. Public
metadata includes model, roles, sizes, sampling and output budget. The request
uses a new reply key and separate fresh field envelopes for every preparation.

The request exposes only fixed POST `/chat/completions`, JSON/SSE media headers
and the three frozen legacy E2EE headers. The trusted HTTP adapter confines this
path to the reviewed Venice HTTPS origin and attaches the request-scoped bearer
credential there only. Model-key headers encode exactly the supplied recipient;
no v2 nonce, timestamp or version headers are synthesized.

Exact sealed-hex growth and serialized public JSON escaping are counted before
allocating either sealed field. A checked writer also bounds every final body
write. Owned body bytes use zeroization and have no formatting implementation.
The non-cloneable pending pair retains the private reply scalar and codec context;
its immutable DTO retains the codec's opaque request-object binding for the
policy send check. This binding is not an additional upstream header or claim of
authenticated legacy request/response binding.
Public key/header wrappers also have no formatting implementation. Allocator,
runtime, cryptographic-library and OS copies prevent absolute erasure guarantees.

## Offline verification and runtime gates

Unit tests use the private serialization/sealing seam and real pinned crypto and
wire parsing. They do not forge a `ProtectedTranscript`, an admitted route or a
validated completion. Tests cover exact two-field decryption, public whitelist,
fresh keys/envelopes, escaped body sizing, replay, wrong keys/tags, incomplete
transport, reasoning/channel separation, finite writes and transport/plaintext
bounds. These are glue tests, not independent cryptographic-vector qualification.
Whitelist assertions compare key sets; outer JSON member order is not a contract.

The two ignored public-path tests in `tests/isolated.rs` use the actual codec and
production `SchemaWorker`. They require reviewed immutable artifacts and the
qualified Linux helper sandbox. The VM harness can supply the same artifact
variables used by the codec/API suites:

```sh
cargo test --locked -p teeport-provider
cargo test --workspace --all-features --offline --locked
TEEPORT_TEST_SCHEMA_LAUNCHER=/nix/store/ARTIFACT/bin/teeport-helper-launcher \
TEEPORT_TEST_SCHEMA_WORKER=/nix/store/ARTIFACT/bin/teeport-schema-worker \
  cargo test --locked -p teeport-provider --test isolated -- --ignored --test-threads=1
```

The public-path suite decrypts the actual prepared system/transcript, checks
accepted-field canaries and exact header/key agreement, then runs request-paired
text/tool/reasoning completion and negative key/context/schema/channel/bound cases.
No test opens a listener, contacts a service or executes a tool.

Actual HTTP dispatch and metadata/framing checks, credential confinement,
admission/key consistency at send, cancellation/deadlines, release-lease checks,
independent review, two-VM execution and live route/control qualification remain
separate runtime/release gates. Legacy syntactic completeness and successful
decryption do not authenticate response origin, order or finality.
