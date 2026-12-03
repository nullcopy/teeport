# teeport-codec

Strict `teeport.transcript/1` serial transcript and output grammar. The fixed
system plaintext is `fixtures/system.txt`, including its final LF.

`ValidatedRequest::parse` performs field, number-domain, history, schema dialect
and conservative work preflight without engine compilation. Raw structured
members retain original schema number tokens for compilation. Every current
tool must compile through `SchemaWorker` before `ProtectedTranscript` exists.
Historical tools need not remain in the current allowlist.
Tool-free requests can use `prepare_without_tools`, which rejects every request
with a current tool rather than bypassing schema compilation.

Successful parsing generates an opaque request-object binding. It survives
transcript preparation and actual completion validation without serialization,
formatting or exposure in the wire transcript. Provider DTOs and local response
encoding retain it so policy can reject request/response substitution. It is
local object identity, not authenticated legacy request/response evidence.

`ProtectedTranscript` owns its private choice, schemas, history IDs and limits.
Its two plaintext accessors are for separate encrypted system/user envelopes;
public controls and local encoding options are separate. Model resolution,
qualified route controls, tokenizer/context admission, credentials and dispatch
are the caller's responsibilities. Ciphertext byte growth is not a token bound.

Only a complete `teeport_wire::DecryptedGeneration` enters `validate`. The codec
does not authenticate legacy response origin, bind arbitrary generations to
requests, or authorize release. The runtime must pair the generation with its
originating request/reply key, recheck the admission lease, and bound the local
JSON/SSE encoding before writing. Local completion IDs/time are generated here;
upstream accounting remains explicitly untrusted.

Body parsing has a 2 MiB versioned ceiling, additionally lowered by configured
`body_bytes`. Nesting is checked before raw-member decoding. String concatenation,
normalized messages, tool definitions, arguments and transcript output use finite
bounds. JCS buffers bounded object members internally; escaping can expand input
strings sixfold. Parsed trees, raw-member copies and canonicalizer temporaries
require runtime memory headroom in addition to serialized-buffer reservations.
No truncation, repair, execution, network I/O or inference retry is performed.
Owned transcript, decrypted channels and validated result strings use supported
zeroization; parser/allocator copies and the operating system preclude absolute
erasure guarantees.

## Offline tests

```sh
cargo test --offline -p teeport-codec
```

Unit semantic tests use a private `cfg(test)`-only in-process schema compiler.
They are not evidence for engine resource containment. The integration tests
exercise the actual supervised worker and actual complete wire decryption:

```sh
TEEPORT_TEST_SCHEMA_LAUNCHER="$immutable_launcher" \
TEEPORT_TEST_SCHEMA_WORKER="$immutable_worker" \
cargo test --offline -p teeport-codec --test isolated -- --ignored --test-threads=1
```

These require reviewed root-owned read-only Nix artifacts and supported Linux
sandbox namespaces. A missing prerequisite is a blocked integration run, never
a permissive worker substitute. No live service, credentials or inference is
used.
