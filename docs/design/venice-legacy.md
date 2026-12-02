# Venice legacy protocol

Status: normative design only; not implemented, interoperability-tested, or
release-qualified. MUST/MUST NOT apply to the target implementation. This
profile is `venice-legacy`; the provider is Venice. Selecting another protocol
errors. No negotiation, TEE-only/plaintext fallback, or v2.1 implementation is
part of this profile.

## Security boundary and ownership

The Rust relay runs beside the OpenCode server, inside its trusted plaintext
boundary. Supported sensitive values are encrypted by the
[conversation codec](conversation-codec.md) before leaving that boundary.
Venice is trusted **not to actively tamper**. TLS still authenticates the fixed
Venice HTTPS endpoint, but terminates there.

Legacy AES-GCM detects corruption of an individual sealed field under its
derived key. It does not authenticate the sender: anyone knowing a recipient's
public key can construct a new valid field. The reply public key header is not
bound to the encrypted request; request model, roles, order, public settings,
and reply sequence/termination are not authenticated by this construction.
An active intermediary can replace the reply key, inject requests or replies,
replay fields, reorder/drop chunks, or forge a terminal marker. Independent
attestation of the server key does **not** repair those properties. There is no
legacy forward-secrecy claim for recorded requests after server-key compromise.

Keep four independent operations:

1. Provider acquisition parses untrusted catalog/attestation HTTP responses.
2. The evidence verifier authenticates quotes, bindings, collateral and scoped
   CPU/GPU claims. It never approves workloads.
3. Admission policy approves a precise route/key under an approved policy.
4. Protocol sealing/opening and the conversation codec implement separate wire
   and semantic parsers. Neither can create admission.

`ProtocolAdapter::infer` semantically requires `(AdmittedRoute,
ProtectedTranscript, RequestCredential, Cancellation)`. The non-publicly
constructible handle binds exact canonical server key bytes, route/model,
protocol, policy fingerprint, evidence identity, expiry and credential scope.
Only policy constructs it from independently verified evidence. Recheck all
bindings and deadline immediately before dispatch; reconfiguration/rotation
invalidates the handle. Never silently use a newly fetched key. An expired
handle cannot authorize a queued send. Record a bounded generation deadline;
policy must state whether its admission validity also bounds completion time.
Absent that explicit rule, require validity through output release.

The adapter returns buffered decrypted channels and public metadata to the
codec, not client-visible strings. Only `ValidatedCompletion` enters local
JSON/SSE encoding. Diagnostics do not obtain an inference-capable handle.

## Evidence acquisition, not evidence trust

Use the active request's Venice credential; never read stored credentials or
put a caller key into global HTTP defaults. The following are the only Venice
API operations in this profile:

| Method/path under `https://api.venice.ai/api/v1` | Purpose |
| --- | --- |
| `GET /models` | Bounded candidate discovery, never admission |
| `GET /tee/attestation?model=<encoded-id>&nonce=<challenge>` | Request exact candidate encryption key and evidence |
| `POST /chat/completions` | One admitted encrypted generation |

The origin and paths are trusted configuration, not caller-supplied URLs.
Encode model as a query value, not a path. Reject redirects (including
same-origin redirects), non-HTTPS origins, userinfo and unexpected ports.
No automatic origin probing. Collateral/verifier fetching belongs to the
verifier's constrained clients and never receives Venice Authorization.
`/tee/signature` is not an MVP inference-authentication shortcut; a signed
object without reproducible binding to this request and response cannot confer
such authentication.

Generate a fresh CSPRNG 32-byte challenge per evidence acquisition; send its
64 lowercase hex characters without `0x`. Require HTTP 200, bounded JSON
without duplicate keys, exact requested model and exact challenge echo.
Echo agreement is necessary parsing consistency, not cryptographic freshness.
Accept `signing_key` or the documented compatibility alias
`signing_public_key`; if both exist their normalized keys MUST agree. Require
algorithm `ecdsa` in the selected profile, not an arbitrary algorithm in a
keyset. Reject absent/malformed keys and unsupported evidence formats.

Key normalization at this boundary alone accepts 128 hex characters (`x || y`)
or 130 beginning `04` (`04 || x || y`), case-insensitive, with no prefix,
whitespace or separators. Parse into a valid finite secp256k1 point, canonicalize
to 65 bytes and lowercase 130-character hex. A raw 64-byte key whose first byte
is `04` is still a raw key; choose by length. Reject compressed/hybrid points,
infinity, coordinates outside the field, and off-curve points. Header/sealing
code receives canonical bytes, not the original JSON string.

For the legacy address/nonce evidence format, the verifier must independently
establish the equivalent of:

```text
address = last_20_bytes(Keccak-256(uncompressed_key[1..65]))
REPORTDATA = address[20] || zero[12] || challenge[32]
```

This uses Ethereum Keccak-256, not SHA3-256. The verifier must authenticate the
quote and this entire 64-byte binding, reject debug and failed/unknown required
checks, and appraise workload/configuration under separate policy. Comparing
`signing_address`, `nonce`, `verified`, `server_verification`, or a claimed ACI
keyset digest in JSON is not that verification. The security design owns
supported quote formats and precise CPU/GPU relationships; absence of required
bindings blocks dispatch, not merely a warning. A key-format parse is not a
cryptographic evidence verifier.

Model IDs and `supportsE2EE`, `supportsTeeAttestation`,
`supportsFunctionCalling`, context and price fields are untrusted catalog
candidate information. They establish neither workload approval nor encrypted
tool/reasoning behavior. Locally approved routes require specific qualification;
the implementation must not infer protocol from an `e2ee-` name.

## Exact cryptographic field format

Use pinned, unmodified implementations of established primitives, selected in
the dependency design. Do not implement curve arithmetic, HKDF or GCM locally.
The legacy header label `ecdsa` selects **ECDH** encryption, not an ECDSA
signature scheme.

For recipient public point `Q`, plaintext UTF-8 bytes `P`:

```text
e := fresh uniform scalar in [1, secp256k1_order - 1]
E := e * G                         # uncompressed SEC1, 65 bytes
Z := I2OSP(x(e * Q), 32)           # big endian, preserve leading zeroes
PRK := HKDF-Extract-SHA256(32 zero bytes, Z)
K := HKDF-Expand-SHA256(PRK, ASCII("ecdsa_encryption"), 32)
N := fresh CSPRNG 12 bytes
(C,T) := AES-256-GCM-Encrypt(K, N, P, AAD=empty, tag_length=16)
wire := lowercase_hex(E || N || C || T)
```

HKDF's absent salt is the RFC 5869 zero salt, not a random salt or the empty
info string. No AAD, length prefix, version prefix, base64, JSON envelope,
signature, padding, compression, or `0x` occurs inside the field.

| Byte offset | Length | Meaning |
| --- | --- | --- |
| 0 | 65 | `04 || x[32] || y[32]`, ephemeral sender point |
| 65 | 12 | GCM nonce |
| 77 | `len(P)` | Ciphertext |
| `77 + len(P)` | 16 | GCM tag |

Total sealed length is `93 + len(P)` bytes, `186 + 2*len(P)` hex characters.
Empty plaintext is cryptographically representable; the conversation grammar
still requires a nonempty complete output wrapper.

Opening reverses exactly these operations, deriving `Z` from recipient private
scalar and the **embedded** sender point. Before allocation/crypto, require
an even hex length between 186 and the configured field bound, ASCII hex only,
no prefix/separators, and a valid 65-byte uncompressed secp256k1 point.
Uppercase hex is accepted on inbound fields and canonicalized; outbound is
lowercase. Require tag verification before exposing any plaintext and strict
UTF-8 after decryption (no replacement characters). An invalid tag, wrong key,
bad point or decoding failure terminates the whole generation.

Response ephemeral points are not the attested model key and MUST NOT be
required to equal it. They are fresh sender keys in the same envelope format.
Conversely, accepting any valid embedded response point is **not** proof the
attested server generated it. Request sealing must use exactly the admitted
recipient key; never pick a response point, catalog key or unrelated ACI key
as that recipient.

### Randomness and lifetime

Use a fresh request-local reply scalar `r` and public key `R=rG` for every
upstream generation, including every successive tool round. Each encrypted
request field gets an independent fresh `e` and `N`, distinct from `r` and
the attestation challenge. Never cache client private keys or reuse a
request's ciphertext on a retry. CSPRNG failure is fatal before dispatch.
For the codec's two upstream messages, seal each independently.

The server chooses its own response ephemeral keys/nonces. Track bounded
`(E,N)` pairs across all response content and reasoning fields in this
generation; reject repeats, including identical ciphertext replay. This is
local anomaly detection, not proof of replay protection or uniqueness across
requests. Do not require distinct `E` alone; the format does not require that
restriction.

Erase `e`, `Z`, `PRK`, `K` as soon as usable work finishes, and `r` after the
generation is validated/failed/cancelled. Secret buffers must resist Debug,
Display, serialization, telemetry and crash capture. Use supported zeroization,
disable core dumps in deployment, and document that allocators, library copies,
registers and the OS prevent an absolute erasure guarantee.

## Inference HTTP contract and public-field whitelist

Send one `POST /chat/completions`, `Content-Type: application/json`,
`Accept: text/event-stream`, and request-scoped `Authorization: Bearer ...`.
Only these extra E2EE headers are sent:

```text
X-Venice-TEE-Client-Pub-Key: <R, canonical 130-character hex>
X-Venice-TEE-Model-Pub-Key: <exact admitted Q, canonical 130-character hex>
X-Venice-TEE-Signing-Algo: ecdsa
```

Do not send v2/v2.1 nonce, timestamp, request-key or version headers. The
attestation challenge is not an inference nonce header.

Construct the body afresh from typed values, never by editing/forwarding raw
caller JSON. Its exact allowed keys are:

| Key | Value/disposition |
| --- | --- |
| `model` | Exact approved Venice model, deliberately public |
| `messages` | Exactly encrypted system codec instruction and encrypted user transcript; only `role` and hex `content` |
| `stream` | Always `true`, even when local caller requests JSON |
| `max_tokens` | Validated finite output budget, public |
| `temperature`, `top_p` | Optional validated supported scalar settings, public |
| `venice_parameters` | Fixed object below; caller cannot override |

```json
{"include_venice_system_prompt":false,"enable_web_search":"off","enable_e2ee":true}
```

These fixed Venice controls must be schema/route-qualified against the pinned
public API contract before implementation acceptance; rejection by a route is
an incompatibility, not permission to omit protection or retry plaintext.
All accepted content-bearing controls (including tool choice) go inside the
encrypted transcript. No native `tools`, `tool_choice`, `parallel_tool_calls`,
assistant/tool messages, names, IDs, reasoning, schemas, stops, helpers or
arbitrary extension parameters appear outside ciphertext. Public metadata
discloses model, approximate encrypted sizes, two outer roles, sampling/output
settings, timing, counts and billing identity; it does not promise traffic
analysis resistance. No automatic inference retry after a possibly sent body.

## Legacy SSE: event ciphertext, not transport ciphertext

The official guide encrypts each nonempty `choices[0].delta.content` value as
one independent envelope; decrypt that value, then append plaintext in event
order. Do **not** concatenate hex from different JSON events into one envelope.
TCP, TLS and HTTP chunk boundaries have no relation to SSE events or envelope
boundaries. A sealed field split across network reads is retained by the SSE
parser until its enclosing JSON event is complete. A field split into multiple
JSON delta strings is not this profile and fails; it is not guessed/reassembled.

Pinned gateway source additionally encrypts `delta.reasoning` and
`delta.reasoning_content` separately and leaves `[DONE]` unencrypted. That is a
source compatibility finding, **not evidence that the deployed Venice wrapper
does the same**. Qualification must establish each approved route's actual
fields. Any route emitting plaintext reasoning is ineligible: do not forward
or silently discard plaintext as a successful encrypted completion.

### Bounded parser state machine

1. Require HTTP 200 and media type `text/event-stream` (optional charset UTF-8).
   JSON/HTML/error bodies, including HTTP 200 JSON, are not alternative success
   formats. For non-200, classify by status, consume at most the error-body
   bound or close, and never parse body text into local errors/logs.
2. Decode the SSE byte stream with strict incremental UTF-8. Accept LF or CRLF
   line endings; reject bare CR, BOM, NUL, invalid UTF-8. Retain partial UTF-8,
   line and event state across every read. A blank line dispatches the event.
   Join multiple `data:` values with LF according to SSE; allow the optional
   single space after the colon. Ignore bounded comment lines. Reject `event`,
   `id`, `retry`, unknown SSE fields and non-JSON data other than exact `[DONE]`.
3. Parse each JSON object with duplicate-key rejection, nesting/size limits and
   an explicit schema. Require stable bounded `id`, `model`, `created` when
   present after first appearance; `model` must match the approved wire model.
   Permit `object:"chat.completion.chunk"`, bounded `system_fingerprint`,
   usage and the explicitly listed Venice public extras below. Do not trust
   these as authenticated claims.
4. Exactly one choice, `index:0`, is allowed on choice-bearing events. Permit
   an initial `delta.role:"assistant"` once and empty deltas. Recognize only
   `content`, `reasoning`, `reasoning_content` as nullable string channels.
   Missing/null/empty strings mean no bytes; every nonempty string MUST be a
   complete valid envelope. Decrypt and append each channel independently.
   Reject native `tool_calls`, `function_call`, refusal, audio, annotations,
   logprobs and unknown content/choice fields. Never heuristic-parse ciphertext
   as plaintext or skip a malformed event.
5. `finish_reason` is null until exactly one terminal choice. Accept only
   `stop` as a successful complete codec result. `length`, `content_filter`,
   `tool_calls`, `error`, unknown values, missing terminal choice or a second
   terminal choice fail. A `length` result cannot become a complete tool call
   even if its JSON happens to close. A terminal event may carry last encrypted
   bytes; no content/role/choice events may follow it.
6. Permit at most one separate usage-only event (`choices:[]`) after the
   terminal choice, or usage on the terminal event, not both. Usage is bounded
   nonnegative integer accounting metadata, not a verified token count.
7. Require exactly one exact data payload `[DONE]` after the terminal choice,
   followed by clean HTTP body completion within deadline. Permit only bounded
   comments/blank lines after it. Additional events, partial trailing records,
   HTTP framing errors, EOF without either terminal condition, timeouts or
   cancellation fail the entire generation. Do not stop reading at early DONE.
8. Only after transport completion, all envelopes, and
   [codec framing/schema validation](conversation-codec.md) pass, construct
   `ValidatedCompletion`. Release no assistant/reasoning/tool bytes earlier.

Allowed top-level public extras are `cost` (finite nonnegative number, discarded)
and `venice_parameters` (discarded after validation). Its allowed members are
`enable_e2ee:true`, `enable_web_search:"off"`,
`include_venice_system_prompt:false`, and booleans
`enable_web_citations:false`, `enable_web_scraping:false`,
`include_search_results_in_stream:false`,
`return_search_results_as_documents:false`; `web_search_citations` may only be
an empty array. `strip_thinking_response` and `disable_thinking` may be
booleans but are not proof that reasoning is protected. All members are
optional; a contradictory reported control fails. `character_slug` and
unknown nested members fail, not arbitrary object forwarding.
Recognized `usage` fields are
`prompt_tokens`, `completion_tokens`, `total_tokens` and optional
`prompt_tokens_details.cached_tokens`,
`completion_tokens_details.reasoning_tokens`; unknown fields fail until
explicitly reviewed. Upstream `error` at any level is failure; never surface
its text. Additional qualified public fields require a versioned parser change.

This stricter parser intentionally rejects some otherwise OpenAI-like streams.
Complete JSON, a GCM tag, `finish_reason:stop`, `[DONE]`, clean EOF and local
buffering collectively establish **syntactic/transport completeness only**.
They do not establish cryptographic response origin, stream order or finality.

### Resource and failure rules

Baseline finite ceilings (trusted configuration may lower them):
16 MiB total upstream body, 2 MiB SSE event, 2 MiB line, 16,384 JSON events,
1 MiB total decrypted channels, JSON depth 64, 30-second header/idle timeouts
and 300-second total generation deadline. Bound compressed and decompressed
sizes separately; initially request identity encoding and reject compressed
responses. Count ignored comments toward byte/event/time bounds. Check
overflow before hex-length arithmetic/allocation. Codec/context limits may
reject much earlier. Concurrency/queue limits belong to the runtime design.
HTTP headers are limited to 32 KiB; catalog and attestation JSON each to
4 MiB, parsing depth 64. Public model/ID/fingerprint strings are at most
256 UTF-8 bytes; timestamps/counters must be nonnegative safe integers.
The sealed-field limit is the enclosing 2 MiB event limit, checked before
decoding, and never expands into an unbounded allocation. Evidence whose
legitimate size exceeds these limits needs an explicit reviewed configuration,
not an implicit bypass.

Cancel closes upstream work and destroys keys/buffers; it does not prove remote
cancellation or absence of billing. Do not replay inference on interruption.
Finite internal error categories are `admission_denied`, `admission_expired`,
`upstream_auth`, `upstream_rate_limit`, `upstream_unavailable`,
`upstream_protocol`, `upstream_incomplete`, `ciphertext_invalid`,
`completion_invalid`, `limit_exceeded`, `cancelled`. The API design maps them
to local status/error codes without inserting raw upstream messages, URLs,
headers, ciphertext, credentials or decrypted snippets. Crypto failure details
are not a caller-visible oracle. Log only local opaque correlation IDs,
sanitized category, duration and aggregate counters. Never log error bodies.

## Independent verification plan

No vectors/tests described here have run. Acceptance requires all of:

* Two independently constructed implementations, e.g. Rust production primitives
  versus Python `cryptography`/OpenSSL plus independent secp256k1 point handling,
  without calling production sealing/opening helpers to produce expected bytes.
  Pin the reference toolchain/dependencies; synthetic fixed private scalars and
  nonces are test-only injection points, never production RNG options.
* Publish byte-exact fixtures containing recipient scalar/public point,
  sender scalar/public point, ECDH x-coordinate, HKDF PRK/OKM, nonce, UTF-8
  plaintext, ciphertext, tag and final hex. At least: empty, ASCII, multibyte
  Unicode, escaped transcript JSON, and an ECDH coordinate with leading zero.
  Produce one request to a fixed server recipient and one response to an
  independently fixed reply recipient. Verify both directions cross-language
  and compare against the official documented construction; a same-library
  roundtrip alone is insufficient.
* Test raw-64 versus SEC1-65 normalization, uppercase inbound, leading-zero
  coordinates, odd/nonhex/prefixed strings, short/overlimit payloads,
  compressed/off-curve/infinity/out-of-field points, wrong recipient, every
  envelope component mutated, wrong info/salt/AAD/tag lengths, invalid UTF-8,
  duplicate `(E,N)`, and RNG failure.
* Independent byte-level SSE fixture generator: split every fixture at every
  byte including UTF-8, CRLF, JSON escapes and hex; randomized fragmentation;
  malformed/duplicate JSON, multiline SSE, long comments, nested unknown fields,
  empty/usage/role events, encrypted reasoning, plaintext hex-looking answers,
  early/repeated/missing DONE, missing/duplicate finish, post-terminal content,
  content plus `length`, truncated tag, HTTP short body, stalled EOF,
  cancellation, compression and bounded-allocation checks.
* Stub verifier/policy fixtures prove zero inference requests on every denial
  and exact admitted-key/header/sealing agreement on success. Race key/policy
  rotation, expiry while queued, credential switching and cancellation.
* Separate explicitly authorized/budgeted live qualification uses only synthetic
  transcripts, current catalog candidates and independently admitted routes.
  Record exact API/source snapshot, observed channel/terminal behavior, limits,
  costs and sanitized outcomes. Never promote source inspection or the stored
  v2.1 experiment to deployed legacy interoperability evidence.

## Sources and evidence boundaries

Public sources read for this design:

1. [Venice TEE/E2EE guide](https://docs.venice.ai/guides/features/tee-e2ee-models),
   retrieved during design on the environment's 2026-12-01 date. Immutable
   source snapshot:
   [`veniceai/api-docs@78821a7168a00d87089939f8530edb8ea76379fc/guides/features/tee-e2ee-models.mdx`](https://github.com/veniceai/api-docs/blob/78821a7168a00d87089939f8530edb8ea76379fc/guides/features/tee-e2ee-models.mdx).
   Establishes documented legacy algorithms, layouts, headers, endpoints and
   delta encryption. Its permissive sample's plaintext fallback, swallowed
   exceptions, read-boundary splitting and provider boolean trust are NOT
   Teeport behavior.
   The same snapshot's
   [`swagger.yaml`](https://github.com/veniceai/api-docs/blob/78821a7168a00d87089939f8530edb8ea76379fc/swagger.yaml)
   supplies the `enable_e2ee`, `enable_web_search`,
   `include_venice_system_prompt` controls and response metadata schema.
2. [Official repository issue #715](https://github.com/veniceai/api-docs/issues/715),
   open when read; especially contributor
   [comment 6375982475](https://github.com/veniceai/api-docs/issues/715#issuecomment-6375982475)
   (2026-10-23), saying E2EE native tool calling is unsupported. Four comments
   through 2026-11-30 contain no established native encrypted-tool contract.
3. [`Dstack-TEE/private-ai-gateway@65ee9f24bda3f9ea2b525f3d5081cc780e848d6f`](https://github.com/Dstack-TEE/private-ai-gateway/tree/65ee9f24bda3f9ea2b525f3d5081cc780e848d6f):
   `src/aci/e2ee.rs` (`LEGACY_ECDSA_HKDF_INFO`,
   `decrypt_legacy_ecdsa_with_secret_key`, `encrypt_legacy_for_public_key`);
   `src/aggregator/service/e2ee.rs` (legacy admission to wire handling);
   `src/aggregator/service/e2ee_crypto.rs` (`encrypt_e2ee_record`,
   `encrypt_e2ee_stream_value`, `encrypt_response_plaintext`);
   `src/aggregator/service/wire.rs` (`LegacyV1`).
   Only explicitly legacy branches corroborate this design. v2/v2.1 KDF,
   AAD, request secret and MAC helpers are not reused as legacy.
4. `/tmp/opencode/venice-v21-feasibility/{README.md,REPORT.md,upstream/}`:
   historical local source/experiment record with the above source pin, not a
   new live test or production verdict. It documents legacy address/nonce
   versus canonical ACI binding and v2.1 incompatibility. The user's chosen
   legacy/passive trust scope controls this design, not the prototype's
   recommendation about active-adversary production work.
5. [`jooray/venice-e2ee-proxy@c0253b19acf5f6efa841ba81e2728a697a0431c6/README.md`](https://github.com/jooray/venice-e2ee-proxy/blob/c0253b19acf5f6efa841ba81e2728a697a0431c6/README.md):
   third-party compatibility/limitations report, not authoritative deployment
   evidence. Repository declares GPL-3.0; no source or prompt is copied into
   Teeport. Its session caching, TEE-only path and best-effort parser are not
   adopted. Freshly observed legacy behavior still needs qualification.

Traceability: SCOPE-01–04; ATT-02, ATT-04–08 (interfaces, verifier/policy owns
proof); CONF-01–04; PROTO-01–06; API-03–04; CRED-01–03; QUAL-01–03;
DOC-01–02. Tool semantics and CONF-05 are specified in the codec.
