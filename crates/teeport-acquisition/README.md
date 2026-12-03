# Bounded acquisition

Evidence operations fetch **untrusted bytes**, not authenticated claims or
admitted routes. `Transport::infer` separately requires and consumes the real
policy handle and retains its fixed execution lease. No live route or NVIDIA
verifier qualification follows from its tests.

Inference uses the same bounded pinned-address TLS/HTTP mechanism, without the
evidence GET attempt allowance or retries. Its first actual HTTP plaintext write
consumes/rechecks admission after TLS establishment; subsequent writes and
flushes recheck the lease. The public operation accepts only a policy route,
request-owned credential context and inseparable encrypted provider pair, not a
generic URL, request body or authorization boolean. Full buffered response
parsing still precedes decryption/codec validation and policy-gated local release.

`start_for_admission` consumes a policy-generated fresh acquisition. Its
credential context cannot export that acquisition for rebinding. `Context::admit`
passes actual CPU/replay objects back to policy once, retaining immutable
credential/challenge identity for dispatch.

## Integration API

- Authenticate immutable administrator policy/root bytes before using
  `Origin::<Venice | Collateral | Nvidia>::from_admin`. Origins must be HTTPS DNS
  names on port 443. A 2048-byte input limit and HTTPS scheme check precede URL
  parsing. Explicit DER roots are the only TLS trust input.
- Construct role-specific endpoints with exact administrator paths.
  `CollateralEndpoint` supports one bounded path segment.
  `CollateralQueryEndpoint` supports an exact path, up to eight fixed query
  pairs and optionally one named bounded substitution. Neither accepts an
  evidence-selected origin, URL, query key or role.
- Construct `Transport::new(foundation_limits)` during startup. The process-wide
  fetch semaphore and its configured concurrency are immutable; different
  concurrency configurations in one process reject.
- `start()` or `start_with_credential(Credential)` creates a fresh OS-random
  32-byte challenge and independent random context identity. The credential is
  owned by that context and cannot be changed by another fetch.
- `venice(context, endpoint, model)` sends the context nonce and bounded model
  as the fixed `model`/`nonce` query fields, with that context's credential if
  present. `collateral`, `collateral_query` and `nvidia_keys` cannot receive it.
- `nras(context, NrasEndpoint, bounded_json)` performs one explicit JSON POST.
  The caller owns JSON/evidence semantic validation. This operation has no
  automatic retry or idempotency claim.
- `Acquired` contains untrusted bytes, nonce and context identity. The caller
  must bind these to its route/model/policy/credential scope, independently
  verify every required claim, and perform admission elsewhere.
- `Context::cancel()` cancels permit waits, connection/handshake, response
  headers and streaming bodies. Dropping the acquisition future also drops its
  connection; there is no spawned HTTP connection driver or connection pool.

Public constructors are a trusted configuration boundary, not an API for
caller-controlled endpoint configuration. Evidence URL validation only compares
against an already chosen collateral endpoint and bounded substitution. It
never enrolls a destination or a trust anchor. Evidence URL inputs have a
4096-byte limit and HTTPS scheme check; they are never parsed for origins.
The unmodified URL dependency is pinned to **2.5.9**.

## HTTP and TLS bounds

Reqwest **0.12.24** constructs requests with manual-root features only, proxies
disabled, redirects disabled, no default credentials/cookies, retry disabled and
decompression disabled. Its request executor is not used: the public builder
does not expose HTTP/1 parser header/buffer caps. Requests instead use unmodified
Hyper **1.7.0** HTTP/1 directly over Tokio-Rustls **0.26.4** and Rustls
**0.23.46**, with explicit parser limits and pre-parser IO limits. No validation
bypass, custom certificate verifier, TLS key logging, HTTP/2, proxy, cookie,
redirect, decompressor or retry middleware exists on this path.

- DNS, TCP and TLS share the lesser of 5 seconds, `connect_ms`, and the remaining
  acquisition deadline. Each fetch has at most 20 seconds; a context has at most
  `verification_ms` (30 seconds maximum), including permit waits.
- Each resolution is checked in full (at most 16 addresses); any non-public or
  IPv4-mapped/special address denies. Only a selected numeric address is connected,
  retaining the original host for certificate verification/SNI. There is no
  unchecked resolver in the connection path, reconnect or address fallback.
- Only HTTP 200 is accepted. Informational responses and every redirect deny.
  Header bytes, status line and header count are checked incrementally before
  delivery to Hyper; Hyper additionally has explicit parser caps. The complete
  bounded raw header block is held and parsed with unmodified `httparse` before
  any bytes reach Hyper. Exactly one canonical decimal Content-Length or one
  case-insensitive `Transfer-Encoding: chunked` is required. Duplicate/list
  lengths, duplicate/list/unsupported transfer codings, CL+TE, non-CRLF headers
  and EOF-delimited responses reject before Hyper can normalize fields.
- Content types match the endpoint's closed `Media` selection. JSON optionally
  permits `charset=utf-8`. Duplicate content types, non-identity content encoding,
  declared trailers and actual trailers deny.
- The response entity cap is conservatively the lower of `evidence_bytes` and
  `collateral_bytes`, at most 8 MiB. The raw plaintext HTTP cap includes chunk
  framing/extensions and is entity cap + header allowance. There is no decoding,
  so compression cannot evade either bound.
- A context atomically reserves aggregate raw HTTP wire bytes **before** reads.
  Headers/framing and NRAS request bodies are charged too, making the 16-MiB
  acquisition allowance stricter than a payload-only accounting scheme.
  Encrypted socket input has an additional per-connection cap of entity cap +
  header allowance + 256 KiB for TLS overhead. Rustls retains its unmodified
  handshake/record limits.
- At most 16 attempts per context and four concurrent process-wide fetches are
  supported; local reductions apply. GET retries are intentionally unsupported
  (one attempt is within `safe_fetch_attempts`). POST always has one send.
- Library errors are discarded and mapped to content-free enum errors. Some IO
  resource violations surface as `verifier_unavailable`, not a detailed parser
  diagnosis. No error includes URLs, headers, response bodies or credentials.

## Offline tests and remaining boundaries

Unit tests create a private synthetic CA and controlled localhost HTTPS server.
Only a `cfg(test)` factory can substitute the numeric destination. It does not
disable hostname or certificate verification. Tests exercise the actual TLS,
request, parser and streaming body path, including wrong roots/hostnames,
redirects, origin/path/userinfo/downgrade rejection, byte/count limits, chunking,
compression, deadlines, cancellation, proxy environment isolation, concurrent
credential/nonce isolation, aggregate accounting and ambiguous POST failure.
Test POSTs go only to that controlled fixture.

The trusted OS resolver runs in explicitly reserved blocking tasks. A separate
process-wide allowance admits at most four queued/executing resolver closures.
The closure owns its reservation until libc/NSS returns, even if its acquisition
times out or is cancelled. Exhaustion rejects immediately; new contexts cannot
replenish this allowance. Cancellation discards results and prevents subsequent
connections, but does not interrupt an already executing libc/NSS call. The
deployment must qualify resolver behavior independently; no claim of aborting
libc resolver work is made.

TLS roots/endpoint configuration must be authenticated by the parent; this crate
does not read files or validate deployment policy provenance. It has no evidence
cache, policy evaluator, GPU signature verifier, or HTTP URL exception. A helper
with a separate HTTP stack is **not** made safe by this broker's existence:
helpers must remain networkless and receive parent-acquired bounded artifacts.

The parent owns workspace/lock integration and resolved-graph advisory review.
Tokio is pinned to **1.53.3**; the Rust 1.88 isolated build requires the parent's
updated **libc 0.2.191** workspace pin. Resolved-graph advisory qualification is a
separate release gate, not implied by successful fixture tests.
