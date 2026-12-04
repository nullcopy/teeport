# Architecture

This document specifies the architecture contract.
[Requirements](requirements.md) define mandatory behavior;
[qualification](../qualification/phase2.md) records implementation evidence.
The daemon/CLI, isolated CPU/boot worker and test-only encrypted socket backend
exist at the canonical service checkpoint. Scoped unit results and stock
compatibility VM passes do not approve production deployability, full verifier
containment, real-route admission or actual SDK-to-daemon encrypted integration.

## Trust boundary and data flow

```text
OpenCode server (trusted plaintext and credential store)
  -> loopback Chat Completions + request-scoped Venice credential
  -> Teeport client API and input validation
  -> conversation/tool normalization
  -> evidence acquisition -> independent verification -> admission policy
  -> admitted route/key handle -> legacy sealing -> Venice HTTPS API
  -> encrypted upstream generation -> bounded buffer -> decryption/validation
  -> validated conversation/tool result -> local JSON or buffered SSE
```

OpenCode, Teeport, and their local operating environment share the trusted
plaintext boundary. Venice is assumed not to actively tamper with legacy
traffic. Approved remote workloads, hardware roots, verifier implementations,
and the policy's stated serving boundary remain trusted components.
The explicit limited profile additionally trusts the operator for CPU–GPU
attachment/protected transport and actual complete routing, rather than claiming
those two properties are evidenced. Independent CPU/workload/GPU checks remain
mandatory; see [decision 0006](decisions/0006-limited-assurance-operating-contract.md).

## Component ownership

| Component | Owns | Must not own |
| --- | --- | --- |
| Client API | HTTP validation, credentials, limits, cancellation, local response encoding | Evidence trust decisions or provider-specific cryptography |
| Conversation codec | Typed transcript, content field disposition, tool schemas/framing, semantic validation | Network I/O, credential storage, or tool execution |
| Provider/protocol adapter | Fixed Venice contract, evidence acquisition, legacy wire sealing/opening, upstream parsing | Measurement approval or weakening verification |
| Evidence verifier | Cryptographic evidence authenticity and precisely scoped claims | Workload acceptability or a universal `verified` boolean |
| Admission policy | Required claims, workload allowlists, route/key acceptance, expiry | Parsing model-generated calls or implementing cryptographic primitives |
| Runtime | Configuration, bounded caches/queues, lifecycle, sanitized observability | Unscoped caller credentials or a persistent conversation database |

These are logical boundaries. The Rust workspace may use modules or small
crates where their dependency direction warrants it; crate count is not a
release criterion. The binary/package is `teeport`.

## Interface contract

The following names define semantic contracts, not frozen Rust signatures:

- `ValidatedRequest`: a supported, bounded local request with no unknown fields
  eligible for implicit upstream forwarding.
- `ProtectedTranscript`: the codec's normalized conversation plus its explicit
  public-metadata disposition. It carries no provider credentials.
- `EvidenceBundle`: untrusted wire evidence with its source and acquisition
  context. It cannot authorize inference.
- `VerifiedEvidence`: authenticated claims, their binding relationships,
  freshness bounds, and explicit missing/unsupported findings. It is not an
  admission decision.
- `AdmissionDecision`: accepted or denied under a named policy revision, with
  sanitized reason codes, explicit profile and established/unknown scope.
- `AdmittedRoute`: a non-publicly constructible handle binding the approved
  model/route, protocol, encryption key, policy fingerprint, evidence identity,
  dispatch deadline, fixed in-flight lease, required credential scope and the
  selected profile's assurance limitations.
- `ValidatedCompletion`: a complete decrypted and semantically validated
  assistant result. Only this type can enter the local response encoder.
- `DiagnosticReport`: scoped findings without an `AdmittedRoute`; diagnostic
  execution cannot bypass admission.

The production inference operation requires an `AdmittedRoute`. Only the
policy component can construct one from valid verified evidence. The adapter
consumes it once at dispatch and uses exactly its accepted key and route.
The [policy lifetime contract](attestation-policy.md#cache-credentials-and-dispatch-state-machine)
distinguishes the 60-second dispatch window from the fixed in-flight lease.
Required artifacts cover that lease; output release checks lease expiry, time
health and revocation again. A valid execution does not fail merely because
the initial dispatch window elapsed. Rotation cannot silently substitute a key.

## Request state machine

```text
received -> validated -> normalized -> evidence verified -> admitted
         -> sealed -> dispatched -> buffered -> decrypted -> validated result
         -> released
```

Every transition has a bounded lifetime and can terminate with a sanitized
error. Cancellation propagates to network work and releases permits/buffers.
No failed state transitions to a weaker protocol.

Before `dispatched`, rejection must produce zero inference requests. Once a
request has been sent, an ambiguous transport failure must not trigger
automatic inference reexecution by Teeport. Teeport never retries inference.
Stock OpenCode may independently send a new request or continuation; it receives
fresh admission, not deduplication. Duplicate cost and repeated client activity
remain possible. Closing a connection does not prove remote generation stopped
or charges ceased.

No content or tool calls are released before the complete upstream generation
has passed decryption and codec validation. SSE response headers/keepalive
behavior must follow the local API contract without releasing model content
early. Buffering does not add legacy response-origin or finality authentication.

## Credentials and bounded state

Credentials enter through the local request and remain request-scoped. Secret
types must resist accidental `Debug`/`Display` output. Private key and secret
buffers use supported zeroization facilities; a general-purpose OS/runtime
cannot promise elimination of all memory copies.

The MVP has no persistent caller-key database, conversation store, or completion
cache. Evidence/collateral/catalog caching is permitted only within explicit
capacity, expiry, policy, route, key, and credential-scope rules. A fresh
challenge cannot be claimed for cached evidence from an earlier challenge.

Public collateral may be shared when its validity is independently checked.
Credential-dependent state must use opaque process-local partition identifiers
and must not expose raw credentials or stable credential fingerprints in logs.

## Configuration and network trust

Trusted local configuration chooses admitted models, policy, fixed service
origins, and finite limits. Incoming requests cannot choose arbitrary URLs.
Collateral and verifier retrieval must constrain supplied URLs and redirects;
Venice authorization is never attached to those requests.

The NixOS module is `services.teeport`. OpenCode uses provider ID `teeport` and
display name `Teeport — Venice E2EE`. Configuration remains credential-free.
The initial qualified platform is `x86_64-linux`.

The canonical service's inline `[runtime]` table has `schema_version=1`,
`artifacts`, schema pins, image records and direct `admission_launcher`,
`admission_worker`, `admission_config`, `intel_collateral` pins. It selects
immutable files, not caller-controlled paths. Initial CPU/signed-GPU checks bind
the running executable; isolated full CPU/boot verification binds the actual
admission worker. Both Intel/replay claim mappings select closed five-pin worker
manifests. Static configuration checks and the actual private invocation are
separate requirements; diagnostic frames are not production findings.
The [runtime contract](operations.md#runtime-inventory) and
[GPU trust/evidence inputs](operations.md#gpu-trust-and-evidence-inputs) specify
the exact record shapes. Requests cannot select local paths or trust anchors;
diagnostic results remain incapable of authorizing inference.

## Protocol evolution

The provider identity and protocol identity are distinct. `venice-legacy` is
the MVP protocol. A future v2.1 adapter must produce its own admitted handle
and authenticated completion under its own policy, including final transcript
requirements. Unsupported selections fail; protocol negotiation cannot select
a weaker mode after an error.

## Implementation gates

The reusable slice includes encrypted multi-round tool history and required
evidence checks. Production HTTP/stock-client/package/module work and controlled
offline/VM qualification proceed without waiting for a live slice or complete
serving-route proof. Live qualification remains separate. No OpenCode change
is required; accepted client retry risk does not permit retries inside Teeport.

Dependency selections and evidence formats are reviewed before implementation.
Crypto and attestation dependencies remain pinned and unmodified; unsupported
verification cannot be replaced with a permissive local approximation.
