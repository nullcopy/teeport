# teeport-runtime

Bounded resource ownership and cancellation for one process. This is not an HTTP
daemon, evidence verifier, admission policy, route authorization, or inference
implementation. It does not complete the functional route or runtime release
gates.

## Ownership and integration

Create one `Runtime` with immutable foundation `Limits`, a memory budget, and
explicit headroom. Construction rechecks `Limits::validate_memory`, integer and
deadline arithmetic, and semaphore capacity. A process-wide instance slot prevents
multiple independent pools from evading the configured aggregate bounds. Cloned
`Runtime` handles share that pool. The instance remains owned until its last
handle, cancellation handle, or resource owner drops.

The API owns connection/head bounds, authentication, and transport. After
validating the original head, call `reserve()` **before capturing a request
body**. This immediate operation bounds pre-body owners plus active and queued
requests to `concurrent_requests + queue_requests`; a full pool never waits or
allocates another request context. `PendingRequest::during_body` bounds the
caller's body future by `body_ms` and cancellation. Body bytes and parsing still
need the API's separate finite bounds.

Immediately after complete bounded body reception, call `body_received()` before
JSON/codec/model validation, then consume the pending request with
`acquire().await`. This starts one immutable `request_ms` outer deadline at
reception, including validation. Reception/reservation does not sample trusted
UTC or confer admission; acquisition and later execution guards still do.
Waiting consumes that deadline and at most `queue_ms`, under a separate finite
queue semaphore. Zero queue capacity rejects immediately when busy.

Keep `RequestPermit` alive through **all** generation buffering, decryption,
validation, response serialization and local replay. Upstream EOF does not
release capacity. `replay(self, future)` consumes it only after the supplied
whole-response write future ends or is cancelled, under `release_ms` and the
remaining outer deadline. No method starts inference, repairs a result, retries
an operation, or reexecutes a future.

`run` and `run_phase` select the supplied future against cancellation and finite
deadlines. They drop that future on failure and check again before returning its
result. Enclose a whole phase, including any independently permitted auxiliary
attempts, in one `run_phase` call rather than restarting its budget per attempt.
Futures must be cooperative: synchronous blocking work cannot be
interrupted by an async timer. The caller must ensure that dropping its transport
future closes owned bodies/connections, and that blocking helpers use their own
bounded cancellation mechanisms. No remote cancellation or billing guarantee
is implied.

## Context and clock boundaries

Each reservation gets an independent 32-byte OS-CSPRNG `ContextId`, with no
credential input, hash, stable derivation, formatting or serialization. IDs are
opaque process-local partitions, not network correlation identifiers. No
credential database, request data, cache, logs or per-request background task
exists here.

`Cancellation` can cancel one context without cancelling another.
`Runtime::invalidate` changes a resource generation and wakes all old contexts;
fresh requests obtain new contexts, while old ones cannot be revived. This
counter is **not** an installed policy epoch or digest. The policy owner must
independently authenticate/check its installed policy, floor, revocation
generation, route and fixed in-flight lease.

Call `RequestPermit::check()` at the actual dispatch and release boundaries,
alongside those policy checks. It samples foundation's real read-only host clock
and assesses continuity under a serialized sampling lock. Query failure,
unhealthy synchronization, excessive uncertainty, rollback or suspend invalidates
all existing resource contexts. Clock recovery requires a fresh sample baseline
and new contexts. No public synthetic clock, arbitrary clock sample, reusable
health proof or permissive mode is accepted. The outer monotonic deadline never
extends across phases or attempts. This crate does not implement the separate
policy dispatch window or in-flight lease.

A successful resource check is only a current observation, not a lock spanning
later async actions or a replacement for route authorization. Keep cancellation
selected during the operation and recheck resource and policy state before
release. No provisional output may be passed to local replay.

## Shutdown and errors

`shutdown()` synchronously closes intake/queue/active waiters and signals every
context. `drain().await` waits only for resource owners to drop after
cancellation, within the fixed original `shutdown_ms` deadline. Repeated calls
cannot extend it. A retained owner produces `ShutdownTimeout`; resources are
never declared freed merely because the timer expired. The service owner must
enforce bounded process termination if cooperative cleanup fails. Calls after
the deadline fail even if a retained owner subsequently drops.

Errors contain only fixed enum codes. The HTTP owner maps `Capacity` and
`QueueTimeout` to a fixed capacity response, shutdown to not-ready, and elapsed
request/phase budgets to fixed deadline errors. Cancellation normally closes
the associated operation. Time faults suppress release and require fresh
appraisal; they are not upstream authentication failures. Do not reflect
upstream error bodies or emit `Retry-After`. No error implies that retrying
inference is safe.

## Offline checks

```sh
cargo test --offline -p teeport-runtime
cargo clippy --offline -p teeport-runtime --all-targets -- -D warnings
```

Private unit clock fixtures exercise the actual resource implementation; they
are absent from production builds and are not policy/admission evidence. The
production-host test accepts either actual healthy sampling or an explicit
`TimeUntrusted` denial, without overriding host discipline. Resource tests use
paused monotonic timers and a real multithread executor. They cover bounded
pre-body ownership, queue saturation, 64 cancelled queued requests, replay-held
capacity, invalidation, deadline boundaries, shutdown and fixed bounded drain.
