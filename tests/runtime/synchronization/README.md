# Runtime test synchronization regressions

This is test-harness evidence, not runtime deployment qualification. The base is
`a5ee5d49a698f4f49fee9afab80bf0e02c0b7e41`. Production code, clocks, singleton
ownership, limits, dependencies and lockfiles are unchanged.

## Source and invariants

- `teeport-runtime/src/tests.rs:55-63` uses a 1,000-yield observation helper for
  paused single-thread tests. A yield count does not establish progress on a
  separate worker thread. That helper remains unchanged.
- `teeport-runtime/src/lib.rs:504-540` synchronously acquires the real queue
  permit before `PendingRequest::acquire` can return `Pending`. The test-only
  polling wrapper sends one receipt only after observing that actual return.
  An early ready/error result closes its receipt without acknowledging it.
- The real contention test uses four Tokio worker threads, four active owners,
  64 queued acquires, and the 65-participant cancellation barrier. Every receipt
  and the final observation must precede one absolute deadline derived from the
  unchanged `queue_ms = 2000`, set before spawning the acquires.
- Before cancellation, real available active/queue/intake permits must be
  **0/0/0**, and another reservation must fail with `Capacity`. All 64 acquires
  must return `Cancelled`. Final available permits must be **4/64/68**.
- The synchronous test declares `SERIAL.blocking_lock()` before constructing
  its executor. Reverse drop order tears down executor-owned children before
  unlocking serialization, including during a panic.
- `teeport-runtime/src/lib.rs:89-102,111-125,134-164` ties the actual process
  singleton to the final resource owner. Unlocking a test mutex cannot release
  a child-held `Arc<Inner>`.

The existing test clock helper is unchanged. The production host-clock test is
included in the complete run. No test writes or resets `PROCESS_RUNTIME`.

## Deterministic controls

`yield_count_is_not_registration_but_first_pending_poll_is` holds a real active
permit and a reserved pending request. A scheduling-control channel withholds
only that regression's first acquire poll. The unchanged 1,000-yield helper
must panic with exactly `queue not reached`. Opening the control channel then
requires a genuine first-`Pending` receipt, a consumed queue permit, capacity
rejection, actual cancellation and restored permits. The contention test has
no scheduling-control gate. No sleep or yield-count increase is used.

`panic_teardown_drops_last_task_owner_before_serial_unlock` starts a real child
owning a request permit and deliberately unwinds the async body. While the
executor still owns the child, the real singleton must reject a new runtime.
The controlled panic then unwinds the executor scope. Its last-owner weak
reference must expire, and a new runtime must succeed **while SERIAL is still
locked**. Unexpected assertion panics cannot pass: the outer catch checks the
exact controlled panic payload.

The control transcripts retain their expected panics; their tests pass only
when the subsequent event/ownership assertions also pass.

## Executed checks

Pinned compiler: `rustc 1.88.0 (6b00bc388 2025-06-23)`.

- Frozen full-flake runtime result: **32 passed, 3 failed**. The retained excerpt
  shows the queue-readiness panic and two `AlreadyRunning` failures.
- Unmodified base on this host: **35 unit tests and 2 doctests passed**. The
  failure is scheduling-dependent; an ordinary baseline pass is not hidden.
- Fixed crate: **37 unit tests and 2 doctests passed**, no skips.
- Both new deterministic regressions also passed individually with panic
  capture disabled for the retained control transcripts.
- One focused contention run passed in **15 ms** with two bounded CPU-load
  processes sharing two process-local affinity CPUs. Both load processes were
  active before and after the test. Each load process was limited to two
  seconds; the focused test had a ten-second launcher cap. Tokio still used
  four workers and the production queue deadline remained two seconds.
- Rust 2021 formatting passed.

The direct offline registry cache lacked `serdect`; no test ran on that attempt.
The executed locked/offline tests used the already-existing Nix vendor tree,
without fetching or changing dependencies:

```sh
env CARGO_HOME=/tmp/opencode/teeport-cargo \
  CARGO_TARGET_DIR=/tmp/opencode/teeport-runtime-synchronization-target \
  nix develop --offline --no-update-lock-file -c cargo \
  --config /nix/store/834zbzgbrh23iac4smbr31jypcxvng0a-cargo-vendor-dir/.cargo/config.toml \
  --config 'source.vendored-sources.directory="/nix/store/834zbzgbrh23iac4smbr31jypcxvng0a-cargo-vendor-dir"' \
  test --locked --offline --all-features -p teeport-runtime
```

The pressure launcher needed an explicit Linux multiprocessing `fork` context;
its initial stdin/forkserver setup failed before starting the focused test.
There was one executed pressure test, not a retry loop.

The evidence does not claim a full-flake rerun or a general proof under arbitrary
host starvation. A missed real queue deadline still fails the test. Independent
review and parent integration remain required. No SDK, coding, broker, network,
VM or full-flake workload is run by this change.
