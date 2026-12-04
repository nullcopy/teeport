# One-shot helper containment

This crate is transport and Linux process supervision, not cryptographic
verification or admission. Reply bytes remain untrusted. No dstack, NVIDIA,
Intel, signed-claim mapping or production route gate is completed by this crate.

## Interface

`Runner::new(launcher, worker, config, limits)` selects fixed administrator-owned
Nix store paths. `Runner::for_worker(launcher, worker, limits)` omits config.
`run(request)` returns bounded bytes or a fixed error enum. No per-request
arguments, shell, inherited environment or public listener exists.
`run_cancellable(request, flag)` additionally checks a caller-owned atomic
cancellation flag before spawning, while exchanging bytes and before accepting
a reply. Cancellation suppresses the reply. Cleanup is either confirmed or its
shared capacity is quarantined; cancellation does not guarantee whole-tree
cleanup before return or permit early reuse.

Each direction contains exactly one nonempty u32 big-endian length followed by
that many bytes. Request EOF is sent after the frame. Reply EOF and successful
supervisor exit are required; short frames, trailing bytes, nonzero exit, crashes
and deadline exhaustion reject. Framing does not validate JSON, signatures or
request context. A verifier wrapper must check strict versioned types, duplicates,
request ID, evidence digest, challenge, profile, helper identity and trusted time
before interpreting any claim.

Socket-backed workers add an outer supervisor wrapper: big-endian u32 payload
length, payload, exact eight-byte `54 50 43 4c 00 00 00 01` cleanup trailer
(`TPCL` plus version 1), then EOF. The trusted supervisor emits confirmation
only after launcher/tree cleanup; a zero payload confirms failure/cancellation,
not findings. The C client must validate and strip this outer wrapper, then
emit Runner's original framed reply. Helper JSON schemas are unchanged.
EOF alone, reset, missing/truncated confirmation, surplus bytes or a marker
inside the payload cannot prove cleanup. Unconfirmed cleanup must propagate
reserved launcher exit 125 rather than a normal safe status.

Paths and their canonical referents must be Nix store members, root-owned
non-writable regular files; executables must have execute permission. Symlinks
escaping the store reject. The administrator must select a reviewed immutable
closure and mount the store read-only. This is not
an executable-content hash check or a trust-on-first-use mechanism.

## Limits and lifecycle

| Resource | Maximum |
| --- | --- |
| Request | 8 MiB |
| Reply | 1 MiB |
| Exchange deadline | 30 seconds monotonic; caller can reduce |
| Worker address space | 1 GiB hard RLIMIT_AS |
| Worker CPU | 10 seconds hard RLIMIT_CPU |
| Individual created file | 16 MiB hard RLIMIT_FSIZE |
| File descriptors | 64 hard RLIMIT_NOFILE |
| Core size | 0 |
| Real-UID process limit | 4096 hard RLIMIT_NPROC; not a per-invocation quota |

Input/reply limits and elapsed time can only be reduced by the caller.
The runner pumps nonblocking private pipes without reader/writer threads.
No untrusted error string is formatted. Stderr is discarded; stdout is only
the bounded private protocol channel.

Runner owns one actual process-wide `HelperSlot` for schema/CPU calls.
GPU `SocketClient` owns that same slot, without another guard in enrolled
appraisal. Pre-launch failures release it. Once GPU exchange starts, the exact
trusted cleanup trailer and EOF are required for release, including after an
error or cancellation. Confirmed failure releases capacity; only uncertain
cleanup quarantines it until process restart. This is resource accounting,
not evidence authentication or admission.

The separately executed launcher is single-threaded. Before worker execution it
closes all inherited descriptors above 2, installs rlimits and no-new-privileges,
and becomes a child subreaper. Only `LANG=C`, `TZ=UTC`, and optional fixed
`TEEPORT_HELPER_CONFIG` reach the worker. Working directory is `/` and the
launcher fixes umask to 0077. Linux `close_range` is required;
failure rejects rather than falling back to incomplete FD enumeration.

The worker receives a separate process group and an inherited x86-64 seccomp
filter denying session/group changes, namespace changes, ptrace/process-memory
writes and signal attacks on the supervisor. Other architectures fail closed.
Namespace flags on `clone` reject; `clone3` returns ENOSYS because classic
seccomp cannot inspect its pointed-to flags. Ordinary thread creation through
libc's clone fallback is tested.
The filter rejects x32 calls. It is not a general syscall allowlist.
Asynchronous notification-owner changes and `F_SETFL O_ASYNC` are denied.
`ioctl` and io_uring submission interfaces are denied so they cannot supply
alternate signal authority. Compatibility of official supplied-evidence
verifiers with these restrictions requires their own tests.
It also denies thread-directed signal syscalls, which may be incompatible with
some native runtimes; each official helper closure needs compatibility tests.

On exit, cancellation or deadline the trusted supervisor kills the remaining
worker group and waits for all adopted descendants through `ECHILD`.
Runner releases capacity after an observed normal launcher status other than
reserved exit 125, relying on that trusted whole-tree-reap contract. A nonzero
normal status still rejects the reply. Exit 125, signal termination and
unobserved cleanup quarantine the slot; even a direct-child reap is not proof
that descendants were reaped.

The caller gives supervisor cleanup one second before forced kill/direct-child
reap. If that grace expires, capacity remains quarantined, not reusable while
the cgroup eventually terminates the tree. Linux scheduling and uninterruptible
kernel waits cannot be given an absolute cleanup-latency guarantee.
Unexpected supervisor death requires the OS cgroup backstop below.

## Mandatory OS boundary

The launcher alone does **not** deny network access, isolate filesystem contents,
bound aggregate memory/processes/scratch, or contain a compromised supervisor.
Deploy actual verifier workers in dedicated unprivileged, constrained systemd
cgroups with no credentials, no caller content and no access to other processes'
secrets.
The network-enabled daemon may use constrained IPC clients, not run native
verifiers with its network privileges.

Aggregate `teeport.slice` accounting must include both daemon and external worker
units/descendants, with bounded per-unit resources as well as the slice budget.
The daemon unit does not automatically account for a separate worker unit.
Workers require `PartOf=teeport.service` and control-group stop/kill backstops;
restart must terminate old workers before new capacity can be used. Quarantine
prevents early reuse but does not itself kill descendants.

`nix/check-helper-sandbox.nix` supplies a qualification unit with:

- Private network, AF_UNIX only, denied network syscalls and IPAddressDeny=any.
- Read-only system/store, protected home/devices/kernel/control groups, no
  capabilities, no privilege gain and no namespace creation.
- 1 GiB aggregate memory, 64 tasks, 100% CPU quota and a bounded 16 MiB tmpfs.
- A finite service start/stop timeout, KillMode=control-group and forced final
  kill. The service manager remains responsible for unexpected launcher death.

These controls apply before the runner and worker read input. The caller must
not start an unconstrained process and apply a sandbox after handing it evidence.
The VM unit is a test harness, not an installed production module.

## Qualification scope

The historical standalone NixOS VM check passed with pinned Nix inputs and
Rust 1.88. This is offline synthetic containment qualification only, not a
current cleanup-marker end-to-end result.

Rust resource commits `10cff8b` and `5326316` have separately reviewed passing
pinned-Rust-1.88/Clippy results: 20 broker tests, eight helper tests, two
network-boundary tests and five doctests. Those component results do not
qualify matching C supervisor/client packaging or the final Nix/VM candidate;
that integration remains pending. They do not authenticate a production route.

Compiled synthetic workers test bounded success, raw-stderr suppression,
credential/proxy environment exclusion, exact-limit and over-limit frames,
short headers/bodies, zero lengths, trailing bytes, crashes, unsuccessful exit,
deadline expiry and a hanging descendant. The descendant test checks ESRCH after
return, not just elapsed time. Tests bypass store-path checks privately; the
production constructor has no development-path bypass.

The VM probe checks FD hygiene, limits and no-new-privileges **before** reading
its request. It checks IPv4/IPv6 socket denial, immutable synthetic artifact
reads, write denial, a synthetic cache miss without network fallback, and
absence of a synthetic raw-stderr marker from the unit journal.
These are synthetic cache tests, not the dstack cache API or official verifier
acceptance.

The full dstack `CvmVerifier::verify` API performs collateral fetching internally
and is not the networkless worker's verification path. The implemented
`teeport-attestation` offline CPU adapter and isolated admission worker use
provisioned collateral and official lower-level verification/replay interfaces;
see the [component contract](../teeport-attestation/README.md) and
[operations](../../docs/design/operations.md#direct-admission-configuration-and-worker-manifests).
The implemented enrolled GPU bridge remains partial: current v2 rejects whole
completion and needs a reviewed protocol revision plus independent
state/revocation findings. Neither adapter implementation supplies missing
workload/custody approval or authentic route qualification. The
[assurance contract](../../docs/design/decisions/0006-limited-assurance-operating-contract.md),
[local-use horizon](../../docs/design/decisions/0007-observed-key-use-horizon.md)
and [quote-framing contract](../../docs/design/decisions/0008-explicit-quote-envelope-framing.md)
remain separate from process containment; no additional profile waiver follows.
