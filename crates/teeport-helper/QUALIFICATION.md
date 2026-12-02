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
a reply. Cancellation suppresses the reply and completes child cleanup.

Each direction contains exactly one nonempty u32 big-endian length followed by
that many bytes. Request EOF is sent after the frame. Reply EOF and successful
supervisor exit are required; short frames, trailing bytes, nonzero exit, crashes
and deadline exhaustion reject. Framing does not validate JSON, signatures or
request context. A verifier wrapper must check strict versioned types, duplicates,
request ID, evidence digest, challenge, profile, helper identity and trusted time
before interpreting any claim.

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

On exit, cancellation or deadline the supervisor kills the remaining worker
group and waits for all adopted descendants. The caller gives supervisor cleanup
one second before a forced kill and direct-child reap. Linux kernel scheduling
and uninterruptible kernel waits cannot be given an absolute cleanup latency
guarantee. Unexpected supervisor death requires the OS cgroup backstop below.

## Mandatory OS boundary

The launcher alone does **not** deny network access, isolate filesystem contents,
bound aggregate memory/processes/scratch, or contain a compromised supervisor.
Deploy each one-shot runner invocation in a dedicated unprivileged systemd
cgroup with no credentials, no caller content and no access to other processes'
secrets. Do not put it in the network-enabled inference daemon's unit.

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

Rust 1.88 tests and warnings-denied Clippy pass for this crate. The standalone
NixOS VM check passes with the pinned Nix inputs and Rust 1.88 toolchain.
This is offline synthetic containment qualification only.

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

The full dstack `CvmVerifier::verify` API performs collateral fetching internally.
It is not approved for this networkless worker. A reviewed offline adapter using
official lower-level interfaces and independently authenticated CPU claims is a
separate follow-up. NVIDIA native packaging and signed-claim mapping likewise
remain separate blocked gates.
