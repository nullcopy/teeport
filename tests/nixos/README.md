# Deployment checks

All checks are credential-free. None performs live inference or enrolls a route.
Run named checks with `nix build --no-update-lock-file
.#checks.x86_64-linux.NAME`.

`nix develop` contains only the pinned Rust toolchain, Python and pkg-config.
Use `nix develop .#qualification` for optional audit, formatting, QEMU, jq and
curl tools. Named VM checks retain their own exact driver and QEMU dependencies;
the heavyweight interactive shell is not needed to run the checks.

Pure fixture regressions run without a Nix build, VM, network, or daemon:

```sh
python3 -B -m unittest discover -s tests/nixos -p 'test_*.py' -v
```

These tests cover historical certificate-clock arithmetic and bounded shutdown
response validation. They do not qualify the packaged service or GPU worker.
The service fixture holds an authenticated incomplete request open, checks that
no response precedes shutdown, and requires stop, EOF/reset, and PID absence
within the same absolute 11-second bound. Each read is also capped at the existing
five seconds, never beyond the remaining total budget. Only empty closure or the
exact fixed 408 `request_timeout` response is
accepted. Extra bytes, input reflection, other headers/statuses, and a surviving
daemon process fail. Diagnostics expose only fixed classifications and counts.

| Check | Exercised boundary |
| --- | --- |
| `deployment-package` | Production CLI, fixture exclusion, unchanged stock-provider example, installed contracts, original license and exact-lock upstream-notice receipt |
| `deployment-module` | Closed options, exact public policy digest/TOML, retained runtime-artifact closure, Rust/Nix limit parity, reservation overflow, 2/3 GiB runtime memory boundaries, reduced-limit acceptance, GPU socket pins and 10-second wall limit |
| `worker-ipc` | Native bounded frames, worker-exit/EOF barrier, failed-exit/trailing/oversized reply suppression, fixed worker selection, stderr suppression, cancellation cleanup |
| `worker-manifest` | All five immutable invocation digests and manifest changes on configuration substitution |
| `gpu-worker-manifest` | Five exact GPU enrollment/invocation/subpolicy pins, closed runtime records, duplicate and socket-path rejection |
| `deployment-workers` | Production socket units, actual cold schema engine through `SchemaWorker` and the pinned client, network namespace, UID/capabilities/seccomp, socket permissions, resources and cleanup |
| `deployment-service` | Actual packaged `bin/teeport`, root-only floor initialization/rotation/substitution/rollback/reboot, IPv4/IPv6, Host/Origin/auth, diagnostics, aggregate limits, secret sentinels, shutdown/restart and piped-core exclusion |
| `deployment-enabled-route` | Actual packaged `check-config` with a synthetic limited route, narrowed/exact policy token ceilings, direct isolated admission config, five-pin Intel/replay manifest, public collateral and image records; widened limits, policy weakening and missing/substituted helper/collateral pins deny |
| `deployment-gpu-enrolled` | Production-purpose enrollment, actual module socket/supervisor/native worker, genuine archived-report signature pass, typed partial-claim denial, production-selector denial with zero upstream connections |
| `nvidia-socket-transport` | Repeated native transport, completion/cancellation/deadline/failed-exit/truncation cleanup, descendant reaping and actual shared GPU/schema helper slot |
| `deployment-examples` | Public stock-provider routing, enabled explicit alias, no key/unsupported retry option, disabled host opt-in |

`startup-fixture.nix` installs synthetic public approval records solely to exercise
the real production loader and service lifecycle. It has no quote or approved
hardware/workload identity. The configuration-only VM selects `config-only`
and loads the existing public Intel collateral fixture without authenticating a
quote, starting inference, or enrolling real workload/GPU trust. Those records
are not deployment examples or authentic positive admission evidence.
The startup VM's root-only clock setup changes only the disposable guest's real
kernel clock and synchronization status before the unchanged service starts.
There is no production clock override or disabled clock-health mode.

The GPU bridge VM uses unchanged archived official NVIDIA reports and their
historical nonce, not newly acquired hardware evidence. Its root-only setup places
the disposable guest's real healthy clock inside the report certificate interval.
The chosen instant is near the common start of every included certificate's
validity, within Linux timekeeping bounds. This controlled historical clock is
not current NTP, authentic freshness, or new hardware evidence.
The instant strictly follows every included certificate's validity start and
leaves a fixture-only 600-second margin for startup, 10-second processing and the
full 180-second lease. That margin must fit below the broker's UTC cap
`4102444800` and strictly before every included certificate's expiry.
Both ignored Rust targets must execute: real-native appraisal establishes a
signature pass before the typed wrapper denies missing state; the production
selector independently denies dispatch to an actual TCP listener. The daemon
does not start, and no fixture becomes an approved GPU mapping or usable route.
The separate transport VM has no production-enrollment or NTP option. It uses
the packaged supervisor and a disposable process-tree probe. Only that adversarial
probe has a 12-second unit wall bound so the broker's own 10-second deadline can
trigger cancellation first; native GPU worker units retain the 10-second bound
and 2-second cleanup grace.

The actual-socket encrypted SDK fixture is a separate `cfg(test)` executable,
packaged by `nix/service-fixture.nix`. It must not replace `bin/teeport`.
Its scripted authorization tests runtime/codec plumbing, not real hardware
attestation. SDK/stock decoder checks belong to the OpenCode integration suite.

## Recorded qualification through `402b40d`

All planned offline engineering VM boundaries have revision-scoped passing
executions. This is an aggregate of separate pinned component runs, not one
current whole-flake check, independent-builder result or usable-route approval.

| Record | Passing scope | Retained limitation |
| --- | --- | --- |
| [0b69e73](evidence/0b69e73-qualification.json) | Production package/module, worker-containment VM, inventory/notices; ten ordinary library tests and two daemon privacy tests | Original command failed/incomplete; worker-IPC/manifests/examples were cached successes, not reexecutions |
| [5f4faa9](evidence/5f4faa9-continuation.json) | Genuine pinned NVAT 2.1.0 source build | Not prebuilt SDK substitution; command/VM failures remain failed |
| [41100a7](evidence/41100a7-continuation.json) | Transport VM: five native appraisals, descendant cleanup and actual shared slot; limited configuration VM: two positive checks and thirteen mutation denials | Other two targets failed in this run; no full-state/freshness/admission proof |
| [dfd1c88](evidence/dfd1c88-continuation.json) | Both remaining fresh VMs pass: enrolled-GPU partial denial and complete packaged-service lifecycle, including actual reboot and durable floor denial | Controlled historical GPU clock; no positive authenticated admission, live inference or host deployment |

The final enrolled-GPU VM sets epoch `1646096400`
(`2022-03-01T01:00:00Z`) inside the archived certificate-validity intersection.
Real native signature appraisal passes before typed `RequiredClaimMissing`;
the production selector denies and an actual upstream TCP listener receives
zero connections. Worker units end inactive; the daemon does not run.
This is not current NTP, fresh hardware or a complete GPU-state result.

The final service VM observes its authenticated incomplete request still pending
before stop, then **empty EOF, zero bytes and PID absence** within the unchanged
absolute eleven-second oracle. The exact fixed-408 alternative is permitted
but was not observed; exact elapsed seconds are not retained. Restart/readiness,
sentinel/privacy/core checks, actual guest reboot, successful reconnection,
exact floor-byte persistence and post-reboot rollback/startup denial all pass.

Historical [5f4faa9](evidence/5f4faa9-continuation.json),
[41100a7](evidence/41100a7-continuation.json) and
[871bab0](evidence/871bab0-continuation.json) failures retain their original
stages and outcomes. Later passes do not erase them or turn cached checks into
fresh executions. The [full SDK pass](../opencode/daemon/evidence/full-133d6758.json)
is separate: a fresh direct named-driver execution with original assertions,
its own fixture/workers and all twelve oracles, not a realized named Nix check
output or hardware admission. See the
[overall status and remaining gates](../../docs/qualification/phase2.md):
LocalNvat v2 still rejects completion; a reviewed complete protocol, approved
state semantics/authentic fixtures, the shared responder proof and independent
workload/custody/logging/worker-selection approvals remain required.

## Helper transport

The runtime's pinned launcher is a fixed socket client, not the networkless
worker itself. It checks its immutable worker/config arguments and forwards the
existing private length-prefixed `Runner` request.
Only the daemon's supplementary group can connect to the root-owned socket.
Each connection creates a separately unprivileged, network-denied worker unit
inside the aggregate `teeport.slice`.

The private socket protocol accepts one bounded nonempty u32-BE request frame.
The client leaves its write half open while awaiting completion. Additional
input, write-half-close, full close, or deadline cancels the invocation.
On client cancellation a reserved byte requests cleanup while retaining the
read half. The supervisor feeds a separate pipe containing the original frame
plus EOF to the fixed helper launcher. After normal launcher exit other than
reserved exit 125, it wraps a successful worker reply as u32-BE payload length,
payload, the exact eight-byte trailer `TPCL\\x00\\x00\\x00\\x01`, then EOF.
Confirmed failure/cancellation uses a zero-length payload plus trailer and EOF.
Abnormal launcher death, forced cleanup and exit 125 produce no confirmation.
Worker stderr is discarded.

The client parses the trailer only at the declared boundary, never by scanning
payload/discarded bytes, and forwards only the original positive worker frame.
Internal exit 125 means uncertain cleanup/quarantine; exit 126 means confirmed
failure or no complete request sent. EOF alone, reset, malformed/truncated
trailers and surplus bytes cannot confirm cleanup. Every connected failure
without confirmation attempts bounded cancellation and draining. If confirmation
is absent after the existing 900 ms cleanup grace, the actual helper slot must
remain quarantined.

The runtime must retain its shared helper reservation through cleanup.
Per-class socket connection limits do not replace that process-wide reservation.
Systemd's cgroup stop/timeout handling is the backstop for supervisor failure.
The daemon remains network-enabled for approved acquisition/inference; only
worker units deny network access.

Passing these checks does not establish independently rebuilt NAR equality,
license clearance, complete reference-artifact provenance, live route admission,
or release approval.
