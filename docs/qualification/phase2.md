# Phase 2 qualification

**Status: BLOCKED. Teeport is not ready to deploy.**

The independently approved [design](../design/review.md) requires an admitted
live route before the full daemon, OpenCode integration and deployment phases.
No production route is approved. Offline component tests do not satisfy that
gate, and no inference request has been sent.

## Public route observations

A bounded, unauthenticated inspection of `/api/v1/models` and
`/api/v1/tee/attestation` on `api.venice.ai` used 22 GETs: three catalog reads and
nineteen attestation reads, including one HTTP 502. The initial inspection's
host-reported UTC window was 2026-12-02 05:29:53–05:33:03; five auxiliary-log
follow-ups completed at 05:51:34–05:52:20. Each attestation request used a fresh 32-byte
nonce. No account credentials, inference requests or NVIDIA appraisal POSTs were
used. Error bodies were discarded; raw quotes, keys, device reports and
conversation content were not retained.

All ten catalog E2EE candidates were sampled:

| Candidate | Observed main event log |
| --- | --- |
| `e2ee-gemma-4-26b-a4b-uncensored-p` | 30 events |
| `e2ee-glm-5-3-p` | 30 events in earlier successful reads; sweep returned 502 |
| `e2ee-kimi-k3-1-pro-p` | 30 events |
| `e2ee-qwen-2-5-7b-p` | 30 events |
| `e2ee-qwen3-vl-30b-a3b-p` | 30 events |
| `e2ee-qwen3-6-35b-a3b` | 30 events |
| `e2ee-deepseek-v4-1-flash-1017` | 30 events |
| `e2ee-deepseek-v4-1-flash-1017-abliterated` | 30 events |
| `e2ee-glm-5-3-flash` | 33 events |
| `e2ee-qwen3-8-27b` | 30 events |

The successful responses' main logs contained `system-ready`, `boot-mr-done`
and `compose-hash`, but no `gpu-attestation` or `gpu-policy-hash` entries.
Their NVIDIA payloads contained 1, 4 or 8 device-report records. These are
**untrusted response-shape observations**, not authenticated measurements or
proof of any model's actual serving hardware.

No inspected bundle established the required authenticated CPU–GPU device-set
relationship. Separate CPU and GPU evidence cannot supply that relationship.
Five fresh responses covered every candidate whose sampled response contained
`compose_manager_attestation`. All five auxiliary event logs also lacked the
two GPU-binding event types, with zero such events before `system-ready`.
These responses reported `gpu_evidence_omitted:false`; that untrusted flag
does not establish attachment. No exact boot-time GPU evidence bundle or
explicit device commitment was identified in those auxiliary records.

The auxiliary quotes were not cryptographically qualified. This is not
a claim that every possible route or evidence interface is incapable of
satisfying the profile.

## Offline component results

Tested component revision:
[`01caa0ac94f2f19ec61ec2077a8df199dd2dd097`](https://github.com/nullcopy/teeport/commit/01caa0ac94f2f19ec61ec2077a8df199dd2dd097).
Independent review reproduced the component, fixture and VM checks at
[`a44ab2402cfc4af8de251eff7a7378822d241cdb`](https://github.com/nullcopy/teeport/commit/a44ab2402cfc4af8de251eff7a7378822d241cdb)
and reviewed the final test-runner portability correction. No outstanding
finding remains within that scoped review. **G2 remains blocked** by the
qualification gaps below.

The integrated Rust 1.88 workspace passes 89 unit/integration tests and two
compile-fail doctests. Clippy passes with warnings denied. The 11 frozen
cryptographic vectors match independent Python/OpenSSL regeneration.
The full `nix flake check --no-update-lock-file` passes at the tested revision.
[Rust CI](https://github.com/nullcopy/teeport/actions/runs/46821811410) and
[documentation CI](https://github.com/nullcopy/teeport/actions/runs/46821811378)
also pass at revision
[`260e3a5c81522d06bad395f70de8b408943e1682`](https://github.com/nullcopy/teeport/commit/260e3a5c81522d06bad395f70de8b408943e1682),
including the explicit toolchain selection for temporary fixture projects.

The NixOS clock-confinement VM passes on the pinned systemd 261.3 deployment:
the actual Rust raw query and elapsed clocks work, unhealthy VM time is rejected,
and denying the raw query causes failure without wall-clock fallback. Separate
negative probes confirm clock adjustments and `clock_adjtime` are denied and
RTC devices are hidden. This is a clock-component test, not full service
deployment qualification.

The frozen twenty-workflow suite has twenty defective baselines and twenty
passing reference repairs. Its integrity and trace tests do not execute a model
or prove real tool rounds; see the [fixture evidence](../../tests/workflows/evidence/README.md).

Reproduction:

```sh
nix develop --command cargo test --workspace --locked --offline
nix develop --command cargo clippy --workspace --all-targets --locked --offline -- -D warnings
nix build .#checks.x86_64-linux.clock-sandbox --no-update-lock-file --no-link
```

## Inputs required to admit a route

The [minimum profile](../design/attestation-policy.md#frozen-minimum-profile-legacy-confidential-v1)
requires either:

- Quote-bound, replayed pre-`system-ready` GPU commitments, the exact committed
  boot-time evidence bundle, authenticated device identities and state, fresh
  matching runtime reports, and reviewed attachment/channel enforcement; or
- An independently reviewed stronger authenticated relationship mechanism.

For a gateway, the reviewed measured enforcement of onward worker identity and
protected forwarding is also required. Provider success flags, shared nonces
and catalog capability flags cannot replace these inputs.

Relevant immutable source contracts:

- [Venice legacy guide](https://github.com/veniceai/api-docs/blob/78821a7168a00d87089939f8530edb8ea76379fc/guides/features/tee-e2ee-models.mdx)
- [dstack security model](https://github.com/Dstack-TEE/dstack/blob/dad8326f89a76e60e5d4b61c424a3329c92f60e9/docs/security/security-model.md)
- [dstack TDX attestation](https://github.com/Dstack-TEE/dstack/blob/dad8326f89a76e60e5d4b61c424a3329c92f60e9/docs/attestation-tdx.md)
- [Gateway backend scope](https://github.com/Dstack-TEE/private-ai-gateway/blob/65ee9f24bda3f9ea2b525f3d5081cc780e848d6f/src/http/app/backend.rs)

## Verifier integration gates

Unmodified dstack-verifier 0.6.3 at the selected revision builds with Rust 1.88;
40 upstream library tests pass. That test run was not network-isolated and is
not Teeport offline acceptance. The full `CvmVerifier::verify` path fetches
collateral internally, so image-cache provisioning alone cannot make that API
a networkless helper. An adapter using the official lower-level measurement
interfaces and independently verified CPU claims remains unqualified.

Two synthetic API/rejection tests exercise selected dcap-qvl 0.7.1; they do not
qualify positive hardware evidence or the required CRL regression corpus.

The selected NVIDIA SDK builds unmodified with a frozen native/Rust closure.
The integrated native probe passes 65 checks, four inventory tests, and the
mandatory helper-containment VM without GPU access or network syscalls.
It uses a frozen historical GPU signature fixture and ephemeral JWT primitive
signers, not positive NVIDIA appraisal evidence. Expiry equality and missing
OCSP booleans require explicit policy rejection. Authenticated CC-mode/DevTools
mapping, positive historical authentication, revocation/RIM coverage and bounded
acquisition remain unqualified; see
[NVAT qualification](../../nix/nvat/qualification.md).

### Offline resource and helper boundary

Qualified revision:
[`6c9259914171111f612b260b81654a8849ca2cfa`](https://github.com/nullcopy/teeport/commit/6c9259914171111f612b260b81654a8849ca2cfa).
The full `nix flake check --no-update-lock-file --print-build-logs` passes,
including 104 Rust unit/integration tests, two compile-fail doctests, the
resource probes, and the helper/schema-supervision VM. Formatting and Clippy
with warnings denied pass.

The compiler/meta-schema resource boundary and generic helper transport have
implemented offline qualification:

- Structural preflight counts boolean/empty branches and quadratic first-use
  `allOf` name merging. Graph indexing uses physical node identities rather
  than duplicating long JSON pointer prefixes.
- `SchemaWorker` runs cold compilation and boolean evaluation through a
  private supervisor. It reserves one worker slot, enforces a three-second
  wall deadline, rejects malformed replies, and completes child cleanup before
  releasing the slot. Numeric/work rejection starts no helper.
- The worker enforces cumulative allocation, address-space and CPU ceilings
  before reading input. Exhaustion, failed confinement, crash and cancellation
  never yield successful validation.
- Generic helper tests cover frame limits, partial/trailing records, errors,
  crashes, cancellation, timeouts, clean environment, and descendant reaping.
  Notification-owner, ioctl and asynchronous submission interfaces cannot
  bypass supervisor signal restrictions.
- The NixOS helper VM checks pre-input FD/network/filesystem confinement,
  immutable synthetic cache hit/miss, suppressed diagnostics and the actual
  supervised schema client with root-owned Nix store artifacts.

Scoped independent review of these boundaries passed at `e318bed`, including
the cancellation and graph-allocation corrections. These checks do not qualify
an official verifier's claim mapping,
native closure, positive hardware fixtures or a production route; see
[helper containment](../../crates/teeport-helper/QUALIFICATION.md).

The schema wrapper's accepted numeric domain has dedicated tests, including a
documented standalone engine limitation. Structural charges include empty and
boolean branches, and first-use `allOf` name merging. A cold compiler/meta-schema
worker enforces 64 MiB cumulative allocation requests, 256 MiB address space,
2 CPU seconds, and no file/network access. Adversarial resource probes and the
cold compiler corpus pass. Real OpenCode schema/workflow qualification and the
complete dependency/advisory review remain open; see
[schema qualification](../../crates/teeport-schema/QUALIFICATION.md).

These gaps do not authorize dependency patches, disabled checks, weaker
admission, plaintext fallback or a deployment-ready label. Offline verifier and
resource qualification proceeds without live route evidence. The live admission
and model-workflow [Phase 2 gates](../design/execution.md#phase-2--thin-admitted-routecryptocodec-slice)
cannot pass without that evidence.
