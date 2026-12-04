# Private NVIDIA broker

`Broker::diagnose` invokes the real `teeport-helper::Runner` and translates the
frozen offline NVIDIA v1 protocol into **diagnostic findings only**.
The separate `Broker::appraise` uses [partial authenticated appraisal v2](APPRAISAL-INTERFACE.md),
never a diagnostic conversion. It authenticates individual predicates, not full
GPU security state. This protocol rejects CC-On/DevTools-off passes and
`gpu_requirements_established: true`; accepted findings cannot produce an
`AuthenticatedGpu`. Production must deny the required missing claims.
Full state requires independently approved official semantics and a reviewed
protocol revision. Independent approval is mandatory.
Neither interface performs acquisition, handles credentials, grants admission,
or exposes a public raw-reply parser or synthetic clock interface.

## Production interface

1. Authenticate exact worker/config/policy SHA-256 values from reviewed immutable
   administrator data. Construct nonzero `DigestPin`s and `AdminPins`, including
   the expected `Purpose` (`Production` or `Qualification`).
2. Call `Broker::new(launcher, worker, config, pins)` with explicit Nix store
   paths. No environment configuration is read. Runner owns canonical-path,
   ownership, mode and immutability checks; the broker does not implement another
   path walker. It hashes the worker once (at most 64 MiB) and reads/hash-checks
   configuration once (at most 64 KiB). The schema, SDK revision, purpose and
   policy identity must match the expected pins. These reads rely on Runner's
   required trusted read-only Nix store.

   The closed administrator configuration optionally includes
   `ocsp_cache: {"path": "/nix/store/…/manifest.json", "sha256": "…"}`.
   Omission retains missing-cache denial. Null, unknown descriptor members,
   non-store paths and malformed or zero digests reject. The configuration pin
   covers this reference; requests cannot select or replace it. Only the pinned
   native helper loads and authenticates the manifest and DER bytes. Accepting
   the reference establishes neither a cache hit nor successful GPU appraisal.

3. Supply `Evidence::new(exact_string)`, an original `teeport_crypto::Challenge`,
   and `ExpectedDevices::new(identities)` to `Broker::diagnose`. Expected device
   identities are approved caller input, **not proof** of attachment. There are
   1–8 unique, bounded identities. Their original array order is retained.
4. Select only `Mode::GpuLocalV4` or `Mode::NrasDeviceV4`. The fixed profile is
   `legacy-confidential-v1`. The lease is a positive whole-second `Duration`
   no greater than 180 seconds.
5. Supply a request-local cancellation `AtomicBool` which remains set once
   cancelled. `diagnose` is synchronous: retain the call until Runner completes
   child cleanup. Parent runtime worker reservations must cover that lifetime.

Evidence is opaque to the broker; the pinned native helper validates its actual
format. Evidence bytes and the **entire serialized escaped request** must fit
8 MiB. Serialization uses a bounded writer rather than allocating an unbounded
escaped copy. A fresh 16-byte OS-random request ID is generated for every call.
The exact request digest, evidence digest, original nonce, expected device array,
policy, executable, configuration, profile, mode and time are all bound into the
expected reply context.

The worker deadline is 10 seconds; replies are conservatively limited to 64 KiB,
below the native protocol's 1-MiB ceiling. This closed findings shape does not
carry evidence. The reusable `teeport-schema` strict parser checks decoded
duplicate names, UTF-8/JSON syntax, depth ≤8, nodes ≤2048, container entries ≤128
and string bytes ≤8192 before closed typed deserialization. Every field is
required, including explicit null chain validity. Unknown fields, trailing JSON,
non-integer numeric spellings and unexpected enums reject.

## Clock and semantic checks

Production uses the real foundation `sample_clock()` kernel-backed query:

- Parent worker admission precedes the synchronous broker call; there is no
  internal queue. Bound/escape large evidence before sampling the clock, then
  sample immediately before sealing the small time-bearing context and exact
  request hash.
- Keep the measured UTC uncertainty unchanged. Set `lower` to the floor of its
  earliest endpoint and `upper` to the ceiling of its latest endpoint **plus the
  fixed 10-second processing budget**. That explicit future processing envelope
  covers native entry and exit, not a larger estimated uncertainty. It is not
  authorization to dispatch in the future.
- Reject an integer envelope wider than 60 seconds, including processing.
  Consequently, a healthy but large uncertainty may legitimately fail this
  protocol's envelope bound. Do not clamp uncertainty or loosen the native
  threshold. Fractional leases reject rather than silently extending them.
- Set `lease_end = upper + requested_lease`, with checked arithmetic and the
  helper's maximum UTC value.
- Resample immediately before Runner, require healthy continuity and the whole
  new interval/lease to fit the original request bounds.
- Resample after Runner, check continuity against both prior samples, and
  require the complete final uncertainty interval/lease inside those same bounds.
  A helper taking longer than those bounds fails; neither preparation nor final
  checks can refresh or extend the original processing envelope. Request sealing
  consumes part of that envelope; a last-moment Runner timeout may therefore
  fail the native/final time check rather than gain an extension.
- Require the returned appraisal time inside the original interval and not
  beyond the final clock uncertainty endpoint. Cancellation is rechecked before
  returning findings.

The reply must match `teeport.nvidia.findings.v1`, exact purpose and official SDK
revision `14ac893d93b2a9e233bbade7971d51750ffeadd8`, and the entire original context.
All eleven check names are required. The frozen helper emits only `pass` and
`unknown`; other states require a protocol review. Admission and complete GPU
requirements must be false; CPU/GPU relationship and runtime execution must be
unknown. Revocation, RIM, secure boot, debug-off, CC-on and DevTools-off remain
unknown in this helper profile. A future helper claiming them cannot silently
promote diagnostics.

Full local verification attempted requires the local mode and passing signature,
path, nonce, exact device set and time checks. Callback counters are bounded to
128 each and require a full local attempt; the remote mode cannot report those
callbacks or a local path. Report-chain validity is present exactly when path
appraisal passes and must cover the whole uncertainty interval and lease, with
exclusive expiry and maximum certificate timestamp 253402300799. It is **not**
overall GPU validity: unavailable revocation/state checks remain gaps.

`DiagnosticFindings` exposes fixed status/code enums, local random correlation
ID, appraisal time, callback counters and narrowly named report-chain validity.
It cannot be deserialized, constructed from bytes or converted to an admitted
route. Evidence and findings have no blanket Debug/serialization. Errors are
content-free enums; native errors, evidence and reply bodies are never logged.

## Offline and packaged qualification

Ordinary tests fabricate **protocol records only**, through private test
functions, to test exact context binding, decoded duplicates, missing/unknown
fields, numeric spellings, limits, clock/lease boundaries, callback consistency
and forbidden promotion. They do not establish a positive GPU appraisal.
Compile-fail tests enforce evidence formatting and findings construction
boundaries.

The four baseline ignored real-worker tests require:

```text
TEEPORT_TEST_NVIDIA_LAUNCHER=/nix/store/.../bin/teeport-helper-launcher
TEEPORT_TEST_NVIDIA_WORKER=/nix/store/.../bin/teeport-nvidia-offline
TEEPORT_TEST_NVIDIA_CONFIG=/nix/store/...-qualification-assets/config.json
```

The config directory must also contain the exact frozen `metadata.json`,
`historical.json`, `historical-nras.json` and `unrelated-negative.pem` generated
by `nix/nvat/offline-helper.nix`. Environment access and measured fixture pins
exist **only in tests**; production never learns trust pins from supplied files.
`TEEPORT_TEST_NVIDIA_ASSETS` can explicitly select those baseline assets when
the configured worker's configuration lives in another immutable directory.
Run the packaged test binary under the same mandatory no-network, read-only,
private-device, empty-capability cgroup/service restrictions as the native helper,
with healthy kernel-backed time:

```sh
cargo test -p teeport-nvidia-broker --lib --no-run
# Execute the resulting test binary inside the mandatory VM service:
.../teeport_nvidia_broker-... worker_tests:: --ignored --test-threads=1 \
  --skip worker_tests::configured_empty_ocsp_worker_reaches_native_partial_appraisal
```

The fifth ignored test runs separately against a worker compiled with a pinned
empty OCSP cache. It requires the explicit baseline assets path. It checks the
reference and exact empty manifest, constructs the actual broker and invokes
the real Runner/native SDK. A cache miss must produce partial diagnostics,
positive callback counts and no complete GPU authority.

`nix build .#nvidia-broker-qualification --no-update-lock-file --no-link
--print-out-paths` builds the opt-in driver for both services. Run its
`bin/nixos-test-driver -o "$privateOutput"` outside Nix's networkless build
sandbox, with a precreated private output directory. The function
`nix/check-nvidia-broker.nix` accepts administrator-selected `ntpServers`.
Only Chrony has network access; the broker services remain networkless.
Unavailable genuine time fails qualification rather than skipping it.

The tests use actual Runner invocations, not fake worker replies. They cover the
genuine historical signature/path/nonce/device/time partial diagnostic, actual
offline OCSP failure, signed/echoed wrong nonces, wrong/surplus devices, signature
and chain mutation, missing historical NRAS key, and hostile JWT headers. These
mirror the corresponding native 26-case suite's evidence oracles. The native
suite additionally covers malformed transport frames and invalid native request
shapes; the public broker intentionally cannot construct those inputs. Existing
Runner/native protocol tests remain required; they are not replaced here.

The historical challenge is intentionally **not fresh**. These tests establish no
admission, CPU/GPU relationship, current revocation, complete GPU state, or
production positive route. A healthy-clock failure or expired authentic fixture
must fail the packaged tests, not be bypassed by an injectable clock. Building
the driver does not execute or qualify its real-time tests.
