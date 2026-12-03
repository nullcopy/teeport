# teeport-policy

Closed validation for `teeport.policy.v1`, its strict
`legacy-confidential-v1` contract and the distinct `legacy-route-assumed-v1`.
Policy data and diagnostic success cannot authorize inference.

## Public interfaces

- `Policy::parse` validates exact typed fields, decoded duplicate-member
  rejection, references, role separation, frozen requirements and finite limits.
  Epochs cover the full positive `u64` domain without float/JCS conversion.
- `Policy::check_time` checks the complete foundation clock uncertainty interval
  against half-open policy validity. Timestamps are canonical whole-second UTC
  Gregorian dates from 1970 through 9999; leap seconds are not accepted.
- `validate_profile` checks closed measurement, custody and serving-path records.
  It authenticates neither bytes nor workload behavior.
- `InstalledPolicy::load` checks the configured SHA-256 of the exact policy
  bytes, production purpose, matching root-owned deployment floor, immutable
  artifact inventory and current host clock. `recheck` checks the current floor,
  policy validity and clock continuity again. Neither method admits a route.
- `InstalledPolicy::match_cpu_binding` and `match_cpu_policy` return bounded,
  match-only CPU findings from actual authenticated verifier objects. They do
  not return a route handle, recheck live clock/floor state, or authorize inference.
- `timing` evaluates acquisition/dispatch windows and fixed execution/release
  deadlines using foundation clock assessment. Its inputs are supplied
  observations and validity bounds, not authenticated artifacts. These necessary
  checks cannot authorize dispatch/release or replace current floor, revocation,
  context and cancellation checks.
- `AdmissionAuthority` generates fresh acquisitions and admits only actual
  authenticated CPU/full-image/replay objects matched to its installed workload
  policy and exact worker pins. The supported assumed route explicitly reports
  unknown serving/GPU/custody properties; it does not authorize the stricter
  confidential profile.

Policy files must be root-owned regular files with no write bits. Ancestors must
be root-owned and not group/other writable, except the exact ordinary root-owned
sticky `/nix/store` parent at mode 1775. Its sticky bit protects existing
root-owned immediate entries from group replacement. Every store entry,
subdirectory and file must be root-owned with no write bits.
There is no generic sticky-directory exception; floor ancestors remain strict.
Descriptor-relative traversal rejects symlinks at every component. Artifact paths
are immutable `/nix/store` file paths, and their exact contents must match
administrator-supplied digests.
Helpers' executable paths must identify their pinned verifier artifacts.
Profiles' internal approval, replay-verifier and KMS-root references must resolve
in the same inventory. Checked profile bytes remain in the installed snapshot.

The floor is an existing root-owned regular record under `/var/lib`, with no
group/other write bits. A missing, unreadable, malformed or mismatched floor
fails closed; the loader cannot initialize, update or repair it. Persistent
storage and durable root-only atomic floor updates are deployment requirements.
Lower epochs and same-epoch/different-digest substitutions use foundation's
shared floor checks. No alternative in-memory provenance API exists.

## Record formats

The closed Rust records in `src/schema.rs` and `src/profiles.rs` implement the
machine-readable formats. Every field is required except the verifier
`executable`/`ipc_version` pair (required only for helpers) and serving-hop
`worker_network_id` (required only for an attested-worker hop).

Network `paths` contains `{path, substitutions}` records. A substitution has
`name`, `kind` (`lower_hex`, `identifier`, `decimal`) and positive `max_bytes`
(at most 128, 256, 20 respectively). It occupies exactly one whole path segment
`{name}` and appears once. Unused or unbound substitutions, credentials, queries,
fragments, percent encodings, wildcards and dot segments are rejected.
Origins are canonical lowercase HTTPS DNS hosts with implicit or explicit 443.
Connection-time DNS/address/TLS enforcement belongs to the transport.

Measurement profiles pin exact MRTD/RTMRs, TD attributes, quote format, replay
verifier, required GPU count, pre-system-ready device-evidence binding and KMS
roots. They also require `vm_config_sha256`, `mr_system`, `mr_aggregated` and
`key_provider_info_sha256`: nonzero lowercase SHA-256 reference values for the
exact VM-configuration bytes, official AppInfo system/aggregate measurements,
and measured key-provider payload respectively.
Custody profiles pin provider/release/TLS approval artifacts and finite
key lifetime. Serving profiles enumerate plaintext hops, measured identity
enforcement and protected forwarding/channel reviews. Source revisions are
nonzero lowercase 40- or 64-hex immutable revisions, not mutable tags.

Policies/profiles have a 1 MiB / depth-32 bound. The local artifact inventory has
at most 256 entries, 64 MiB per artifact and 256 MiB total. These local package
bounds do not replace evidence-acquisition limits.

## Admission integration boundary

`AdmittedRoute` has private fields, no deserializer, no cloning and no public
proof constructor. `AdmissionAuthority::begin` generates the nonce and unique
acquisition itself. Credential-owned acquisition consumes it without an
extraction/rebinding interface. Actual CPU/full-image/replay findings must match
the selected approved workload, worker identity and all 64 legacy REPORTDATA
bytes. A diagnostic report cannot construct admission.
Both Intel and replay claim-mapping artifacts use `teeport.worker-manifest.v1`
and pin the actual launcher, worker, launcher configuration, worker configuration
and collateral. All five hashes are compared with the authenticated worker
invocation; an unapproved launcher/configuration cannot manufacture findings by
echoing a valid worker hash.

The assumed profile requires CPU authenticity, key/nonce binding and approved
workload measurements. GPU state, CPU–GPU attachment, confidential onward serving,
container-image enforcement, key custody and KMS-root authentication are
explicitly unknown, never established by the CPU objects. Enrollment requires
independent approval for this complete unknown-property set. Parser support is
not approval, live qualification or deployment authorization.

Unknown custody/serving approval references may be absent only in the assumed
profile. `teeport.measurement.cpu-replay.v1` retains exact quoted/replayed CPU
reference fields while requiring expected GPU count zero, GPU identity binding
`not-established` and no claimed KMS roots. The strict profile rejects these
weaker records. No fabricated GPU, forwarding or custody approval digest is
necessary or accepted as evidence.

The private `cfg(test)` lifecycle framework retains its separate synthetic
CPU/key/workload/GPU/relationship/serving markers as invariant tests, not actual
authentication or a production proof source. Both paths use production `timing`;
the timing module alone cannot authorize inference.

The test-only framework consumes handles and leases once. Dispatch and release
check context, account/request partition, key, challenge, evidence/verifier
identity, policy epoch/digest/generation, floor, clock health and cancellation.
Dispatch uses a maximum 60-second initial window. A separate fixed in-flight
lease uses at most 180 seconds and the remaining outer request budget, with all
required validity bounds strictly beyond its entire duration. Evidence expiry
cannot silently shorten that budget. Release does not reapply the initial
dispatch window, and expired/revoked/cancelled work cannot release output.

The production adapter consumes admission at its first HTTP plaintext socket
write and rechecks the fixed lease on later writes/flushes. The local daemon
retains that lease through complete validation and each output socket poll.
Current floor, clock, immutable context and cancellation are rechecked; the
daemon's floor watcher invalidates active resource contexts on observed failure.
Independent/live qualification and approval of every unknown remain separate
required gates. Structural approvals and private lifecycle fixtures do not
complete them.

Assumed-profile routes require closed `token_limits` with positive
`context_tokens`, `input_tokens`, `output_tokens` and the reviewed
`token_estimator:"utf8-bytes-v1"`. Configuration cannot widen those caps, and
admission independently checks encoded transcript bytes, the 1024-token framing
allowance and reserved output. The complete ten-property
`ASSUMED_UNKNOWN_PROPERTIES` set is mandatory and shared with diagnostics; none
may silently disappear from the report.

### Offline slice oracle

`src/lifecycle/slice.rs` connects the private synthetic lifecycle to the actual
provider, crypto, bounded stream parser, codec, isolated schema worker and local
JSON/SSE encoder. The fake transport decrypts the exact selected request fields,
counts sends and returns synthetic encrypted text/tool generations. Sealing has
no separate key/model override; the dispatch check runs after sealing. Context,
floor, clock, cancellation and expiry failures assert zero sends before dispatch,
or one send and zero releases after dispatch. Ambiguous send failure, transport
interruption (including after `[DONE]`), trailing data, wrong model/key, plaintext,
a bad second ciphertext, invalid output and invalid tool arguments cannot release
a partial result or trigger reexecution. Release checks run after complete
validation/encoding.

Run only this credential-free offline target:

```sh
nix build .#checks.x86_64-linux.admission-slice --no-update-lock-file --print-build-logs
```

The five ignored library tests run serially in a disposable network-denied VM
with immutable packaged schema-worker artifacts. The policy-filesystem VM
excludes this separately selected suite.
The slice uses no authenticated proof constructor, live route, actual HTTP EOF
observation, credential transport or atomic production state owner. It tests
orchestration with synthetic authorization, not authentic positive admission,
P2-06 completion, G2, an inference service or deployment readiness.
Resource-permit ownership, actual network cancellation/cleanup and shutdown
integration remain unimplemented at this slice boundary.

## CPU matching scope

`match_cpu_binding` requires a real `teeport_attestation::VerifiedCpu` by
reference, a runtime `ContextId`, canonical secp256k1 public key and expected
32-byte challenge. The exact route selects one legacy layout; no automatic
fallback or caller-selected layout is supported. All 64 authenticated REPORTDATA
bytes must equal the crypto component's independently computed expected bytes.
V1 rejects an extraneous SPKI input; V2 requires one. Neither accepts echoed
nonce fields, provider flags or canonical ACI matching as substitutes.

`CpuBindingFindings` privately binds quote SHA-256, normalized expected-key
SHA-256, challenge, optional SPKI digest, selected layout, route, installed
policy SHA-256/epoch, request context and the CPU verifier's appraisal interval.
The fingerprint identifies the exact expected key; the legacy quote commitment
still has Ethereum's 160-bit address collision-resistance limitation, not a
256-bit public-key commitment. Dispatch must use that exact canonical key.
V2 byte equality does not authenticate the attested TLS channel or its custody.

These comparisons do not generate or establish provenance/freshness of a
challenge. A runtime context ID is an opaque partition, not credential
authentication or a live request check. The QVL interval is the interval supplied
to the CPU verifier, not a statement about current host-clock health.
`matches_request` compares expectations only, including the optional SPKI digest.

`match_cpu_policy` additionally requires the real, privately constructible
`boot::MeasurementFindings` produced after CPU-bound official replay and complete
OS-image verification. CPU, binding and replay quote hashes must agree; the
binding's appraisal interval must agree with the supplied CPU object. Route and
workload must resolve under the same installed policy fingerprint/epoch.
The measurement profile is selected by the workload's digest from the retained
immutable installed snapshot, rehashed and parsed internally. Public
`validate_profile` output or caller-supplied profile bytes cannot replace it.

The comparison checks every MRTD/RTMR, TD attributes, supported quote format,
exact VM-config digest, OS-image/compose references and the official AppInfo
`mr_system`/`mr_aggregated` fields. It checks the measured key-provider payload's
exact SHA-256, without inventing a new replay or measurement algorithm.
A matched configuration digest identifies the checked configuration bytes; it
does not turn unmeasured annotations into hardware-authenticated state.
The profile's replay-verifier pin must match the route's selected verifier pin.
Expected verifier/package pins do not prove a particular running helper's bytes.
Required GPU count and KMS-root pins remain expected policy requirements, not
authenticated device counts, attachment, root signatures or key custody.

`CpuPolicyFindings` retains the binding, profile/workload/policy approval pins,
expected replay-verifier identity, event-log/config digests and expected GPU/KMS
requirements. Both finding types have private fields and no serialization,
deserialization, cloning or formatting implementation. Fixed `CpuPolicyGap`
values explicitly retain freshness, live clock/floor, artifact/full-lease
validity and request/credential checks, container enforcement, custody,
KMS authentication, GPU state/count,
CPU–GPU relationship, serving path and verifier execution identity gaps.
There is no conversion from findings to admission or inference capability.

Default tests use independent literal comparison vectors, not fabricated
`VerifiedCpu` or `MeasurementFindings` values. Two separately ignored historical
QVL negative tests require `TEEPORT_POLICY_CPU_COLLATERAL` to name an immutable
root-owned copy of the pinned attestation crate's public
`tdx_quote_collateral.json` fixture. Its exact digest is checked before the real
production-root QVL authenticates the stored quote at the fixture's historical
interval. Run the library test binary with
`cpu::tests::authentic_stored_qvl --ignored`. These tests require neither a live
clock nor network access and do not establish current evidence freshness.
No stored authenticated positive bound-key/nonce fixture or matching full
OS-image bundle is enrolled. A complete positive CPU/workload comparison and
fresh real-route ATT-02/ATT-03 qualification remain unrun and required.

## Privileged floor deployment

`teeport-policy-floor` is a separate root-only offline binary:

```text
teeport-policy-floor initialize --config /nix/store/CONFIG/config.toml
teeport-policy-floor advance --config /nix/store/CONFIG/config.toml
```

`floor::update_policy_floor(config_path, mode)` supplies the same operation to
the privileged deployment CLI. It is not called by `InstalledPolicy::load`.
Both real and effective UID must be zero. The configuration and production
policy are read from root-owned, read-only regular files using the same trusted
descriptor walk. The expected policy digest covers its exact bytes. This is
administrator-controlled distribution, not a policy signature or route proof.
The updater does not use network access or replace trusted-clock checks.

The persistent parent directory under `/var/lib` must already exist and meet
the trusted ownership/permission checks. Root-owned mode-0755 directories allow
the unprivileged service to traverse the public floor path without write access.
`initialize` requires an absent floor.
`advance` requires a valid existing floor and never implicitly initializes or
repairs it. Identical epoch/digest is unchanged; lower epochs and same-epoch
digest substitutions fail. Invalid, group/other-writable or symlinked state is
not repaired.

A stable private `.teeport-policy-floor.lock` serializes the entire transaction.
New records use exclusive temporary creation at mode 0600. After the complete
bytes are written and parsed, the new root-owned file becomes mode 0444 before
file fsync, descriptor-relative atomic rename and parent-directory fsync. No daemon
write capability or privileged service action is involved. Precommit failure
preserves the old record and removes this transaction's temporary file.
Failure after atomic rename is reported as `policy_floor_durability_uncertain`:
the new epoch may already be committed and must **never** be rolled back.
Retry the same or a higher reviewed policy to confirm durability.
Errors and statuses contain only fixed codes, not paths or file contents.
The published floor is public read-only deployment state containing only the
epoch and policy digest. The stable lock remains mode 0600. An explicit root
`advance` can publish the same epoch/digest at mode 0444 by atomic replacement;
`Unchanged` describes authorization, not an inode or permission guarantee.
The daemon neither initializes state nor repairs permissions. It reads the live
path at every boundary without a stale credential copy or extra read capability.

## Privileged VM qualification

Nine ignored library tests exercise real descriptor-relative file operations,
not a decoder substituted for trusted ownership. They require a disposable
root VM with all of these explicit prerequisites:

- `TEEPORT_POLICY_VM_TESTS=1`.
- Root-owned, non-group/other-writable directory
  `/var/lib/teeport-policy-vm-tests`.
- Root-owned read-only regular file `/run/teeport-policy-vm-tests` containing
  exactly `teeport-policy-vm-tests-v1` followed by LF.
- `TEEPORT_POLICY_VM_STORE_FILE` identifying a root-owned immutable Nix store
  file below a package directory, containing exactly
  `teeport-policy-vm-store-fixture-v1` followed by LF.
- Ordinary root-owned `/nix/store` mode 1775, with a private writable VM store
  overlay for newly created adversarial fixture entries. A writable shared host
  store must not be used.
- `TEEPORT_POLICY_VM_UPDATER` identifying the actual executable
  `teeport-policy-floor` binary in an immutable root-owned Nix store package.

Build the library test executable with `cargo test -p teeport-policy --lib
--no-run`, then execute that binary twice in the provisioned VM with the filters
`files::privileged_tests:: --ignored --test-threads=1` and
`floor::privileged_tests:: --ignored --test-threads=1`.
The `files::privileged_tests::` tests cover real
Nix-store/VM-file reads, mode-0600 floor acceptance, epoch/digest checks,
symlinks in each tested path component, writable ancestors/files, nonroot
ownership, directories and nonblocking FIFO rejection. They explicitly test
the mode-1775 store parent while rejecting mutable/nonroot-owned store entries,
writable store descendants and symlinked entries.
The `floor::privileged_tests::` tests cover initialization, identical updates,
rotation, rollback/substitution, malformed/untrusted/symlink/FIFO state, concurrent
competing epochs, preparation failures and uncertain-commit recovery.
The actual CLI test spawns that immutable binary with a clean environment
containing only `LANG=C` and `TZ=UTC`. It checks initialization, identical updates,
advancement, rollback, unknown arguments/config fields, exact fixed statuses and
absence of synthetic output canaries.
Each test creates a fresh isolated directory below the provisioned fixture root.
No test creates the prerequisite marker or changes its process privileges.

For an external unprivileged read probe, provision both
`/var/lib/teeport-policy-vm-tests` and its `public-read` subdirectory as root-owned
mode 0755, leave `public-read/floor.json` absent, and set:

```text
TEEPORT_POLICY_VM_PUBLIC_FLOOR=/var/lib/teeport-policy-vm-tests/public-read/floor.json
```

The existing initialization/rotation test then publishes its final epoch-2
record at that fixed path, asserting root ownership, mode 0444 and a mode-0600
lock. After the test, the VM runner can execute:

```sh
runuser -u nobody -- cat /var/lib/teeport-policy-vm-tests/public-read/floor.json
```

The probe needs no additional ignored test and does not change the test process's
privileges. The production loader's ordinary read checks remain mandatory.

These tests do not require or spoof clock health. They do not turn a VM clock
failure into successful `InstalledPolicy::load`; live loading still fails closed
on unhealthy time. The ignored tests must be executed and reviewed separately
before privileged filesystem/durability qualification is claimed.
