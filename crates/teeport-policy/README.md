# teeport-policy

Closed validation for `teeport.policy.v1` / `legacy-confidential-v1`.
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

Policy files must be root-owned regular files with no write bits. Every ancestor
must be root-owned and not group/other writable. Descriptor-relative traversal
rejects symlinks at every component. Artifact paths are immutable `/nix/store`
file paths, and their exact contents must match administrator-supplied digests.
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
roots. Custody profiles pin provider/release/TLS approval artifacts and finite
key lifetime. Serving profiles enumerate plaintext hops, measured identity
enforcement and protected forwarding/channel reviews. Source revisions are
nonzero lowercase 40- or 64-hex immutable revisions, not mutable tags.

Policies/profiles have a 1 MiB / depth-32 bound. The local artifact inventory has
at most 256 entries, 64 MiB per artifact and 256 MiB total. These local package
bounds do not replace evidence-acquisition limits.

## Admission integration boundary

There is no exported `VerifiedEvidence`, `AdmittedRoute`, proof constructor,
diagnostic-to-admission conversion or inference dispatch API. The lifecycle
framework is test-only scaffolding compiled exclusively under `cfg(test)`.
Distinct synthetic CPU, key/nonce, workload, GPU-state, CPU–GPU-relationship and
confidential-serving-path markers exercise invariants, not actual authentication.
No lifecycle handles or proof witnesses exist in production builds.

The test-only framework consumes handles and leases once. Dispatch and release
check context, account/request partition, key, challenge, evidence/verifier
identity, policy epoch/digest/generation, floor, clock health and cancellation.
Dispatch uses a maximum 60-second initial window. A separate fixed in-flight
lease uses at most 180 seconds and the remaining outer request budget, with all
required validity bounds strictly beyond its entire duration. Evidence expiry
cannot silently shorten that budget. Release does not reapply the initial
dispatch window, and expired/revoked/cancelled work cannot release output.

The actual authenticated GPU/relationship/worker verification bridge, atomic
runtime generation/cancellation coordination, durable deployment updater,
production transport/release integration and independent/live qualification
remain required. Structural approvals and private lifecycle fixtures do not
complete those gates.
