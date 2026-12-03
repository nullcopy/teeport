# Teeport daemon

`teeport` provides the loopback HTTP/1.1 API, bounded request ownership, fresh
evidence acquisition, policy admission, HTTPS legacy inference and buffered local
JSON/SSE replay. It has no stored Venice credential, conversation database,
automatic inference retry, plaintext fallback or tool executor.

```text
teeport --help
teeport --version
teeport check-config --config /etc/teeport/config.toml
teeport diagnose --config /etc/teeport/config.toml --format json
teeport serve --config /etc/teeport/config.toml
teeport advance-policy-floor --config /etc/teeport/config.toml
```

All configuration paths are absolute public administrator-controlled paths.
Unknown/duplicate flags and secret arguments are rejected. The floor command is
root-only, offline and initializes an absent floor or advances an existing one
without rollback/substitution. The daemon cannot initialize or repair that floor.
Diagnostics do not read caller credentials, probe an account, create admission
handles or perform inference. Credential-dependent evidence remains
`not_checked:credential_required`, with exit 4. `--network` does not bypass that
requirement.

## Runtime inventory

The foundation configuration adds one optional closed table:

```text
[runtime]
file = "/nix/store/<immutable-artifact>/runtime.json"
sha256 = "<SHA-256 of exact runtime.json bytes>"
```

The daemon requires that inventory. Its closed JSON format is
`schema:"teeport.runtime.v1"` with these fields:

| Field | Meaning |
| --- | --- |
| `schema_launcher`, `schema_worker` | Pinned immutable schema helper files |
| `cpu_collateral` | Pinned immutable Intel collateral JSON |
| `attestation_helper` | `launcher`, `worker`, `launcher_config`, `configuration`, each pinned |
| `images` | OS-image records `{os_image_sha256, files:[{name, artifact}]}` |
| `artifacts` | Policy inventory records `{kind, sha256, path}` |

A pinned file is `{path, sha256}`. Policy artifact kinds are kebab-case:
`approval`, `trust-bundle`, `verifier`, `claim-mapping`, `measurement-profile`,
`key-custody-profile`, `serving-path-profile`. The helper configuration uses the
existing attestation-worker public payload and points to the actual
`teeport-admission-worker` executable. Helper images/collateral are independently
checked against that pinned configuration; daemon inventory does not replace
helper verification.

TLS trust-bundle artifacts use closed JSON
`{schema:"teeport.tls-roots.v1", certificates_der_hex:[...]}` with at most eight
explicit DER roots. The exact bundle digest must match the route's network pin.
There is no system-root, insecure-TLS, proxy, redirect or URL-override option.
Operation paths are fixed to `/api/v1/tee/attestation` and
`/api/v1/chat/completions` under the policy's Venice origin.

`check-config` checks immutable file ownership, digests, closed configuration,
policy artifacts, helper configuration, image material and memory bounds without
opening listeners, contacting DNS or performing inference. It does not establish
live evidence freshness. `serve` additionally loads the installed production
policy under healthy host time and its exact live deployment floor.

One process-wide service worker slot bounds schema and attestation helper work,
including a cancelled blocking caller until the child is killed/reaped.
Inventory validation reserves another 768 MiB beyond the foundation's 256 MiB
schema-helper allowance for the 1 GiB isolated attestation worker. The default
request limits require a budget of at least 3 GiB with the default headroom;
the structural 2 GiB foundation default is insufficient for this runtime.
Daemon-retained TLS bundle bytes are capped at 16 MiB.

## Admission and release

Policy generates each fresh challenge and unique acquisition. Moving it into
the credential-owned acquisition context prevents rebinding it to another key.
The isolated pinned worker authenticates Intel evidence and complete official
OS-image/event-log measurements. Policy matches the exact inference key and
challenge and independently selected immutable workload profiles. Worker
executable fingerprints must match both the route's Intel and replay verifier
pins. Diagnostic replies cannot enter this path.

Both verifiers' `claim_mapping_sha256` artifacts are closed
`teeport.worker-manifest.v1` records with `launcher_sha256`, `worker_sha256`,
`launcher_config_sha256`, `configuration_sha256` and `collateral_sha256`.
Policy retains those exact authenticated manifest bytes and matches the complete
actual invocation identity. A different launcher cannot fabricate a worker
result merely by naming the approved worker hash.

The adapter supports `legacy-address-nonce-v1`. Unsupported attested-TLS
bindings are rejected at configuration/target resolution. `utf8-bytes-v1` is the
supported conservative estimator: encoded transcript UTF-8 bytes plus 1024
framing tokens, with the requested output allowance reserved separately.
Qualification must justify that upper bound for the selected model.
Each assumed-profile policy route has closed `token_limits` containing
`context_tokens`, `input_tokens`, `output_tokens` and
`token_estimator:"utf8-bytes-v1"`. Daemon configuration may only narrow those
approved caps. Admission independently checks the complete encoded transcript,
framing allowance and reserved output against the policy caps.

An admission binds model, endpoint, protocol, key, evidence, policy and opaque
request/credential context. The handle is non-cloneable and single-dispatch.
Its dispatch check runs at the first actual plaintext HTTP socket write after
TLS establishment, and every subsequent write/flush rechecks the fixed lease.
Only complete HTTP/SSE parsing, decryption, semantic validation and finite local
serialization produce output. Every local socket-write poll rechecks clock,
floor, request liveness and the fixed lease; no release boolean spans an await.
The initial dispatch window is not reapplied during a legitimate longer
generation.

There is no hot reload. A 100-ms floor/clock watcher invalidates active runtime
contexts on observed policy/time failure; dispatch and release independently
check the floor. Policy changes require validate-then-restart. SIGINT/SIGTERM
closes intake and all local/upstream futures, cancels worker flags, and bounds
cleanup. Neither transport closure nor cancellation guarantees remote generation
or billing stops.

## Qualification and unknown properties

The implementation's `legacy-route-assumed-v1` explicitly enumerates unknown GPU
state, CPU–GPU attachment, confidential onward serving, container-image
enforcement, key custody and KMS-root authentication. It does not call these
verified, substitute diagnostic GPU results, or accept them under
`legacy-confidential-v1`. Deployment approval of this complete unknown-property
set is a separate gate; parser support is not that approval.
Exact weights, per-request GPU execution, post-observation continuity and legacy
authenticated exchange also remain unknown. Policy requires the complete
`ASSUMED_UNKNOWN_PROPERTIES` set and diagnostics reports that same fixed set.

No live route, measurement provenance, full positive OS-image bundle or current
key/quote pair is invented or shipped by this component. An independently
reviewed production policy and workload artifacts are required. Tests' private
authorization callbacks exist only inside `cfg(test)` modules; the public
inference API always requires a real policy handle.

Offline tests exercise actual local HTTP sockets, controlled CA-rooted HTTPS
sockets, encrypted wire bodies, strict framing, decryption, codec validation,
JSON/SSE equivalence, denial-before-send and no-retry failures. These tests are
not live route qualification, independent acceptance, OpenCode qualification or
NixOS helper-sandbox verification. Required isolated/VM/live tests remain
separate gates.
