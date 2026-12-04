# teeport

`teeport serve --config PATH` runs the bounded loopback HTTP service.
`check-config`, `diagnose`, and root-only `advance-policy-floor` use the same
public configuration. No command accepts a credential or conversation.

## Public runtime inputs

The optional closed `[runtime]` table contains:

- `schema_version = 1`.
- `artifacts = [{kind, path, sha256}]`, with policy inventory kinds `approval`,
  `trust-bundle`, `verifier`, `claim-mapping`, `measurement-profile`,
  `key-custody-profile`, `serving-path-profile`.
- `schema_launcher` and `schema_worker`: `{path, sha256}` records.
- `images = [{os_image_sha256, files}]`; each file is `{name, artifact}`, with
  `artifact = {path, sha256}`.
- `admission_launcher`, `admission_worker`, `admission_config`: immutable
  `{path, sha256}` records for the isolated full-boot verifier.
- `intel_collateral`: immutable public collateral input, required for routes.
- `gpu_helpers`: immutable local NVIDIA enrollment/package/socket records.
  See `GPU-WIRING.md` for the exact policy and deployment contract.

Artifacts are root-owned immutable Nix-store files, hashed over exact bytes.
The running immutable service executable must match the selected in-process
CPU and signed-GPU verifier artifact pins. The measured-boot verifier pin must
match the actual isolated admission worker. Schema and full-boot verification
share the Runner's one process-wide helper slot through child cleanup.
Runtime-enabled configurations reserve 768 MiB beyond the foundation's 256-MiB
schema slot, plus explicit headroom; insufficient budgets fail
`runtime_memory_budget`. Complete official OS-image material is required in the
admission worker's configuration. Limited policy routes require closed
`token_limits` with independently reviewed context/input/output ceilings and
`token_estimator: "utf8-bytes-v1"`. Configuration cannot widen those ceilings.
The estimator reserves one token per encoded system-plus-transcript UTF-8 byte,
256 framing tokens, and the full requested output. The protected transcript is
checked before encryption and at dispatch. See `TOKEN-LIMITS.md`.

TLS roots are JSON `{schema:"teeport.tls-roots.v1",
certificates_der_base64:[...]}`. Policy chooses exact HTTPS origins and paths
ending `/tee/attestation` and `/chat/completions`. No caller/evidence URL override
exists.

## Evidence and assurance

The per-request Venice evidence envelope contains exact `model`, `nonce`,
`signing_public_key`, `intel_quote` (hex), nested boot inputs under
`attestation.evidence`, and the raw NVIDIA report JSON string `nvidia_payload`.
Supported duplicate aliases must agree. Venice supplies no Intel collateral;
the immutable provisioned bundle is mandatory and provider overrides reject.
Provider booleans and custody/source annotations cannot authorize inference.
The signed NRAS verifier remains separate in the attestation library. The Venice
adapter does not invent token fields or fall back after local failure.

The production-root DCAP verifier authenticates collateral/quote, strict
UpToDate/non-debug state and full fresh challenge/exact-key REPORTDATA binding.
Official complete boot replay and OS-image verification precede exact policy
measurement matching. V2 binding without an authenticated attested channel denies.

GPU token verification uses pinned unmodified `jsonwebtoken 10.3.0` ES384 with
its explicit AWS-LC cryptographic backend.
Key artifacts use `schema:"teeport.nras-keys.v1"` and
`keys:[{kid,pem,not_before,expires_at}]`. Claim mappings use
`schema:"teeport.nras-claims.v1"`, official NRAS `issuer`,
`claims_version:"4.0"`, `cc_on_claim`, `devtools_off_claim`, and independent
`approval_sha256`. There are **no default CC/DevTools names or enrolled mapping**.
Mapped names require independently reviewed actual signed-claim semantics;
secure-boot/debug values alone do not establish them. Signature, nonce,
report/RIM/OCSP state and full lease validity remain mandatory.

The strict profile remains strict. `legacy-operator-trusted-route-v1` permits
only CPU-GPU attachment and complete serving path as unknown under explicit
operator trust. It does not waive workload approval or mandatory GPU state.
No production approval, complete GPU mapping, or admitted live route is shipped.
A build or synthetic test is not authentic route qualification.

Production inference accepts only single-use typed policy capabilities. HTTPS
has bounded framing, checked public DNS addresses, explicit roots, no ambient
proxy, redirects, decompression or retry. All accepted content is encrypted;
complete parsing, decryption, codec/schema checks, finite serialization and
fresh policy/floor/clock/cancellation/lease checks precede release. Permits and
lease checks remain held through replay. Legacy assumes honest Venice.

Operational output uses fixed codes. Credentials, input/output and upstream
error bodies are not logged or persisted. Image scratch contains public image
material only in the unit's private volatile temporary directory.

## Offline checks

```sh
cargo check --locked -p teeport --all-targets
cargo test --locked -p teeport
cargo test --locked -p teeport-policy
cargo test --locked -p teeport-acquisition
```

Actual schema/tool tests require immutable launcher/worker artifacts and a
qualified Linux sandbox. Private test authorization is absent from production
builds and is not authentic hardware evidence.

### Isolated full boot

The separate `teeport-admission-worker` protocol is
`teeport.admission-worker.v1`, not the diagnostic worker's protocol. Its closed
immutable configuration has `schema`, `worker_sha256`, and `images`; image records
use the public format above. The private one-shot request binds exact quote,
collateral, log, VM configuration, trusted appraisal interval, configuration and
worker/launcher fingerprints. The result additionally binds the exact request
digest. The worker independently authenticates the CPU and runs full official
image/replay verification, returning only typed measurements. Diagnostics cannot
enter this broker. Kernel-enforced network denial is installed before input;
the launcher enforces the 1-GiB address-space bound, finite CPU/deadline and
descendant cleanup. Scratch contains only public image material.

Both Intel and measured-boot `claim_mapping_sha256` artifacts select a closed
`teeport.worker-manifest.v1` record with `launcher_sha256`, `worker_sha256`,
`launcher_config_sha256`, `configuration_sha256`, and `collateral_sha256`.
The launcher uses the direct configuration, so both configuration digests are
identical. Static pins are checked at startup; actual invocation and collateral
pins are checked at admission. Worker configuration contains no policy digest.

Route `quote_framing` defaults to `exact`. Explicit `venice-zero70-v1` supports
only v4 TDX TD10 with exactly 70 zero bytes after the decoder-declared complete
quote. Strict decode/re-encode equality and production-root QVL authentication
still apply to the original inner slice. No format trials or arbitrary padding
stripping occur. Canonical quote and acquisition-envelope digests are separate;
CPU and boot verification use the same canonical quote.

The provider parser accepts nested `attestation.evidence` boot inputs and checks
duplicate aliases for consistency. Provisioned collateral supplies the public
bundle absent from the provider envelope; signatures, CRLs, validity and exact
manifest pins are still mandatory. Raw `nvidia_payload.evidence_list` reports go
through the policy-selected enrolled local appraiser, not invented signed NRAS
tokens. Only complete authenticated findings can create a GPU proof. Missing
responder revocation or authoritative CC/DevTools mapping denies before inference.
No positive production route or workload/custody approval is enrolled here.

Limited routes require `serving_devices: {"gpu_count": 1..256}` in policy.
That declared serving count, not the CPU VM's local count, drives GPU appraisal.
The `teeport.measurement.cpu-replay.v1` profile permits local
`expected_gpu_count=0` for a gateway while retaining exact full boot/configuration
checks. It omits invented GPU-binding/KMS fields. Workload and v2 custody reviews
remain mandatory; an absent/null serving-path profile means unknown authenticated
attachment/path, not success. Strict profile schemas and requirements remain
unchanged.

### SDK socket fixture

The ignored library test `socket_fixture::sdk_server` starts the actual local
service parser/runtime on `127.0.0.1:8787` and an independent encrypted HTTP
upstream fixture. It is compiled only into the test executable. Supply
`TEEPORT_TEST_SCHEMA_LAUNCHER`, `TEEPORT_TEST_SCHEMA_WORKER` and
`TEEPORT_SDK_PLAN_PATH`. The closed plan has `schema_version:1`, `aliases`, and
`generations`. Each generation has `alias`, `tool_round` (number of historical
tool-role messages), optional `request_contains`, and `output` (the actual
serial codec text/call object). Each request must select exactly one generation,
and every generation is single-use. The test counts evidence GETs separately
from encrypted inference POSTs and completed local replays. The optional
`TEEPORT_SDK_RESULT_PATH` receives sanitized counts only. The fixture completes
after all planned releases, within 180 seconds. This tests runtime plumbing,
not authentic CPU/GPU admission.
