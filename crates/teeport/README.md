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

Artifacts are root-owned immutable Nix-store files, hashed over exact bytes.
The running immutable service executable must match the selected in-process
CPU, measured-boot and signed-GPU verifier artifact pins. Schema evaluation
uses the supervised networkless worker. Complete official OS-image material is
required. `utf8-bytes-v1` reserves one token per encoded UTF-8 byte plus 256
framing tokens; route token budgets remain independently reviewed public data.

TLS roots are JSON `{schema:"teeport.tls-roots.v1",
certificates_der_base64:[...]}`. Policy chooses exact HTTPS origins and paths
ending `/tee/attestation` and `/chat/completions`. No caller/evidence URL override
exists.

## Evidence and assurance

The per-request Venice evidence envelope contains exact `model`, `nonce`,
`signing_key`/`signing_public_key`, `intel_quote` (hex/base64), `event_log`,
`vm_config`, DCAP `collateral` object and signed inner NRAS `gpu_tokens`.
`nvidia_payload` may carry the token array as a JSON string. Boot fields and
collateral may instead be under `attestation`; ambiguous copies reject.
Provider booleans cannot authorize inference.

The production-root DCAP verifier authenticates collateral/quote, strict
UpToDate/non-debug state and full fresh challenge/exact-key REPORTDATA binding.
Official complete boot replay and OS-image verification precede exact policy
measurement matching. V2 binding without an authenticated attested channel denies.

GPU token verification uses pinned unmodified `jsonwebtoken 9.3.1` ES384.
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
