# Packaging and operations contract

This specifies the Rust/NixOS operating contract. Commands, options and flake
outputs below require implementation evidence in
[qualification](../qualification/phase2.md); examples are not deployment results.
Maps OPS-01–06, API-03–04, CRED-01–02, CONF-04, ATT-04–05,
QUAL-02–04 and DOC-01–03 to operational verification.

Teeport and the colocated OpenCode **server** share trusted plaintext memory.
Do not place Teeport beside only a remote OpenCode UI. Legacy Venice encryption
assumes Venice does not actively tamper; no plaintext, TEE-only or alternate
provider fallback is an acceptable recovery action.

## Assurance selection and delivery status

The production policy, not a request header or Nix escape hatch, selects
`legacy-confidential-v1` or `legacy-operator-trusted-route-v1`.
The latter explicitly trusts the remote operator for CPU–GPU attachment,
protected transport and actual complete gateway/worker routing; those claims
are unknown, not verified. Both require independent CPU authentication and
fresh exact-key/challenge binding, independently approved workload/custody
provenance, authentic fresh GPU appraisal/state and valid collateral/time.
Unknown GPU security-state mapping and incomplete revocation coverage still
deny inference. See [decision 0006](decisions/0006-limited-assurance-operating-contract.md).

Before installation, independently validate the public policy, approval records,
helper/trust inputs and selected profile; do not manufacture sample approvals.
Startup, diagnostics and qualification identify that profile and the permitted
unknowns without secrets. An operator-trusted route cannot be labeled a verified
complete serving path. Profile changes require a reviewed policy epoch and
restart; verification errors cannot select a weaker profile automatically.

Limited custody policy uses `teeport.key-custody-profile.v2` with
`maximum_observed_key_use_seconds`: a local authorization-use horizon, not a
remote key-age or rotation guarantee. The entire chosen lease must fit that
horizon from its fresh acquisition context and all other required validity
bounds. Do not relabel the legacy strict `maximum_key_lifetime_seconds`, infer
new issuance from a requote, or use a cache hit to refresh an old observation.
The [versioned key-use contract](decisions/0007-observed-key-use-horizon.md)
defines exact schema, timing and claims.

Package builds, controlled VM tests and stock-client setup do not need complete
serving-route proof or live inference. Report packageable engineering,
deployable-for-use limited-assurance MVP, offline qualification, live compliance
and actual deployment separately. An installable daemon with no approved usable
route is engineering progress, not deployable-for-use, ATT-08 success or
functional route qualification. This contract authorizes neither live calls
nor deployment on an existing host.

### Ready-for-use prerequisites

Before declaring deployable-for-use, supply and validate:

1. A reviewed `production` policy with exact-byte digest, current epoch/floor,
   explicit limited profile, an enabled route/model selection and valid finite
   token/resource budgets. No placeholder digests or design fixtures.
2. Independent approval artifacts for the declared OS, measured workload,
   immutable container/image revisions and key custody, with the policy's
   digest-addressed provenance records. Operator trust covers actual attachment
   and routing, not approval of an unreviewed workload.
   Approval must cover unestablished build, shared-key, plaintext/logging and
   worker-selection assertions; none is an additional permitted unknown.
3. Immutable verifier/helper artifacts and configuration, reviewed roots and
   authoritative adapter-specific state semantics, plus required CPU/GPU collateral,
   reference measurements and complete revocation coverage. Incomplete GPU
   appraisal or unknown required CC/DevTools state still prevents use. The local
   v2 protocol requires a reviewed complete-state protocol revision; a mapping
   approval alone cannot make it complete.
4. Positive route-specific evidence that the required admission checks can
   pass using those actual inputs. Configuration parsing, model listing,
   readiness and controlled synthetic dispatch cannot establish this.

A user can supply these reviewed public artifacts; the package need not invent
or embed them. Missing material must be listed with its precise policy record,
required artifact and review/validation action, and prevents a ready-for-use
claim. Fresh evidence and caller credentials remain per-request prerequisites,
not daemon-stored secrets. Unrun paid model/tool workflows are a separate live
compliance result, not an explanation that conceals missing usable configuration.
The [GLM enrollment dossier](../qualification/glm-enrollment.md) gives a finite
external-provider request for these approval boundaries. It does not require
one-hour remote key rotation under the limited local-use-horizon contract.

## CLI

```text
teeport --version
teeport serve --config PATH
teeport check-config --config PATH
teeport diagnose --config PATH [--model ALIAS] [--network] [--format json|text]
teeport advance-policy-floor --config PATH
```

No command accepts a key or conversation as an argument, environment setting or
configuration value. No inference subcommand is provided. Unknown flags fail;
`--help` is side-effect-free. Config paths are public paths, not credential
files. `serve` starts no listener until all config is validated.
`check-config` parses limits, URLs, policy structure and local public files
offline, without binding sockets, reading user credentials or contacting DNS.
It validates structure, not evidence authenticity or route admission.

`advance-policy-floor` is a root-only, offline deployment operation. It validates
the production policy's exact-byte digest and advances the root-owned epoch/digest
record described below; it never starts a listener or performs inference.
The unprivileged daemon cannot invoke a privileged update or write that record.

`diagnose` is offline by default. `--network` permits bounded public
DNS/TLS/collateral/verifier checks under production origin policy, but never
caller-account discovery or inference. A key-dependent evidence check reports
`not_checked:credential_required`; do not acquire a key from OpenCode's DB.
Diagnostics can produce `DiagnosticReport`, never `AdmittedRoute`, and cannot
seed a later admission cache. Missing required claims remain failures for
inference even if network diagnostics succeed.

Exit codes: 0 command completed (for check-config: structurally valid; diagnose:
all requested diagnostic checks completed without a failing finding), 2 invalid
CLI/config, 3 diagnostic policy/verification denial, 4 diagnostic unavailable or
incomplete, 1 internal/runtime failure. SIGINT/SIGTERM during serve performs
bounded cancellation and exits normally if cleanup succeeds. Successful
diagnostics explicitly state `inference_admission:not_evaluated`; never display
a universal `verified:true`. JSON diagnostics have `schema_version:1`,
`inference_admission:"not_evaluated"` and a `findings` array of fixed `check`,
`status` (`pass|fail|not_checked`) and `code` enums. No raw quote, URL query,
certificate dump, credential identifier or underlying error strings.
Reports also identify the selected `assurance_profile` and fixed
required/established/unknown property names. A diagnostic pass is never an
attachment, serving-route or inference-admission success by implication.

## Public configuration

Use strict UTF-8 TOML with unknown-key and duplicate-key rejection. No include
or substitution mechanism may read environment variables or secret files.
Top-level schema:

| Key | Type/default |
| --- | --- |
| `schema_version` | Integer, required exactly 1 |
| `listen` | Nonempty unique numeric socket-address array, default `["127.0.0.1:8787"]` |
| `policy_file` | Required absolute public policy-file path |
| `policy_sha256` | Required lowercase nonzero 64-hex SHA-256 of the exact installed policy bytes |
| `policy_epoch_floor_file` | Absolute public root-owned record path, default `/var/lib/teeport-policy/floor.json` |
| `runtime` | Optional closed inline table with `schema_version`, `artifacts`, schema pins, image records and the admission/collateral pins below; active routes require the complete verifier closure |
| `clock_health` | Exact supported value `linux-adjtimex`, default; no disabled/permissive mode |
| `routes` | Array of reviewed public route records, default `[]` |
| `limits` | Typed integer table, defaults from [local API](local-api.md#finite-limits) |
| `memory_budget_bytes` | Positive integer; schema-only default 2147483648, runtime-enabled default at least 3221225472 unless reduced limits satisfy the checked runtime reservation |
| `memory_headroom_bytes` | Positive integer, default 536870912 |

Each `routes` entry has only `alias`, `protocol`, `policy_route`, `context_tokens`,
`input_tokens`, `output_tokens` and `token_estimator`. Alias and policy route are
nonempty bounded identifiers (128 ASCII bytes, letters/digits/`-_.`), unique
within config; protocol is exactly `venice-legacy`. Limits are positive integers
with input/output <= context, constrained by local limits and the installed
policy's authenticated route `token_limits`. Local configuration may narrow,
not widen, each ceiling. The supported estimator is exactly `utf8-bytes-v1`,
not a path, script, URL or caller-selected tokenizer. The policy route resolves fixed
upstream origins/paths, approved measurements, evidence requirements, key
binding and revocation generation. Configuration cannot override these checks.
An unknown policy route or estimator makes config invalid. A valid empty route
set is ready but cannot infer, and is not a functional release.

Every limited-profile policy route requires the closed
[`token_limits` record](attestation-policy.md#route-token-limits).
`legacy-confidential-v1` rejects that field and supplies no reviewed token-limit
entries for active service configuration; its schema is unchanged.
Offline `check-config` and production startup derive ceilings from exact
installed policy bytes, not configuration echoed back as approval.

The estimator counts the exact encoded system instruction and normalized
transcript UTF-8 bytes, including history, tools, schemas, escaping and wrappers,
then adds exactly **256** framing tokens. This is conservative accounting, not
a provider-tokenizer claim. The estimated input must fit `input_tokens`;
requested `max_tokens` must fit `output_tokens`; their sum must fit
`context_tokens`. All additions and conversions are checked. An omitted
`max_tokens` uses the configured default narrowed to the effective route output
ceiling, and that entire default is reserved.

The request boundary enforces local narrowed budgets before acquisition. The
private admitted route retains the policy ceilings and checks the actual
protected transcript before encryption. Dispatch rechecks the installed policy
and counts retained by that transcript, not caller metadata or ciphertext size.
Neither hardware appraisal nor caller-supplied codec limits widens the budget.

No policy route is admitted without its independently approved provenance and
fresh profile-required evidence. Live qualification is a separate observed
result, not a prerequisite for package/daemon implementation or a fabricated
admission claim. Policy field details and cache invalidation authority belong to the
security/policy contract, not this module's arbitrary settings. Implementations
must not introduce a permissive `extraConfig`, raw upstream headers, arbitrary
URL override or `skipVerification` escape hatch.

Inert TOML template (no approved route or credentials). Replace the explicit
digest placeholder with the exact installed production policy digest; this
template deliberately does not pass production validation:

```toml
schema_version = 1
listen = ["127.0.0.1:8787", "[::1]:8787"]
policy_file = "/etc/teeport/policy.json"
policy_sha256 = "REPLACE_WITH_EXACT_POLICY_SHA256"
policy_epoch_floor_file = "/var/lib/teeport-policy/floor.json"
clock_health = "linux-adjtimex"
routes = []
memory_budget_bytes = 3221225472
memory_headroom_bytes = 536870912

[limits]
concurrent_requests = 4
queue_requests = 8
request_ms = 180000

[runtime]
schema_version = 1
artifacts = []
images = []
schema_launcher = { path = "/nix/store/REPLACE/schema-launcher", sha256 = "REPLACE_WITH_EXACT_LAUNCHER_SHA256" }
schema_worker = { path = "/nix/store/REPLACE/schema-worker", sha256 = "REPLACE_WITH_EXACT_WORKER_SHA256" }
admission_launcher = { path = "/nix/store/REPLACE/admission-launcher", sha256 = "REPLACE_WITH_EXACT_ADMISSION_LAUNCHER_SHA256" }
admission_worker = { path = "/nix/store/REPLACE/bin/teeport-admission-worker", sha256 = "REPLACE_WITH_EXACT_ADMISSION_WORKER_SHA256" }
admission_config = { path = "/nix/store/REPLACE/admission.json", sha256 = "REPLACE_WITH_EXACT_ADMISSION_CONFIG_SHA256" }
intel_collateral = { path = "/nix/store/REPLACE/intel-collateral.json", sha256 = "REPLACE_WITH_EXACT_COLLATERAL_SHA256" }
```

Publish reviewed route records separately with independently justified token
budgets. Do not copy guessed catalog sizes into an admitted route.

### Runtime inventory

The canonical service uses an inline `[runtime]` TOML table, not an external
runtime JSON file. It is optional for configurations without active routes;
configured inference routes require it. Parsing and offline checking do not
confer admission. No request, environment substitution or provider response
selects artifact paths, hashes, executables or trust anchors.

| Field | Exact record and purpose |
| --- | --- |
| `schema_version` | Required integer exactly 1 |
| `schema_launcher` | `{path,sha256}` for the immutable bounded schema launcher |
| `schema_worker` | `{path,sha256}` for the immutable schema compiler/validator worker |
| `admission_launcher`, `admission_worker`, `admission_config` | Each `{path,sha256}`; required for active routes, selecting the actual isolated admission launcher, `teeport-admission-worker` and direct configuration |
| `intel_collateral` | `{path,sha256}`; authentic provisioned Intel collateral, required for active routes and bound by the worker manifests |
| `gpu_helpers` | Optional array, default `[]`, at most 16 closed records containing `enrollment`, `launcher`, `worker`, `configuration` (each `{path,sha256}`) and `worker_socket`; exact local GPU package inputs described below; duplicate enrollment digests/socket paths reject |
| `images` | Array, default `[]`, of `{os_image_sha256,files}`; each file is `{name,artifact:{path,sha256}}`, with the exact names/material expected by the official image verifier |
| `artifacts` | Array of policy artifact records `{kind,sha256,path}`; every policy/profile reference must resolve by kind and exact digest |

Policy artifact `kind` is exactly one of `approval`, `trust-bundle`, `verifier`,
`claim-mapping`, `measurement-profile`, `key-custody-profile`,
`serving-path-profile`. The `kind` values are kebab-case, not Rust enum names.
The SHA-256 pins authenticate distribution of locally reviewed bytes; neither
a digest nor a well-formed record establishes independent approval or remote
hardware authenticity.

All referenced files are root-owned immutable Nix-store artifacts with
nonzero lowercase 64-hex exact-byte SHA-256 pins. The canonical loader bounds
schema executables and individual image files to 64 MiB, at most 16 images,
and aggregate image bytes to 100 MiB. Policy artifacts retain the policy
loader's closed-reference, count, size, path and ownership checks. Public does
not mean writable by a caller or the service account.

The service's initial CPU and signed-GPU verifier pins identify the immutable
running executable. Full CPU/boot replay is independently repeated by the
isolated admission worker, whose actual executable must match the measured-boot
verifier pin. This implemented boundary still needs candidate-specific
containment/package/VM qualification; no diagnostic reply can substitute for
the production exchange.

### Direct admission configuration and worker manifests

`runtime.admission_config` directly identifies a closed JSON record with exactly
`schema="teeport.admission-worker.v1"`, `worker_sha256` and `images`. Image
records use `{os_image_sha256,files:[{name,artifact:{path,sha256}}]}`.
Provision complete matching official images there; the admission worker does
not obtain them from provider-controlled paths or network fetching. The
launcher consumes this direct configuration, with no extra configuration-file
indirection and no root-policy digest embedded in it.

**Both** the Intel and measured-boot verifier's `claim_mapping_sha256` artifacts
must resolve to closed `teeport.worker-manifest.v1` records containing exactly
the schema field and these five pins:

- `launcher_sha256`
- `worker_sha256`
- `launcher_config_sha256`
- `configuration_sha256`
- `collateral_sha256`

Both manifests must match the actual selected closure. Direct configuration
means `launcher_config_sha256 == configuration_sha256 == admission_config.sha256`;
do not invent a second file or policy-hash cycle. Static identities are checked
before the listener starts. At admission, the private worker invocation and
exact collateral-input digest must also match; configured hashes alone do not
prove that an approved worker executed.

`BootBroker` passes bounded canonical quote, collateral, full event-log and VM
configuration bytes, trusted appraisal interval and exact invocation context
over private Runner IPC. No credentials or conversation are sent. The worker
independently authenticates Intel evidence and performs full official image/
replay verification, returning context-bound typed measurements. The reply
binds the exact request, input and executable/configuration digests. The
diagnostic worker is a different protocol and cannot supply those findings.
Kernel-enforced network denial precedes input. The launcher enforces the
1 GiB address-space cap; the broker bounds requests/replies to 8 MiB/1 MiB and
its execution to twenty seconds within the existing total verification budget.
Runner owns the shared `HelperSlot` through confirmed cleanup or quarantines
it if cleanup is uncertain; see the resource contract below.
Public-image scratch is fixed private volatile state, not a configurable path.

### GPU trust and evidence inputs

Policy selects the GPU adapter through the NVIDIA verifier's `format_version`:
`v1` or `nras-es384-v1` selects signed NRAS; `nvat-local-v2` selects the enrolled
raw-report appraiser. Unsupported formats deny. No response field selects an
adapter, and failure never automatically falls back to the other adapter.
`VerifiedGpu` remains mandatory for admission in either case.

#### Signed NRAS adapter

The signed NVIDIA verifier's `trust_bundle_sha256` resolves to an immutable
`trust-bundle` artifact with closed JSON schema `teeport.nras-keys.v1` and
`keys:[{kid,pem,not_before,expires_at}]`. The PEMs are independently approved
ES384 verification keys, not token-header-selected keys. The record has 1–8
unique key IDs and ordered whole-second UTC validity intervals.

Its `claim_mapping_sha256` resolves to a `claim-mapping` artifact with closed
JSON fields `schema="teeport.nras-claims.v1"`,
`issuer="https://nras.attestation.nvidia.com"`, `claims_version="4.0"`,
`cc_on_claim`, `devtools_off_claim`, `approval_sha256`. The two distinct claim
names must begin `x-nvidia-` and have independently reviewed actual signed
semantics for CC-On and DevTools-off. There are no default names or enrolled
mapping; syntactically acceptable names do not establish those meanings.
The referenced approval is a real independent review artifact, not a hash
invented to make an unqualified claim name pass configuration validation.

The selected signed adapter uses unmodified `jsonwebtoken 10.3.0`, ES384 and
explicit `aws_lc_rs,use_pem` features. It replaces the affected historical
9.3.1 snapshot; the [dependency record](dependencies.md#signed-nras-rust-source-review)
keeps both the advisory and exact source-review scopes.
The signed envelope adapter requires
signed inner NRAS `gpu_tokens`, directly or as a JSON token array in
`nvidia_payload`. Raw NVIDIA device reports are not signed appraisal tokens.
The current signed adapter supports 1–8 required devices; larger declared sets
deny rather than silently dropping devices.
Compatibility with actual provider payloads must be established before claiming
a usable route; the presence of `nvidia_payload` is not that evidence.
Signatures, approved issuer/key, nonce, device identities/count, RIM/report/
revocation findings, required security state and whole-lease validity remain
required. A missing token, absent independently approved mapping or unsupported
payload denies; there is no diagnostic conversion or GPU-state fallback.
An operational signed-NRAS path also needs an approved actual token-acquisition
contract and exact official EAT/device-set/aggregate semantics. Extracted device
tokens alone do not establish aggregate or CPU-attachment proof.

#### Enrolled raw-report adapter

The implemented local bridge sends raw `nvidia_payload.evidence_list` reports
to the enrolled appraiser, not to a JWT parser. The verifier has
`kind="nvidia-helper"`, `format_version="nvat-local-v2"`,
`ipc_version="appraisal-v2"` and `network_ids=[]`. Its `artifact_sha256` and
`executable` identify the native worker, not the daemon.
`trust_bundle_sha256` identifies the immutable
`teeport.nvidia.local-enrollment.v1` enrollment artifact, inventoried as
`trust-bundle`. Enrollment declares exact device identities; the count must
match the route's serving-device count, not the gateway's local GPU count.

The verifier's `claim_mapping_sha256` identifies a closed
`teeport.gpu-worker-manifest.v1` record containing exactly:

- `schema`
- `enrollment_sha256`
- `launcher_sha256`
- `worker_sha256`
- `configuration_sha256`
- `appraisal_policy_sha256`
- `worker_socket`

The manifest matches `runtime.gpu_helpers` package pins and the protected
`/run/teeport-workers` socket. Launcher/native-worker bytes are `verifier`
inventory artifacts; configuration and independently reviewed appraisal
subpolicy bytes are `claim-mapping` artifacts. All pins are nonzero exact-byte
SHA-256 digests. The subpolicy must not reference its enclosing manifest,
enrollment or policy and create a hash cycle. Offline checking validates these
inputs without opening the socket; serving also binds the enrolled broker.
See the [service interface](../../crates/teeport/GPU-WIRING.md) for exact
package/enrollment details; these pins do not establish security-state semantics.

Only complete authenticated findings matching nonce, exact evidence, enrolled
identities, helper, configuration, subpolicy and whole-lease validity could
construct a GPU proof. **Current `teeport.nvidia.appraisal.v2` cannot complete:**
it rejects CC-On/DevTools-off passes and `gpu_requirements_established:true`.
Accepted partial findings therefore deny before inference. Full local appraisal
requires a reviewed protocol revision, independently approved authoritative
semantics, authentic matching fixtures and every required report/RIM/responder
chain and revocation proof. A new mapping approval alone cannot enable it.
No operational route or current integrated GPU VM pass is established here.

#### CPU and origin inputs

The CPU evidence parser accepts supported nested `attestation.evidence`
boot inputs and consistent aliases. Provisioned `runtime.intel_collateral`
supplies the public bundle absent from the provider envelope; required
signatures, CRLs, validity and exact worker-manifest pins still apply to the
actual bytes. Route `quote_framing` is selected in policy, not inferred from
the response. See [decision 0008](decisions/0008-explicit-quote-envelope-framing.md).
HTTPS origin roots are a separate `trust-bundle` artifact with JSON
`{schema:"teeport.tls-roots.v1",certificates_der_base64:[...]}`; normal TLS and
policy origin/path checks remain mandatory.

### Provisioning checklist

1. Package the immutable daemon, schema and admission launcher/workers with their actual
   containment configuration; obtain exact-byte executable/artifact digests.
2. Provision the complete matching official OS-image files. The quote's image
   identifier is not the missing image material; runtime image fetching is
   forbidden. Required acquired Intel collateral must remain authentic/current.
3. Obtain independent workload/source/custody and declared-decryptor approval
   artifacts, the [profile-specific records](attestation-policy.md#profile-specific-workload-artifact-records)
   and their actual nested references. Limited may omit the authenticated
   serving-path record and use CPU/replay measurement plus custody review;
   neither permits fake attachment/channel/forwarding proof hashes or omitted
   declared-decryptor review. No endpoint self-report supplies those approvals.
4. Assemble the direct admission configuration, inline runtime inventory and
   both five-pin worker manifests. Validate actual executable/configuration/
   collateral identities and every referenced artifact before starting.
5. Supply the policy-selected GPU adapter's actual inputs. Signed NRAS requires
   independently approved keys, authoritative signed-claim mapping and genuine
   compatible appraisals plus the approved acquisition/aggregate contract.
   Local raw reports use the implemented enrolled bridge and exact package/
   enrollment/manifest/subpolicy pins. That bridge's current v2 protocol remains
   incomplete; a reviewed protocol revision and complete independently justified
   state/revocation findings are required, not just a mapping approval.
   CPU success does not satisfy GPU appraisal; neither adapter is a fallback.
6. Validate the production policy, floor, inventory and configured route; record
   candidate-specific admission-eligibility evidence before ready-for-use.

## Nix interface

The flake must expose `packages.x86_64-linux.teeport`,
`packages.x86_64-linux.default` (same derivation),
`devShells.x86_64-linux.default`, `devShells.x86_64-linux.qualification`,
`checks.x86_64-linux.*` and
`nixosModules.default`. The package installs `bin/teeport`, license and public
contracts. The lightweight default shell supplies pinned Rust 1.88, Cargo,
rustfmt, Clippy, Python and pkg-config for Rust and dependency/documentation
checks. The optional `nix develop .#qualification` shell additionally supplies
cargo-audit, nixfmt, QEMU, jq and curl. Heavy tool availability does not grade
package/module/VM execution; named flake checks retain their own evidence.
Pin nixpkgs, Rust toolchain, Cargo dependencies and check actions by immutable
revision/hash; keep `flake.lock` and `Cargo.lock` reviewed. Cryptographic and
attestation dependencies remain pinned and unmodified.

`services.teeport` module options:

| Option | Nix type | Default/validation |
| --- | --- | --- |
| `enable` | `bool` | `false` |
| `package` | `package` | Flake Teeport package |
| `settings.listen` | `listOf str` | `["127.0.0.1:8787"]`, runtime numeric-loopback validation |
| `settings.policyFile` | `path` | Required when enabled; public immutable policy only |
| `settings.runtimeFile` | `nullOr path` | Default `null`; public JSON inventory rendered into the daemon's inline `[runtime]` table, not a `runtime.file` daemon option |
| `settings.policyEpochFloorFile` | Absolute-path `str` | `/var/lib/teeport-policy/floor.json`; deployment-owned persistent public state, not copied into the store |
| `settings.routes` | `listOf` closed route submodule | `[]`; fields map exactly from TOML schema above, using snake_case route keys |
| `settings.limits` | Closed submodule of integers | Defaults from local API; positive except nonnegative queue |
| `settings.memoryBudgetBytes` | Positive integer | 2147483648 schema-only; runtime-enabled at least 3221225472 with default limits |
| `settings.memoryHeadroomBytes` | Positive integer | 536870912 |
| `resources.memoryHigh` | Positive integer bytes | Must remain below `memoryMax`; schema-only example 1610612736, runtime example 2684354560 |
| `resources.memoryMax` | Positive integer bytes | 2147483648 schema-only; runtime-enabled at least 3221225472 with default limits |
| `resources.tasksMax` | Positive integer | 128 |
| `resources.limitNOFILE` | Positive integer | 1024 |
| `resources.cpuQuotaPercent` | Positive integer | 200 |

Module generation converts the documented camelCase module keys to TOML keys,
includes `schema_version=1`, fixes `clock_health="linux-adjtimex"`, and computes
`policy_sha256` from the exact `policyFile` bytes. No digest override or caller
credential option exists.
The package/module integration must also provision the closed inline runtime
inventory with exact per-artifact pins, not arbitrary TOML/header injection or
environment expansion. All referenced schema executable/image/profile artifacts
belong to the retained deployment closure; public
approval data is not a caller credential. Module option names and generated
closure validation require candidate-specific evaluation.
Assert memoryBudgetBytes <= memoryMax, memoryHigh < memoryMax and that limits'
checked reservation plus headroom fits memoryBudgetBytes. CPU quotas constrain
throughput; deadline expiry under throttling must still fail closed.
The schema-only checked reservation includes 256 MiB for one active schema
worker and retains its 2 GiB memory-budget default. Runtime full-boot
verification needs a 1 GiB helper reservation. Schema, full-boot and external
GPU helpers share **one** actual process-wide `teeport_helper::HelperSlot`, so
runtime mode replaces that 256 MiB component with 1 GiB: it adds exactly
768 MiB (805306368 bytes), once, to the existing
checked reservation. It does not hide helper memory outside the service budget
or multiply concurrent helpers behind a single charged slot.

With `R_base` the existing schema-only reservation and `H` explicit headroom,
validate with checked integer arithmetic:

```text
R_runtime = R_base + 805306368
R_runtime + H <= memoryBudgetBytes <= MemoryMax
MemoryHigh < MemoryMax
```

Default runtime-enabled budgets and `MemoryMax` are at least 3 GiB
(3221225472 bytes); lower budgets require independently reduced limits that
actually satisfy the runtime equation, not omitted verifier charges.
Headroom remains explicit, normally 512 MiB. Aggregate `teeport.slice` accounting
must charge the daemon **and** externally managed worker units/descendants;
the daemon unit's `MemoryMax` does not automatically include those workers.
Apply the checked aggregate budget to the slice as well as the appropriate
per-unit limits. Worker units require `PartOf=teeport.service` and bounded
control-group stop/kill cleanup as restart/shutdown backstops. A daemon restart
must not make quarantined capacity reusable while old workers remain alive.

Runner owns the slot for schema/CPU calls; `SocketClient` owns the same slot for
GPU exchanges. Enrolled appraisal must not acquire a second guard. Reserve
before launch/exchange, not after evidence has reached a worker. Pre-launch
failures release the reservation. Once a GPU exchange starts, release only
after the trusted supervisor's exact cleanup confirmation **and EOF**, including
for an error or cancellation. Quarantine only uncertain cleanup, retaining the
reservation until process restart; a confirmed failure is not uncertainty.

The socket supervisor wrapper is a big-endian u32 payload length, that payload,
the exact eight-byte trailer `54 50 43 4c 00 00 00 01` (`TPCL` plus version 1),
then EOF. Zero payload with that exact trailer and EOF confirms cleanup after
failure/cancellation, never successful findings. Parse the trailer at the exact
frame boundary, not by searching payload or discarded bytes. EOF alone, reset,
missing/truncated confirmation or surplus bytes cannot establish cleanup.
The trusted wrapper may emit confirmation only after launcher/tree cleanup.
For socket-backed Runner calls the C client must strip this wrapper and restore
Runner's original nonempty u32-length-prefixed reply protocol; no helper JSON
schema changes. Inability to confirm cleanup must propagate reserved exit 125.

Runner likewise quarantines on trusted-launcher exit 125, signal termination or
unobserved cleanup. Other normal launcher statuses permit release only under
the trusted launcher contract: it returns normal worker status after reaping
the whole tree through `ECHILD`. A nonzero status still rejects the reply.
On cancellation/error Runner gives the supervisor one second to clean up
before forced direct-child kill/reap; expiry leaves cleanup uncertain and
capacity quarantined. The cgroup backstop handles eventual tree termination,
not an absolute userspace cleanup-latency guarantee. Dropping a future,
signaling a process or reaping only its direct child is not whole-tree proof.

The Rust resource contract is implemented by `10cff8b` and `5326316`. Matching
C supervisor/client packaging and final Nix/VM qualification remain pending.
Historical containment/socket VM results do not qualify this cleanup marker
end to end. Candidate VM/resource tests must demonstrate the equation, actual
slot/slice ownership, confirmation framing and restart cleanup, not just
configuration arithmetic.

Expose no global or OpenCode-user configuration mutation.

Credential-free bootstrap NixOS example:

```nix
{ inputs, ... }: {
  imports = [ inputs.teeport.nixosModules.default ];
  services.teeport = {
    enable = true;
    package = inputs.teeport.packages.x86_64-linux.teeport;
    settings = {
      listen = [ "127.0.0.1:8787" "[::1]:8787" ];
      policyFile = ./reviewed-policy.json;
      routes = [];
      limits.concurrent_requests = 4;
      limits.request_ms = 180000;
      memoryBudgetBytes = 3221225472;
    };
    resources.memoryHigh = 2684354560;
    resources.memoryMax = 3221225472;
  };
}
```

`reviewed-policy.json` is a separately validated public policy input, not a
credential or self-published workload approval. Its presence in the Nix store
is acceptable; secrets, secret paths and generated credential substitutions
are not. The policy must be a reviewed production policy; a design fixture is
not accepted by `serve`. An empty local `routes` selection disables inference
even with a valid production policy and cannot demonstrate a functional release.
This bootstrap example does not supply the inline runtime inputs or usable route
approvals and is not a complete ready-for-use configuration.

## Service confinement

Generate `teeport.service` with offline `ExecStartPre=teeport check-config`,
`ExecStart=teeport serve --config <public-store-path>`, `DynamicUser=true`,
`UMask=0077`, `NoNewPrivileges=true`, empty capability bounding and ambient sets,
`ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`,
`PrivateDevices=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`,
`ProtectKernelLogs=true`, `ProtectControlGroups=true`,
`RestrictSUIDSGID=true`, `RestrictRealtime=true`, `LockPersonality=true`,
`MemoryDenyWriteExecute=true`, `RestrictNamespaces=true` and
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`.
Use a tested `SystemCallFilter=@system-service adjtimex` with only documented
dependency-required adjustments; VM tests must validate verifier subprocesses,
threading, DNS and TLS rather than blindly adding syscall exceptions.
The daemon invokes raw `SYS_adjtimex` with `modes=0` through `libc::syscall`
on the qualified `x86_64-linux` target. The glibc `adjtimex` function is not
used because it routes through the denied `clock_adjtime` syscall. Do not use the
`ProtectClock` shortcut, which blocks that syscall together with clock setters.
The empty capability sets deny `CAP_SYS_TIME`, so kernel-enforced time changes
remain forbidden; explicitly deny `clock_settime`, `clock_settime64`,
`settimeofday`, `clock_adjtime` and `clock_adjtime64`, and keep RTC devices hidden.
No production code path requests a nonzero `adjtimex` mode. VM checks must
observe the raw `adjtimex` syscall, prove the read-only query works, and prove
attempts to adjust host time fail. The broad clock grouping is source-visible
in systemd's [clock syscall group](https://github.com/systemd/systemd/blob/v257/src/shared/seccomp-util.c#L437-L447);
qualify it against the pinned deployment systemd version.
No raw socket, host device, SGX/TDX device or privileged local attestation access
is required for remote quote verification.

The daemon has no StateDirectory, CacheDirectory, home, persistent writable
application path, credential loader or environment secret. If dependencies require
scratch space it is bounded private volatile memory/filesystem space, never
prompt/key persistence; validate that libraries do not create caches/crash dumps.
Use `LimitCORE=0`, system coredump policy that does not collect this unit, bounded
`MemoryHigh`, `MemoryMax`, `TasksMax`, `LimitNOFILE`, `CPUQuota`, `TimeoutStopSec=10s`,
`KillMode=control-group` and `Restart=on-failure` with `RestartSec=5s`,
`StartLimitIntervalSec=60s`, `StartLimitBurst=3`. Port 8787 needs no capability.

Do **not** use `PrivateNetwork=true` or a loopback-only `IPAddressAllow` rule:
the service needs outbound DNS, HTTPS inference, collateral and verifier access.
Application origin/address validation is mandatory; additional firewall rules
must preserve reviewed outbound DNS/TLS. The module opens no firewall port and
never publishes loopback through a reverse proxy. Test IPv6 explicitly; no
wildcard bind fallback if IPv6 is unavailable. Disable unconfigured ambient
proxy behavior inside the HTTP client even if the unit inherits proxy variables.

## Observability and secret handling

Operational records are limited to local random request ID, fixed stage/error
codes, policy generation, aggregate counts, durations and bounded byte counts.
No request/response bodies, prompts, tool data, outputs, upstream error bodies,
credentials or credential fingerprints; no raw evidence. Do not use derived
Debug/Display on secret-bearing requests, HTTP clients or errors.
Map HTTP/TLS/parser/verifier errors to enums **before** tracing/formatting;
library errors can contain URLs, response bodies or headers. Disable wire logs,
HTTP middleware payload tracing, diagnostic body dumps and panic hooks that
format requests/locals. No telemetry exporter receives content.

Do not enable RUST_BACKTRACE, HTTP trace logging, memory dumps or debugger
captures against real sessions for troubleshooting. Bound journal emission and
rate-limit repetitive denial messages without logging input. Audit tests must
inject synthetic sentinels into key/content/error paths, inspect journal,
stderr, panic/error output and writable paths, and find none retained.
No secrets in shell history/argv, Nix expressions, derivations, store paths,
fixtures or CI artifacts. OpenCode retains its own trusted credentials/history;
these rules do not imply the OpenCode database is ephemeral.

## Lifecycle and recovery runbook

Health `/healthz` means process liveness; `/readyz` means initialized resources.
Neither is per-model admission. A ready service can reject every request because
evidence expired or policy denies. Model list membership is also not fresh
credential-scoped admission. Monitor the distinction, not a universal green
verification indicator.

| Failure | Safe recovery |
| --- | --- |
| Invalid config/start failure | Run offline check-config; correct public schema/limit/origin error and restart. Never loosen admission to restore readiness. |
| Missing/invalid account | Use OpenCode `/connect` and activate the intended account. Do not insert a daemon key or edit SQLite. |
| Expired evidence/collateral | Reacquire under fresh challenge and deadline; deny while unavailable. No stale-on-error trust extension. |
| DNS/TLS/verifier outage | Restore reviewed connectivity/trust roots; inspect sanitized diagnostic enums. Do not disable TLS, redirects or verification. |
| Unknown/revoked measurement or key | Suspend route, obtain independently reviewed policy/key provenance. Discovery cannot approve it. |
| Capacity/context/response bound | Reduce request/schema/output sizes or review resource/token budgets; no truncation or unlimited mode. |
| Ambiguous send/timeout/cancel | Inform operator that generation/spend may have occurred; consult aggregate billing outside logs before intentional retry. |
| Crash/OOM | Mark unready, bounded restart, inspect content-free resource metrics; no core dump. Lost in-memory caches require fresh verification. |

Teeport never retries inference. Stock pinned OpenCode can automatically submit
a separate request after lost headers/timeouts, replay loss or continuation.
Retry hints cannot prevent all such requests; duplicate charges and repeated
client/tool activity are accepted residual risks. Each new request requires
fresh admission. Do not promise exactly-once execution, infer deduplication
from matching bodies, or modify OpenCode to meet this operating contract.
Use aggregate account/budget limits and explicit synthetic attempt ledgers
for authorized testing; do not retry automatically from recovery scripts.

Configuration/policy updates use validate-then-restart, not partial hot reload.
Validate candidate public config offline, stop admissions, cancel active work,
replace policy/config atomically and restart. Every policy generation/key
rotation invalidates affected caches; no admission survives restart. A dispatch
must still recheck its handle at the send boundary.

Rollback is not permission to reapprove a revoked workload. Preserve the
security contract's revocation floor and independently reviewed deny set outside
any older application generation; deployment validation must refuse a policy
below that floor. An older binary unable to enforce the current policy must
remain stopped. NixOS generation rollback therefore requires policy review and
may restore only the executable, not superseded authorization. Precise policy
provenance/revocation mechanisms are owned by the security contract; absent
those controls, rollback qualification is blocked.

The module installs a separate root-owned oneshot `teeport-policy-floor.service`,
required before the daemon, running `teeport advance-policy-floor` with the
generated public configuration. Its persistent `StateDirectory=teeport-policy`
contains only the public floor record, never credentials or conversations.
The record is closed JSON with `schema_version:1`, positive integer `epoch`, and
`policy_sha256` (64 lowercase hex). Updating it requires a trusted regular file,
root ownership, no group/other write permission, symlink-safe file operations,
exclusive locking, and durable atomic replacement.

An absent record can be initialized only by this root-owned deployment operation.
Lower epochs fail; the same epoch with a different policy digest fails; a higher
reviewed epoch atomically advances both fields. Software rollback cannot lower
it. `serve` requires its policy epoch and exact-byte digest to match the current
record at startup, dispatch and release. Missing, malformed, changed or unreadable
state denies/cancels inference; it is never repaired by the daemon.
The updater has no network access. Tests cover concurrent updates, symlinks,
permission errors, interrupted replacement, same-epoch substitution and rollback.

## Build, development and verification

Run from the repository root; record missing outputs as blocked:

```sh
nix develop
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
nix flake check --no-update-lock-file
nix build .#teeport --no-update-lock-file
git diff --check
```

These checks run without live inference or credentials. Missing outputs are
blocked checks, not passing results.

CI must validate every example and link, strict TOML/module schema, limits and
credential-free Nix evaluation offline; pin validation tools/actions. Initial
advertised target is only `x86_64-linux` NixOS. Require a clean package build and
NixOS VM tests covering unprivileged UID, v4/v6 binding, Host/Origin/auth failures,
resource limits, no persistence/log leakage, outbound DNS/TLS fixtures,
shutdown/cancellation, restart, policy rotation/expiry/rollback denial and zero
inference on admission failure. VM fake origins use test-only transport, not a
production switch that disables SSRF checks.

A lockfile is not reproducibility evidence. Rebuild the exact derivation and
all advertised outputs on two independent clean builders with substituters
disabled for the compared builds; compare actual output NAR hashes/bytes and
record builder/toolchain/input revisions. Investigate nondeterminism rather than
equating derivation equality with output equality. Record clean-build and VM
results separately from independent rebuild comparison. Dependency updates
require the same tests and separate crypto/attestation review.

Release evidence must identify candidate commit, lockfiles/toolchain, policy,
assurance profile, platform, exact stock OpenCode pin, route qualification,
operator-trusted unknowns and sanitized test summaries.
A separate reviewer grades all mandatory requirements; skipped/unrun/blocked
checks are not passes. Live synthetic testing requires explicit aggregate
request/token/cost budgets including ambiguous sends and OpenCode retries.
