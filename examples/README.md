# Deployment integration examples

These are reviewable integration inputs, not changes to another repository or
an installed host. No credentials, live inference, or automatic route enrollment
are involved.

The recorded package/build/local-lifecycle and stock-client engineering checks
have [revision-scoped offline PASS evidence](../docs/qualification/phase2.md).
This does not make these examples a tool-usable deployment or enroll a model.
The passing service VM includes real reboot/durable-floor denial; GPU tests
establish archived-signature partial denial, not fresh complete admission.
The full SDK fixture uses synthetic admission. The evidence is an aggregate of
separate component revisions, not one current whole-flake or independent-builder
result. No consuming host is configured or deployed by these examples.

## Ownership

| Owner | Public configuration |
| --- | --- |
| `nullcopy/infra` | Teeport input pin, host opt-in, immutable policy and verifier artifacts, durable floor, service resources |
| `nullcopy/dotfiles` | Stock OpenCode package pin, custom provider, explicit default/agent/compaction model routing |
| Operator | Independent route enrollment, accepted-risk review, interactive OpenCode account selection |

Teeport must run beside the OpenCode **server**, not only its remote UI.
The daemon has no account configuration. Use OpenCode `/connect`; its account
and conversation database remain trusted plaintext state owned by OpenCode.

## Infra wrapper

`infra/modules/teeport.nix` follows the local opt-in module and `specialArgs`
pattern in `nullcopy/infra`. Add a reviewed immutable Teeport flake revision to
that repository's inputs/lockfile, add `teeport` to the existing `specialArgs`,
and import the wrapper only on the intended OpenCode-server host.

Set `infra.teeport.enable`, `policyFile`, `runtimeFile`, `routes`, and
`attestationConfig` from the independently reviewed enrollment. Route selections
must name that policy's exact route identifiers and justified token estimator
and budgets. Do not copy a discovered quote into a trusted policy or replace a
missing pin with a placeholder. The wrapper neither opens the firewall nor
creates a reverse proxy.

Preserve `/var/lib/teeport-policy` across reboots and application rollbacks.
The root-only networkless updater initializes or monotonically advances the
public floor before the unprivileged daemon starts. A lower policy epoch or
same-epoch/different-digest rollback must leave the daemon stopped. Restore the
current reviewed policy; never delete the floor to make an old generation run.

The daemon needs outbound DNS/HTTPS for reviewed verification and inference.
Do not apply `PrivateNetwork` or loopback-only egress to the daemon. Each
one-shot verifier has a separate network-denied service and private framed IPC.
The shared `teeport.slice` bounds aggregate daemon and worker resources.
Runtime-enabled defaults reserve 3 GiB with `MemoryHigh` at 2.5 GiB. The checked
reservation adds 768 MiB to the foundation's 256 MiB schema-worker reservation:
one shared helper slot can therefore hold a full 1 GiB boot verifier. The runtime
must hold that slot across schema, full-boot, and GPU work, including cleanup. Separate
worker cgroups do not make their memory free. Smaller budgets require explicitly
reduced limits that still pass the complete reservation plus headroom arithmetic;
raising concurrency can also make 3 GiB insufficient.

### Explicit route-selection template (not enrolled)

`infra/enrolled-route.nix` is a host-module function with **required inputs**:
the reviewed public policy file, its exact route ID, reviewed token limits and
estimator, public runtime inventory and direct admission-worker configuration.
It exposes the selected route as `coder`; it does not leave an enabled daemon
with an empty selection or a disabled-only OpenCode catalog.

The function requires the explicit `legacy-operator-trusted-route-v1` profile.
Its required properties are `cpu`, `key_nonce`, `workload`, and `gpu_state`.
`cpu_gpu_relationship` and `confidential_serving_path` must remain visible
permitted unknowns; the GPU relationship scope is `operator_trusted`. This is
operator trust in the attachment and serving route, **not** cryptographic proof
of either. CPU signatures/TCB/debug rejection, fresh challenge/key binding,
independent workload reference pins, authenticated NVIDIA device state,
freshness, revocation, origin/TLS, encryption, limits, and dispatch/release
rechecks remain mandatory.

Each limited-profile policy route requires a closed `token_limits` object with
`context_tokens`, `input_tokens`, `output_tokens`, and
`token_estimator = "utf8-bytes-v1"`. Configured ceilings may only narrow those
approved policy values. The synthetic selected-route VM uses policy ceilings
32768/24576/8192 and a narrower 16384/12288/4096 configuration; these are contract
test values, not model approval. The estimator counts encoded system/transcript
UTF-8 bytes plus 256 framing tokens, and reserves output inside the context
ceiling. The strict `legacy-confidential-v1` policy rejects `token_limits`.

Pin `runtime.schema_launcher` to
`config.services.teeport.workers.schemaLauncher` and `schema_worker` to the
packaged schema binary. Pin `admission_launcher` to
`config.services.teeport.workers.admissionLauncher`, its worker to packaged
`teeport-admission-worker` as `admission_worker`, and `admission_config` to
`config.services.teeport.workers.admissionConfigFile`. These read-only module
values select framed socket clients, not direct verifier processes inside the
daemon's networked unit. The runtime inventory and launch records contain only
immutable public artifacts and exact-byte SHA-256 values.

`teeport.lib.mkAdmissionConfig { pkgs; worker; images; }` creates the closed
`teeport.admission-worker.v1` configuration. It contains only the packaged worker
digest and provisioned public image records, never a root-policy digest.
`teeport.lib.mkRuntimeInventory` takes `admissionLauncher`, `admissionWorker`,
`admissionConfig`, and `intelCollateral` in addition to schema pins and artifacts.
The resulting JSON is rendered inline as `[runtime]`; it is not an external
runtime-file API.

`teeport.lib.mkWorkerManifest` binds the reviewed launcher, worker, direct config,
configuration, and collateral exact-byte digests in `teeport.worker-manifest.v1`.
Pass the same direct configuration for `launcherConfig` and `configuration`.
The `collateral` bytes must equal the pinned `intel_collateral` bytes actually
supplied to the CPU/replay verifier, not a trust-bundle hash.
Enroll that public manifest's digest in the Intel/replay verifier
`claim_mapping_sha256` slots and include it as a `claim-mapping` runtime artifact.
Hashing only the worker does not authenticate its invocation. No helper
configuration may embed the digest of the root policy that references that
configuration/manifest; the policy is bound dynamically in each admission
context. An independent helper appraisal-policy identity is not the root
authorization policy's digest.

For the enrolled local GPU adapter, supply the public `nvidiaPackage`, its
production-purpose enrollment, and a separately reviewed appraisal subpolicy.
Pass a `gpuHelpers` array to `mkRuntimeInventory`, with each record containing
`enrollment`, `launcher`, `worker`, `configuration`, and `worker_socket`. The
module supports one GPU worker at `/run/teeport-workers/nvidia.sock`; pin its
launcher to `config.services.teeport.workers.nvidiaLauncher`, its worker to
`${nvidiaPackage}/bin/teeport-nvidia-offline`, and its configuration to
`nvidiaPackage.config`. The isolated unit has a 10-second wall limit and
2-second kill/reap grace, inside the aggregate slice.

`teeport.lib.mkGpuWorkerManifest { pkgs; enrollment; launcher; worker;
configuration; appraisalPolicy; workerSocket; }` emits the closed five-pin
`teeport.gpu-worker-manifest.v1` record. Select `kind = "nvidia-helper"`,
`format_version = "nvat-local-v2"`, `ipc_version = "appraisal-v2"`, and
`network_ids = []` in the reviewed GPU verifier profile. Its executable and
artifact digest identify the native worker, not the daemon. The trust-bundle
digest identifies enrollment bytes, and the claim-mapping digest identifies the
GPU manifest. Include enrollment as `trust-bundle`, launcher and worker as
`verifier`, and configuration, appraisal subpolicy, and manifest as
`claim-mapping` inventory artifacts. The subpolicy cannot depend on the root
policy or manifest that references it.

These pins authenticate tooling, not GPU security state. Current local
`appraisal.v2` cannot establish CC-On/DevTools-off or return a complete result;
partial appraisals must deny dispatch. A positive LocalNvat path requires a
separately reviewed complete protocol, independently approved official state
mapping and authentic matching fixtures; merely supplying enrollment files
cannot repair that software gate. The
[semantic request](../docs/qualification/glm-enrollment.md#gpu-state-candidates-and-precise-semantic-gap)
must cover every accepted production-RIM alternative. Four certificate pairs
also share one unresolved responder-status proof; the
[bounded revocation request](../docs/qualification/glm-enrollment.md#bounded-revocation-request)
requires applicable complete issuer CRL or independently covered noncircular
GOOD OCSP. Independent workload/build/custody/logging/worker-selection approval
remains mandatory. These are gates, not requests for additional permitted
unknowns.
Signed NRAS verification is a library
capability, not an operational token-acquisition path for this adapter. Neither
this wiring nor the limited route profile supplies missing GPU proof or a waiver.

Supply the public policy/artifacts from the independently reviewed enrollment,
not current endpoint discovery. This repository cannot invent the user's
approved measurements, image/config digests, reviewer provenance, collateral
validity, or helper identity. Missing inputs stop evaluation/startup; there is
no example quote promoted to trust, production fixture flag, skip-verification
option, or automatic policy enrollment. Policy presence and model-list
membership still do not imply fresh admission.

## Dotfiles provider and routing

`dotfiles/modules/opencode.nix` is an **attribute-set function**, not a second
Home Manager module. Import it into the existing `opencodeConfig` binding and
merge its result there. Keep the existing single writer of
`xdg.configFile."opencode/opencode.json"`; leave the separate `cli.json` owner and
unrelated MCP settings intact. Remove obsolete direct-provider model references
from that binding rather than enabling both routes as fallbacks.

Pass the enrolled local `routeAlias` and the route's reviewed **usable decoded**
`decodedLimits = { context = ...; input = ...; output = ...; }`. These are not
guessed upstream catalog limits: encrypted framing and complete transcript
overhead must fit Teeport's stricter limits. No key, Authorization header,
provider environment entry, third-party plugin, or database edit belongs in this function.

Import the function from the complete pinned Teeport source tree: it derives
the native V2 configuration from `tests/opencode/stock/opencode.json` and overlays
only the enrolled alias, display name and reviewed token limits. Its nine native
plugin directives disable the broad builtin tool set and separate OpenCode tools,
select only read/edit/write/shell, and disable Ollama/LMStudio/vLLM discovery.
Do not copy the module alone or merge back an implicit full tool catalog.
Custom/MCP tools require a separate effective-catalog audit. The
`deployment-examples` check decodes the rendered JSON with the pinned V2 `Info`
and executes the pinned resolver's pure builtin branch against its source
inventory; it performs no SDK sessions, tool execution, or HTTP.

The settings target unmodified OpenCode V2 2.4.3, source revision
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`. Keep the stock binary and SDK unpatched.
Do not assume the consuming repository's `pkgs.opencode` matches that pin:
check its effective source/version and run the stock schema/transport checks.
No unsupported retry-disable field is supplied. Teeport sends no automatic
inference retry, but OpenCode can retry ambiguous timeouts/transport loss as
new billable requests. Neither these timeouts nor project provider policy
eliminates that accepted residual risk.

The default, build, plan, general, explore, compaction, title, and summary routes
all select Teeport. Audit custom agents/commands, managed/global/project config,
existing session selections, and higher-authority policy as well. Project
provider policy is not a process sandbox; tools, MCP, web search, and other
applications can still send content independently.

## Sources consulted

The integration examples were checked against these read-only repository views:

- `nullcopy/infra`: its `flake.nix` uses a `specialArgs` attribute set and host
  imports; `modules/obscura.nix` uses `infra.<service>.enable`. No
  `modules/teeport.nix` exists at the inspected revision
  `a2cb6a832f7f47129cf65975fa84c223f7888b7e`.
- `nullcopy/dotfiles` revision
  `45f4d8c6a33c642562c5618cacca6ce2ee583980`: the module owns its
  `opencodeConfig` binding, the generated `opencode.json`, and separate
  `cli.json`. Resolve and review the current consuming revision before applying.

No consuming repository field beyond those inspected patterns is assumed.
