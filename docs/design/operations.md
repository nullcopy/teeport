# Packaging and operations contract

This specifies a target Rust/NixOS implementation. Commands, options and flake
outputs below are required interfaces, not claims that binaries or modules
already exist. Maps OPS-01–06, API-03–04, CRED-01–02, CONF-04, ATT-04–05,
QUAL-02–04 and DOC-01–03 to operational verification.

Teeport and the colocated OpenCode **server** share trusted plaintext memory.
Do not place Teeport beside only a remote OpenCode UI. Legacy Venice encryption
assumes Venice does not actively tamper; no plaintext, TEE-only or alternate
provider fallback is an acceptable recovery action.

## CLI

```text
teeport --version
teeport serve --config PATH
teeport check-config --config PATH
teeport diagnose --config PATH [--model ALIAS] [--network] [--format json|text]
```

No command accepts a key or conversation as an argument, environment setting or
configuration value. No inference subcommand is provided. Unknown flags fail;
`--help` is side-effect-free. Config paths are public paths, not credential
files. `serve` starts no listener until all config is validated.
`check-config` parses limits, URLs, policy structure and local public files
offline, without binding sockets, reading user credentials or contacting DNS.
It validates structure, not evidence authenticity or route admission.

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

## Public configuration

Use strict UTF-8 TOML with unknown-key and duplicate-key rejection. No include
or substitution mechanism may read environment variables or secret files.
Top-level schema:

| Key | Type/default |
| --- | --- |
| `schema_version` | Integer, required exactly 1 |
| `listen` | Nonempty unique numeric socket-address array, default `["127.0.0.1:8787"]` |
| `policy_file` | Required absolute public policy-file path |
| `routes` | Array of reviewed public route records, default `[]` |
| `limits` | Typed integer table, defaults from [local API](local-api.md#finite-limits) |
| `memory_budget_bytes` | Positive integer, default 2147483648 |
| `memory_headroom_bytes` | Positive integer, default 536870912 |

Each `routes` entry has only `alias`, `protocol`, `policy_route`, `context_tokens`,
`input_tokens`, `output_tokens` and `token_estimator`. Alias and policy route are
nonempty bounded identifiers (128 ASCII bytes, letters/digits/`-_.`), unique
within config; protocol is exactly `venice-legacy`. Limits are positive integers
with input/output <= context, constrained by local limits and the policy's
reviewed route. `token_estimator` names a pinned, reviewed estimator ID from the
build manifest, not a path, script or URL. The policy route resolves fixed
upstream origins/paths, approved measurements, evidence requirements, key
binding and revocation generation. Configuration cannot override these checks.
An unknown policy route or estimator makes config invalid. A valid empty route
set is ready but cannot infer, and is not a functional release.

No shipped policy route is admitted until its separate provenance and live
gate pass. Policy field details and cache invalidation authority belong to the
security/policy contract, not this module's arbitrary settings. Implementations
must not introduce a permissive `extraConfig`, raw upstream headers, arbitrary
URL override or `skipVerification` escape hatch.

Example bootstrap TOML (no approved route or credentials):

```toml
schema_version = 1
listen = ["127.0.0.1:8787", "[::1]:8787"]
policy_file = "/etc/teeport/policy.json"
routes = []
memory_budget_bytes = 2147483648
memory_headroom_bytes = 536870912

[limits]
concurrent_requests = 4
queue_requests = 8
request_ms = 180000
```

Publish reviewed route records separately with independently justified token
budgets. Do not copy guessed catalog sizes into an admitted route.

## Nix interface

The flake must expose `packages.x86_64-linux.teeport`,
`packages.x86_64-linux.default` (same derivation),
`devShells.x86_64-linux.default`, `checks.x86_64-linux.*` and
`nixosModules.default`. The package installs `bin/teeport`, license and public
contracts. The development shell supplies the pinned Rust toolchain, Cargo,
rustfmt, Clippy, lockfile/audit/documentation check tools and VM-test tooling.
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
| `settings.routes` | `listOf` closed route submodule | `[]`; fields map exactly from TOML schema above, using snake_case route keys |
| `settings.limits` | Closed submodule of integers | Defaults from local API; positive except nonnegative queue |
| `settings.memoryBudgetBytes` | Positive integer | 2147483648 |
| `settings.memoryHeadroomBytes` | Positive integer | 536870912 |
| `resources.memoryHigh` | Positive integer bytes | 1610612736 |
| `resources.memoryMax` | Positive integer bytes | 2147483648 |
| `resources.tasksMax` | Positive integer | 128 |
| `resources.limitNOFILE` | Positive integer | 1024 |
| `resources.cpuQuotaPercent` | Positive integer | 200 |

Module generation converts the documented camelCase module keys to TOML keys
and includes `schema_version=1`. No caller credential option exists.
Assert memoryBudgetBytes <= memoryMax, memoryHigh < memoryMax and that limits'
checked reservation plus headroom fits memoryBudgetBytes. CPU quotas constrain
throughput; deadline expiry under throttling must still fail closed.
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
    };
  };
}
```

`reviewed-policy.json` is a separately validated public policy input, not a
credential or self-published workload approval. Its presence in the Nix store
is acceptable; secrets, secret paths and generated credential substitutions
are not. The example intentionally cannot demonstrate admitted inference.

## Service confinement

Generate `teeport.service` with offline `ExecStartPre=teeport check-config`,
`ExecStart=teeport serve --config <public-store-path>`, `DynamicUser=true`,
`UMask=0077`, `NoNewPrivileges=true`, empty capability bounding and ambient sets,
`ProtectSystem=strict`, `ProtectHome=true`, `PrivateTmp=true`,
`PrivateDevices=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`,
`ProtectKernelLogs=true`, `ProtectControlGroups=true`, `ProtectClock=true`,
`RestrictSUIDSGID=true`, `RestrictRealtime=true`, `LockPersonality=true`,
`MemoryDenyWriteExecute=true`, `RestrictNamespaces=true` and
`RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6`.
Use a tested `SystemCallFilter=@system-service` with only documented
dependency-required adjustments; VM tests must validate verifier subprocesses,
threading, DNS and TLS rather than blindly adding syscall exceptions.
No raw socket, host device, SGX/TDX device or privileged local attestation access
is required for remote quote verification.

No StateDirectory, CacheDirectory, home, persistent writable application path,
credential loader or environment secret is needed. If dependencies require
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

## Build, development and verification

The repository uses gwt's `.bare` plus sibling `main` and branch worktrees.
Consult the installed helper's help before using its setup commands:

```sh
gwt --help
```

The helper is not a build dependency; if unavailable, do not guess its command
syntax. Within the repository container, `main/` is the main checkout and
`.bare/` the shared repository. Normal Git worktree commands remain usable;
do not nest a second clone or alter another worker's branch:

```sh
git -C main worktree add -b docs-api ../docs-api
git -C docs-api status --short --branch
```

Run from the owned worktree once implementation outputs exist:

```sh
nix develop
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
nix flake check --no-update-lock-file
nix build .#teeport --no-update-lock-file
git diff --check
git add docs/design/local-api.md
git commit -m "docs: specify local API boundary"
```

Keep commits atomic and stage named owned paths, not all concurrent work.
No command above authorizes live inference or secret reads. Missing outputs are
blocked checks rather than a reason to create fabricated passing logs.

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
platform, exact OpenCode pin, route qualification and sanitized test summaries.
A separate reviewer grades all mandatory requirements; skipped/unrun/blocked
checks are not passes. Live synthetic testing requires explicit aggregate
request/token/cost budgets including ambiguous sends and OpenCode retries.
