# Fresh SDK reliability

**Result: five consecutive fresh SDK/oracle/codec VMs pass for the frozen
offline profile below. Teeport is not deployable.**

This qualification uses synthetic local-model responses. Native SDK tool
execution followed by separate encrypted codec replay does not establish
encrypted model compliance, an admitted route, TOOL-04/05, V14 or deployability.

## Frozen inputs

The investigation starts at Teeport `2dc25f6`, with unmodified OpenCode V2
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`, Bun 1.4.4 and runtime NAR
`sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=`.
All historical candidate-1 through candidate-5 evidence remains unchanged.
The candidate-6 diagnostic retains the original plan, configuration, schemas,
original HTTP body acceptance, independent file oracles and stage limits.

## Execution boundary

`candidate-6/fresh.py` executes a preregistered fixed number of driver
invocations, serially. Every invocation gets a new output directory and private
`XDG_RUNTIME_DIR` and `TMPDIR`. It never retries a failed invocation and records
each status before starting the next. The driver records the guest boot ID;
qualification requires distinct IDs and actual SDK capture plus actual codec,
immutable schema-worker and crypto replay in every boot.

The pinned driver uses `XDG_RUNTIME_DIR` for both `vm-state-machine` and
`shared-xchg`. Sharing that directory between manual invocations can copy an
old capture into the public export: `cp -r` nests the new directory under the
existing destination. The VM test rejects an existing shared capture before
copying. Separate runtime directories also avoid interference with other
concurrent test drivers.

## Initial unchanged-pin executions

| Invocation | Outcome |
| --- | --- |
| CLI preflight | No VM: `--output-directory` is not supported; the driver uses `-o` |
| Baseline 1 | Fresh SDK and all ten independent oracles pass; source/SDK/oracle take 30,005/54,305/546 ms. Driver export then fails because manual invocation omitted `out`; codec is not executed |
| Baseline 2 | Fresh SDK, all ten independent oracles, native ten-body audit and contained codec/crypto replay pass; source/SDK/oracle take 14,625/27,702/519 ms |

The baseline manual drivers used the default shared runtime directory.
Their first-level exported capture is stale. Their current captures are
retained from the nested directory and match the summary printed directly
from each guest. This collection defect does not explain the historical SDK
exit-one failures.

## Maintained-runtime handoff

`nix/check-opencode-coding-profile.nix` accepts `maintainedRuntime` and
`qualifiedManifest` together, or neither. Historical fixture checks still use
their original unmodified pin. Actual capture, post-capture native body audit
and runtime identity use the explicitly selected maintained runtime.

The manifest is an immutable JSON file with exactly these fields:

```json
{
  "schema": "teeport.opencode.qualified-runtime.v1",
  "base_revision": "81e5d488bcc24575cf27c8fd5754b70f598ff27b",
  "revision": "0000000000000000000000000000000000000000",
  "source_file_count": 1,
  "source_tree_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "bun_lock_sha256": "0000000000000000000000000000000000000000000000000000000000000000",
  "runtime_nar_hash": "sha256-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
}
```

The zero values above describe the shape, not a qualified artifact. The
bounded verifier checks every source entry, exact tree digest, original lock
bytes and Bun package-manager pin. It records the selected identity in the
capture's `execution.json` instead of attributing modified code to the original
runtime. Runtime derivation provenance and qualified-manifest NAR identity
remain the supplying package's obligation. No maintained runtime is claimed
tested by the original-pin investigation.

## Reproduced setup failure and synchronization correction

A preregistered three-boot set against unchanged candidate-6 diagnostic logic
has two complete passes and one setup failure. The failing third boot verifies
source in 31,851 ms, then exits SDK execution one after 25,056 ms without the
180-second subprocess timing out. It records no case, HTTP request, denied
destination or credential creation.

The first catalog call starts at 14,352 ms. Four calls complete with an empty
catalog; the last finishes at 24,353 ms. The harness rejects at 24,354 ms with
the fixed `catalog-deadline` classification. The catalog signal has not fired.
This identifies the actual failing condition: ten-second readiness polling
observes a still-empty asynchronously activating plugin registry. It is not
an SDK process timeout, fixture-body rejection, permission denial or oracle
failure.

The pinned native model handler reads `models.available` without awaiting
plugin activation (`packages/server/src/handlers/model.ts:11-15`). The native
plugin service explicitly documents that cold Locations activate
asynchronously (`packages/core/src/plugin/service.ts:37-42`). In contrast,
`SessionPrompt.prepare` awaits `Plugin.awaitActivation` before accepting the
prompt (`packages/core/src/session/prompt.ts:34-40`).

The harness creates its synthetic credential, submits the first original
planned prompt through that native barrier, then performs its unchanged
provider-catalog assertion with a ten-second API signal. Subsequent prompts
use the ordinary SDK path. Catalog validation is retained; it no longer acts
as a premature surrogate for native readiness. There is no fixed sleep,
polling retry, extra prompt, model request or larger deadline. The 120/180/10
stage bounds, 320-second service budget, title/session barriers and all
original body, tool, artifact and independent-oracle criteria remain intact.

The deterministic regression holds the native prompt barrier pending and
requires zero catalog calls until it resolves. It also rejects a missing
configured provider. A stricter CPU-scheduling VM control and five fixed fresh
boots are separate qualification steps.

The earlier frozen and committed-code failures did not retain their precise
failing condition. Their historical attribution cannot be established from
missing evidence. The newly reproduced equivalent pre-request failure has an
identified cause and targeted correction; it does not rewrite those records.

### Controlled scheduling

The source-frozen diagnostic control uses Nix's supported `extendNixOS`:

```sh
nix build --impure --no-update-lock-file --no-link --print-out-paths --cores 2 -j1 \
  --expr '((builtins.getFlake "/nix/store/qyxz25zxyssjnvs3yjnlmfm7y825x1n7-source").checks.x86_64-linux.opencode-coding-sdk-vm.extendNixOS { module = { systemd.services.opencode-coding.serviceConfig.CPUQuota = "20%"; }; }).driver'
```

This adds a stricter CPU quota to the SDK service only. It does not change
the source, VM isolation, schema worker or any deadline. The 40% exploratory
control passes with an 8,707 ms catalog interval; it does not reproduce the
failure. At 20%, source verification passes in 23,764 ms. The first catalog
call completes with zero models after 11,196 ms. The harness rejects with
`catalog-deadline`; SDK execution exits one after 97,164 ms without timeout,
before credentials or HTTP. Both outcomes remain retained.

The corrected comparison uses frozen source
`/nix/store/xpsbmsmbzn2knyd9c810slcw30b4qyy4-source` with the same 20% override.
Its NAR hash is `sha256-pBy2hiqFvQzIDXRqP3SzMm+lr+b5g3bSK0rhxPY+Fno=`;
its Teeport revision is `aa9965bab4a3751f4ed17da0145b18df493a102f`.

With the same 20% quota, corrected source/SDK/oracles pass in
30,610/113,695/902 ms. The native prompt barrier takes 8,685 ms; the one
post-activation catalog read takes nine ms and returns both models. All ten
original requests and six real rounds complete. This controlled SDK comparison
supports the synchronization correction without increasing its budget.

That controlled VM's overall driver still fails: its separate post-capture
native audit exits 124 at its existing ten-second command bound under the
artificial CPU quota. Codec replay does not run. This is not a complete VM
pass and is not counted in the nominal five-boot campaign. The audit deadline
and all nominal service restrictions remain unchanged.

## Native-activation five-boot campaign

**Result: failed; exit statuses 0/1/0/1/0.** All five boots reach a ready
catalog. This set is retained as `activation-five.json`, not counted as five
consecutive complete passes.

Run two passes source/SDK/oracles in 43,567/79,512/1,079 ms, then fails the
separate cold native-audit command's ten-second limit. Run four passes source
verification in 47,414 ms but SDK execution exits one after 137,812 ms. Its
first workflow's read and edit complete; the shell receives interruption
30,062 ms after the original user message. All nine recorded HTTP responses
are successful fixture responses. The first case has no collected title or
file snapshot, and the second completes. The original tool timeout is five
seconds; the interrupted shell ran for about 100 ms, not five seconds.

The harness's per-session `wait` signal expires at 30 seconds, and its failure
cleanup explicitly interrupts the session. This is a second premature harness
deadline, not a shell verifier failure, catalog failure, rejected body or
180-second SDK timeout. Both actual failures remain failures.

The fixed source above builds the nominal driver with:

```sh
nix build .#checks.x86_64-linux.opencode-coding-sdk-vm.driver \
  --no-update-lock-file --no-link --print-out-paths --cores 2 -j1
```

The driver is invoked five times, not realized five times from Nix's derivation
cache. `fresh.py` uses a separate guest state and shared-export directory for
each invocation. Its invocation is:

```sh
/nix/store/lb41b0anx1f98y9y5s9mdv97gjgsq740-python3-3.14.7/bin/python3 \
  tests/opencode/coding-profile/candidate-6/fresh.py \
  --driver /nix/store/f8z43akilzw9jbb6pmj0g02i9gymr10q-nixos-test-driver-teeport-opencode-coding-sdk-codec \
  --output /tmp/opencode/sdk-reliability-fresh-five --runs 5 \
  --source-revision aa9965b \
  --source-diff-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

The campaign manifest retains the exact per-boot command, driver NAR hash,
source revision, invoker digest, distinct boot IDs and every exit status.
Every original synthetic request/response, case state and artifact is retained
without normalization. A separate metadata correction preserves the original
diagnostic command's incorrectly supplied revision string alongside its actual
immutable source identity. The corrected invoker validates Git references
before starting a boot.

## Shared SDK allocation and warm native audit

The SDK stage keeps its original absolute 180-second allocation. Session-idle
and committed-title barriers take the *remaining* portion of that allocation
instead of starting unrelated 30-second timers. The title assertion and every
workflow success criterion remain mandatory. Fixed case checkpoints latch an
aborted wait before interruption/cleanup, without retaining error text.

The native audit uses the exact same pinned native `bodyFields` decoder and
all original bytes and contracts. It executes after `sdk.close()` in the same
bounded process, reusing already-loaded modules instead of starting a second
cold Bun process under an unrelated ten-second command. Global fetch is
disabled before auditing. No new SDK session or HTTP send is made. All ten
original bodies must decode and all original traffic/artifact contracts must
pass before the SDK stage can succeed. A digest-bound `native-audit.json`
records its closed counters and elapsed time.

The mandatory independent Python/Bash artifact oracles remain a separate
ten-second subprocess. Codec, immutable schema-worker and crypto replay remain
in their separate restricted service. No isolation setting, original schema,
body disposition, artifact oracle, tool timeout, source/SDK/oracle stage bound,
aggregate service budget or worker ceiling is relaxed.

Deterministic regressions require decreasing remaining time across startup,
a workflow longer than 30 seconds, and title collection; expiry of the original
180-second budget still fails. The native-audit regression requires every
complete original body to reach its decoder and rejects dropped, rewritten or
unknown-field bodies. A new source-frozen five-boot set is required.

## Unused native provider polling

The shared-allocation campaign's first boot completes SDK execution and its
native audit in 155,149 ms. The audit takes 482 ms. Its independent oracle
fails only `test_nonfixture_discovery_denied_before_send_without_sensitive_data`:
six discovery attempts are denied, with zero sensitive requests, rather than
the old profile's exact expected count of three. This is not a complete VM
pass for that boot.

The fixed shared-allocation set ends with statuses 1/0/0/0/0. All five SDKs
complete ten requests, six real rounds and their native audits; the warm native
audits take 7–482 ms. The other four boots pass all ten independent oracles and
contained codec/crypto replay. The failed first boot is retained, not replaced
by those four successes.

The pinned `plugin/provider/local.ts` uses a shared endpoint cache and a
default 30-second interval (lines 39–46, 109–111). Its background loop repeats
discovery every interval (lines 153–166). The three unused stock plugins
`opencode.provider.lmstudio`, `opencode.provider.ollama` and
`opencode.provider.vllm` therefore produce timing-dependent denied probes
during longer valid workflows. Provider-use policy does not disable these
background discovery fibers.

The successor configuration appends native disable directives for exactly
those three stock plugins. It leaves the original four tools, schemas, model
settings, permissions, policies and plan unchanged. This uses supported native
module selection, not a custom plugin, patched executor or request filter.
The successor oracle requires **zero** nonfixture attempts and zero sensitive
requests. It does not accept a wider count or extra destinations. Candidates
1–5 and all historical captures keep their original configuration and
three-denial oracle. Independent file verifiers and every tool/body/artifact
success assertion are unchanged.

## Zero-discovery five-boot campaign

The executed source-frozen candidate is Teeport
`eb21917e10f7ed87cccd8f8865dc53c5894f3d14`, immutable source
`/nix/store/l5jr9gsacpraqnyxvghh2nmxfqz7nc67-source`,
NAR `sha256-cljZcxKVobCtAZ5I0LJaZzL0xGQMFvaEEIIFo2I3Aiw=`.
It retains the unmodified OpenCode source, Bun and runtime NAR listed above.
The actual driver command is:

```sh
/nix/store/lb41b0anx1f98y9y5s9mdv97gjgsq740-python3-3.14.7/bin/python3 \
  tests/opencode/coding-profile/candidate-6/fresh.py \
  --driver /nix/store/kgn8p21kc550fvpx2z1aajhq4rvgiw5i-nixos-test-driver-teeport-opencode-coding-sdk-codec \
  --output /tmp/opencode/sdk-reliability-zero-five --runs 5 \
  --source-revision eb21917 \
  --source-diff-sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
```

All five executions pass. They are actual guest boots and captures, not cached
Nix test realizations. The driver NAR is
`sha256-XBf3ezaXFWhTR23rIWH8edQbCLBMWPg1veXI40TL0H8=`.
All five boot IDs are distinct and retained in `attempts/fresh-five.json`.

| Fresh boot | Source ms | SDK ms | Independent oracles ms | Native audit ms | Result |
| --- | --- | --- | --- | --- | --- |
| 1 | 50,905 | 164,816 | 1,300 | 342 | Pass |
| 2 | 33,720 | 60,726 | 314 | 5 | Pass |
| 3 | 53,498 | 93,346 | 1,154 | 15 | Pass |
| 4 | 51,582 | 79,228 | 612 | 10 | Pass |
| 5 | 45,478 | 52,214 | 605 | 9 | Pass |

Every boot verifies all 15,759 original source entries and the original lock.
Every capture contains ten original POSTs and six completed native serial tool
rounds, two committed titles, exact repaired/created file bytes, unchanged
readonly inputs and two zero-exit shell verifiers. All ten independent
oracles pass in every boot. There are zero nonfixture attempts and zero
sensitive denied requests.

Every boot also passes all ten original fresh bodies through the actual codec
and mandatory immutable schema worker. Six explicitly synthetic encrypted
calls and four text completions pass real crypto/wire decryption and protected
validation. Original schemas, bodies and argument/call associations are not
filtered or normalized. No inference retry or manual artifact repair occurs.
All source/SDK/oracle, service and worker bounds remain unchanged.

## Complete outcome ledger

All 23 actual boots are retained, including all seven failed drivers:

| Set | Boots | Complete driver outcomes |
| --- | --- | --- |
| Unchanged fifth harness | 2 | Collection failure; complete pass |
| Classified catalog diagnosis | 3 | Pass, pass, empty-catalog deadline failure |
| 40% CPU diagnostic control | 1 | Pass |
| 20% CPU diagnostic control | 1 | Empty-catalog deadline failure |
| Native-activation 20% comparison | 1 | SDK/oracles pass; cold native-audit timeout fails driver |
| Native-activation campaign | 5 | Pass, cold-audit failure, pass, interrupted-workflow failure, pass |
| Shared-allocation campaign | 5 | Discovery-count oracle failure, pass, pass, pass, pass |
| Zero-discovery qualification | 5 | Pass, pass, pass, pass, pass |

Each attempt retains original request/response/case/summary bytes, execution
metadata and its immutable harness snapshot with SHA-256 records. Native
audit, boot, stage, oracle and codec reports are retained when executed.
Failed stages do not become successful workflow or codec evidence.
The two pre-existing lost-checkpoint failures remain historically
unattributable; the reproduced failures above have concrete diagnoses.

`candidate-6/evidence.test.py` verifies the complete ledger and all digests,
requires the five qualified successes and replays every retained independent
oracle outcome, including the expected failure. The root static Nix target
executes it. These checks do not start an SDK or issue model requests.

## Remaining gates

This result qualifies only the frozen original-SDK local mocked-model
profile. It does not qualify a maintained no-reexecution client build: that
exact selected source/runtime needs its own fault and fresh-VM campaign.
The explicit maintained-runtime handoff above prevents attributing modified
code to the historical unmodified pin.

Actual daemon/encrypted-fixture wiring, real encrypted model compliance,
authenticated admitted-route evidence (#7), independent release review and
builder/legal/dependency clearance remain required. No live credentials,
inference authorization or budget is used here. Three admitted workflows and
the frozen twenty-workflow acceptance suite remain unrun. Native mock tool
execution followed by separate synthetic crypto replay does not satisfy those
gates or complete issue #6.

The final evidence/static-test updates do not claim a full-flake rerun or five
executions of an unqualified later runtime. The five-boot result is bound to
the source revision and NAR above.

## Final checks

The affected static Nix target passes offline with two build cores and one
job:

```sh
nix build .#checks.x86_64-linux.opencode-coding-profile \
  --offline --no-update-lock-file --no-link --print-build-logs --cores 2 -j1
```

It passes the retained candidate-1–5 contracts, fourteen profile tests, the
native permission/body-mutation proof, nine Bun setup/configuration/budget/audit
tests, source-identity and fresh-driver tests, and eight complete-ledger tests.
The ledger tests replay all twenty retained independent-oracle reports,
including the expected discovery-count failure. No SDK or model is executed
by this static target.

Documentation and direct dependency-pin checks, eleven script tests,
twenty-nine notice tests and `git diff --check` pass. The root `flake.nix` is
unchanged. No full-workspace Rust, full-flake, live-model or independent-builder
qualification is claimed by these focused changes.
