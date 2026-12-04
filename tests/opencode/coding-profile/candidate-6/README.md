# Explicit cold-location lifecycle

This harness keeps unmodified OpenCode V2 2.4.3 and the exact candidate-3
plan and permissions, candidate-4 full request/artifact contract and the existing
independent success oracles. Its native configuration additionally disables the
three unrelated periodic local-provider discovery plugins. It changes no model, schema, permissions, HTTP
fields, tool executor, filesystem/network isolation or production resource
ceiling. All earlier fixtures and harness bytes remain intact.

## Controlled diagnosis

An unchanged production-limits fresh VM passes ten native POSTs, six real rounds,
ten independent oracles and the contained 10/6/4 codec replay. Its catalog
observation takes 9,775 ms of the 10,000 ms bound. This does not explain the
historical failures.

`cold-boot.py` is a controlled experiment against an immutable driver. It applies
an additional **25% service CPU quota**, not a production configuration change.
The retained `controlled-failure.json` records actual SDK exit one at catalog
checking, zero requests/cases and no process timeout. At least 11,633 ms elapse
between first catalog list and failure. It does not claim to establish the
cause of an earlier attempt whose checkpoint was never exported.

The matched explicit-Location experiment at 25% passes ten original requests,
six real rounds and all ten oracles. Its explicit Location call takes 1,484 ms;
catalog activation then takes 4,418 ms. `controlled-pass.json` retains the
checkpoints and stage counts. The diagnostic override does not execute codec
replay. This supports the lifecycle correction under the injected stress; it
does not reconstruct the cause of the historical unclassified failures.
`preflight-attempts.json` separately preserves the unchanged full VM pass, the
50% SDK pass whose export wrapper fails on missing `out`, and a static build
preflight failure before new test files were added to the Nix Git source.

The source establishes distinct graph, activation and observation lifecycles:

- `packages/server/src/location.ts:75–83` applies the Location middleware;
  `core/src/location-services.ts:68–102,122–137` lazily builds global and Location
  graphs on the first Location-scoped request.
- `server/src/handlers/model.ts:11–15` lists currently available models.
  `sdk/test/embedded.test.ts:43–50` explicitly documents asynchronous plugin
  activation and polling for the entry actually needed.
- `core/src/session/prompt.ts:34–42` awaits `Plugin.awaitActivation` during
  preparation of the existing planned prompt; `session.ts:166–203` awaits that
  preparation before admission and execution wake.

`setup.ts` resolves the Location through the supported `sdk.location.get`
endpoint, seeds credentials in the client, then awaits the first already-planned
prompt's native activation barrier. A single actual `sdk.model.list` assertion
follows activation; it is not a pre-prompt poll or an extra model operation.
The real Teeport entry must be present strictly before the unchanged ten-second
catalog deadline. Late successful SDK responses reject even if cancellation is
ignored or timer delivery is blocked. Empty post-activation catalogs fail closed.
The thirty-second session-wait signal starts before that catalog assertion and
is reused without resetting it. Graph construction and activation consume the
existing 180-second SDK stage; source/SDK/oracle/outer budgets stay 120/180/10/320.

Deterministic units cover graph boot, blocked/failed activation, empty and late
catalogs, cancellation and wait-window reuse. The source/unit-only contract
audit is `../../daemon/evidence/readiness-contract-audit.json`. Its revised
ordering is not qualified by the historical VM executions below. Its separate
actual-daemon full-driver execution at `c20e069` is retained in
`../../daemon/evidence/full-c20e069.json`: all four single catalog assertions
are timely, but the happy SDK process times out after persisted workflow
completion. That failed execution is not a passing full qualification.

## Fresh full VM repetition

Build the named `checks.x86_64-linux.opencode-coding-sdk-vm.driver`, then run:

```sh
python3 tests/opencode/coding-profile/candidate-6/repeat.py \
  --driver /nix/store/DRIVER/bin/nixos-test-driver \
  --output /tmp/opencode/NEW_ATTEMPTS
```

The runner performs exactly five sequential driver invocations in distinct
initially empty directories, without `-K`, cached check-result substitution or
reuse of SDK/profile state. It also gives each driver a private
`XDG_RUNTIME_DIR`/`TMPDIR`: the pinned driver otherwise keeps its shared-copy
staging area under the inherited runtime directory, even when its disk resets.
Each full driver executes the original independent
oracles, native-body audit and contained codec/crypto stage. Every attempt,
including a failure, retains its private synthetic capture and driver log.
`results.json` contains bounded checkpoints, counts, stage outcomes and original
capture hashes. The runner stops at the first failed attempt; a failed run is
not silently retried to manufacture a five-success sequence.

This remains mocked-model SDK compatibility plus codec/crypto replay, **not**
actual-daemon integration, authentic serving-path evidence, encrypted model
compliance or a live workflow. The separate `tests/opencode/daemon` client is
for the actual service boundary.

## Independent native-audit cold start

`series-1.json` retains a failed five-attempt series at `3aa98a7`. Three fresh
full VM runs pass. Attempt four passes actual SDK execution, ten requests, six
rounds and ten independent Python oracles, then its independent native audit
process exits 124 at the unchanged ten-second bound. Codec replay does not run.
Attempt five is not executed. This is a different observed failure from catalog
readiness; it is not relabeled as an SDK or codec pass.

The test-only immutable `nativeDecoder` artifact bundles the exact unchanged
pinned upstream `bodyFields` and Effect decoder. It eliminates the cold native
module filesystem-import graph in the independent audit process. The audit
still starts a separate process, checks every original body, calls the same full
request/artifact contracts and retains the ten-second bound. The source-native
check compares the entire generated schema, original decode outcomes and
negative controls against the bundled decoder. No constraint, emitted field,
schema, response or tool behavior is removed or rewritten. The production
OpenCode runtime is unchanged.

## Periodic unrelated discovery

`series-2.json` retains one full passing run and a second failed run at
`14c648e`. The second SDK completes ten requests and six rounds without timeout.
Its independent oracle rejects six denied discovery attempts instead of the
expected three; no sensitive data is present and no nonfixture fetch is sent.
The native audit and codec do not run after that oracle failure.

Pinned `core/src/plugin/provider/local.ts:44,98–119,153–161` schedules local
model discovery every thirty seconds. The longer run crosses a refresh interval.
The exact-three assumption is therefore not a stock runtime invariant.

The Teeport-only native profile disables `opencode.provider.ollama`,
`opencode.provider.lmstudio` and `opencode.provider.vllm` using the documented
built-in plugin directives. A new-profile oracle requires **zero** nonfixture
attempts, rather than accepting a variable probe count. The fetch-origin guard
and network isolation remain in force. Historical profiles and their exact
three-probe oracles remain unchanged. `config.test.ts` verifies the precise
native IDs and that these removals are the only new configuration difference.

## Five consecutive fresh full executions

`series-3.json` records **five consecutive fresh uncached full VM passes** at
`302fe1f`, using the exact immutable driver and runner hash in that record.
Each run verifies all 15,759 original upstream source entries, executes ten
native POSTs and six real tool rounds, passes ten independent success oracles
and the separate native audit, then passes contained codec/crypto replay for ten
original bodies, six synthetic calls and four texts. No stage is skipped.
Totals are 50 POSTs, 30 real rounds and 50 independent oracle executions.

The source/SDK/oracle times in milliseconds are respectively:
`17524/31970/526`, `21552/46301/452`, `49418/54804/517`,
`51108/53409/544`, `25698/60087/576`. All five report zero nonfixture fetch
attempts and zero sensitive attempted sends. Revalidated original summary hashes
bracket catalog observation between the first catalog-list and credential-create
markers at `3456/4602/5963/3585/6331` ms. First-occurrence checkpoint timings do
not record the exact final catalog return. These captures do not show the
late-success defect found by the separate readiness audit and do not qualify
the updated prompt-activation ordering. Production service restrictions, request,
worker and aggregate budgets are unchanged.

The final validator rechecks all five outcomes and original capture hashes.
Earlier failures remain failures in their separate records. This is stronger
offline compatibility evidence, not authentic attestation, actual-daemon
integration, live encrypted model compliance or permission to claim that the
historical unclassified setup failure's exact cause has been reconstructed.
