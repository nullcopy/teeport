# Third candidate: exact native permissions

This is a synthetic offline SDK compatibility candidate, not TOOL-04/05, V14,
G2 approval, live-model evidence or a deployment route.

The two independent failed candidates remain immutable:

- First: four POSTs, unexpected intrinsic worktree declaration, zero tool rounds.
- Second: six POSTs, exact four-tool catalog, two denied reads and zero completed
  rounds. Its permission resources do not match its new case paths. That is a
  harness configuration error, not an upstream blocker.

## Configuration and preregistration

`profile.json` replaces only the native `permissions` array and retains the
supported `-opencode.tools` exclusion. Its rules start with deny-all and allow
only two exact read paths, two exact mutation paths and two exact verifier
commands. There is no external-directory grant or filesystem/shell wildcard
allow. `edit` is the native permission action used by both edit and write.
No deprecated tool map, custom plugin or tool/request/schema filter is used.

`plan.json` fixes new `repair-3/` and `create-3/` cases, original tool arguments,
canaries, initial files, expected output bytes and independent Bash verifiers.
Expected traffic is ten original POSTs: three serial tool calls/results and
one final generation, plus one committed-title request per case. Both shell
calls must exit zero. Unexpected fields, tools, sends, changed schemas or error
results fail; captured failures are not normalized into success.

The independent verifier tests reject the defective/missing artifact and accept
only the preregistered expected bytes. Those tests are not SDK tool rounds.

## Native-policy preflight

`dry-policy.ts` imports the actual pinned `permission/policy.ts` and
`shell/parse.ts`, never the SDK or a provider. It checks exact allowed paths and
the scanner-produced verifier-command resources, as well as denial of outside
paths, undeclared local paths, verifier mutation and undeclared shell commands.
`dry-policy-evidence.json` records 31 native policy decisions, zero SDK sessions
and zero HTTP sends, and binds the checked inputs by hash. The original
15,759-entry source tree and lock are verified before importing those modules.

Pinned source citations at
`anomalyco/opencode@81e5d488bcc24575cf27c8fd5754b70f598ff27b`:

- `packages/core/src/file-access.ts:255-288`: internal file resources are
  location-relative; outside resources remain absolute and need the separate
  external-directory permission.
- `packages/core/src/permission/policy.ts:66-95,121-145`: ordered native matching,
  last match wins, and whole-action catalog denial.
- `packages/core/src/tool/plugin/opencode.ts:213-229` and
  `packages/core/src/tool.ts:355-367`: intrinsic removal uses `edit`, not a
  permission action named after the tool.
- `packages/core/src/shell/permissions.ts:28-61`: permission requests use the
  native scanner's command resources and external-directory boundaries.
- `packages/core/src/plugin/supervisor.ts:25-40,94-98` and
  `packages/core/src/plugin/internal.ts:229,277`: supported intrinsic module
  exclusion before registration, without disabling guarded policy modules.

## Capture boundary

Only one explicitly authorized third-candidate capture may run. Its fresh
output directory must not exist. The existing namespace runner provides private
HOME/XDG/project tmpfs, masked host configuration, synthetic credentials and
loopback-only traffic. Every nonfixture SDK fetch is rejected before send.

`outer.py` measures and bounds the parent composition at 320 seconds. Mandatory
subprocess caps remain 120 seconds for full source verification, 180 for SDK
execution and 10 for independent oracles. Neither stage nor parent raw output
is published; reports contain fixed classifications/counts and timings.
The title barrier observes actual committed titles via `sessions.get`.
No old transport suite or title-control sessions are part of this candidate.

## Retained result: harness rejection, not workflow success

The one authorized third-candidate capture contains **four POSTs, zero tool
calls and zero completed tool rounds**. Both main requests are rejected by the
fixture; both title requests succeed and their committed titles are observed.
All original main requests offer exactly `edit`, `read`, `shell`, `write`,
and all four parameter schemas match the accepted source corpus unchanged.
Initial files remain unchanged, with no repaired or new artifact.

The SDK emits native `function.strict: false`. The fixture's preregistered
function-field allowlist omits `strict`, so it rejects the request before
returning any tool call. The byte-preserved second candidate also contains this
field. At the pin, `packages/ai/src/protocols/openai-chat.ts:420-428` explicitly
emits it when strict mode is supported, and `:62` permits the boolean field.
This is a harness allowlist error, not evidence of an upstream failure or a
permission denial. The native-policy preflight succeeded but did not check
the fixture's HTTP-declaration field allowlist.

`fixtures/` retains the original request body bytes, headers, synthetic
rejection/title responses, SDK error histories, initial files, committed titles
and measured execution. The source check succeeded; SDK execution failed
without timeout. The success-oracle stage was not entered because SDK execution
failed. The outer composition took 4,366 ms and stayed within its 320-second cap.
No fourth attempt is included or authorized. The failed fixture's allowlist is
not relaxed after capture.

```sh
python3 tests/opencode/coding-profile/test_coding.py --candidate-3 --failure-evidence
```

That command verifies the retained failure. The unchanged success oracles
(`--candidate-3` without `--failure-evidence`) fail as required.
