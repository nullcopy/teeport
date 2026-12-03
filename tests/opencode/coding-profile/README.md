# Pinned OpenCode coding-tool compatibility

This is an offline mocked-model compatibility profile, not TOOL-04/05, V14,
admission, a production route, or deployment qualification. G2 remains blocked.
The model fixture emits native OpenAI tool calls; it does not exercise Teeport's
encrypted transcript emulation or prove model compliance.

The fourth candidate passes ten original requests and six real serial tool
rounds. The first three candidates retain their failed captures. Fresh parent
Nix contract checks and contained codec/crypto replay pass. Fresh SDK VM and
encrypted model-compliance qualification remain separate: the frozen independent
VM setup fails before any case or HTTP request, as recorded below. The
[fifth harness](candidate-5/README.md) retains fresh setup diagnostics and fixes
the independent oracle's private scratch/tool environment. Its fresh VM passes
ten original requests, six real tool rounds, all ten independent oracles and
contained codec/crypto replay. It does not explain the earlier setup failure.
Its committed-code repeat fails SDK execution before oracles. The
[sixth harness](candidate-6/README.md) reproduces and corrects catalog readiness,
premature workflow waits, cold audit startup and unused provider polling. Five
consecutive fresh SDK/oracle/codec VMs pass for its frozen original-SDK profile;
actual encrypted model compliance and deployment remain blocked.

## Preregistered cases

**First candidate result: blocked.** Its single bounded capture contains four POSTs:
two main requests rejected with HTTP 400 and two successful title requests.
There are zero executed tool rounds and no repaired or created artifact.
The four desired schemas match the accepted corpus, but the original main
requests also offer `opencode_worktree_remove`, which is outside that corpus.
The fixture rejects the complete original requests without filtering them.
This first-candidate corpus contains only that attempt; the separately configured
second candidate is described below.

The stock `opencode.tools` module is outside the `opencode.tool.*` directive.
Its `worktree_remove` tool shares permission action `edit` (pinned
`packages/core/src/tool/plugin/opencode.ts:213-229`). Thus the captured profile
does not restrict the offered catalog to the four desired tools. This is a
catalog blocker, not evidence that the extra schema itself is invalid JSON
Schema. No worktree-removal tool is invoked.

`plan.json` fixes the inputs, exact tool arguments, independent verifier scripts,
expected artifacts, titles and final text before capture:

1. Read a defective integer-addition Bash function; edit subtraction to addition;
   execute the independent Bash verifier.
2. Read a file specification; write a new Bash script; execute its independent
   verifier, including a UTF-8 output canary.

Each case requires three real serial built-in tool/result rounds and one final
assistant generation: **four main POSTs plus one title POST**, ten original POSTs
in total. Extra sends and failures are retained, not normalized or retried by the
harness. The safety cap is sixteen captured POSTs and a 180-second SDK limit.
The fixture does not represent the frozen twenty-workflow qualification suite.

## Source and execution boundary

The runtime is the existing unmodified OpenCode V2 **2.4.3** source at
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`, with Bun **1.4.4**, original lock and
runtime NAR `sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=`.
`run.py` imports `transport/source.py` to verify all 15,759 original source entries
and the original lock. It does not run the old transport suite or alter its
fixtures. Upstream's MIT notice remains in `tests/opencode/upstream/LICENSE`.

The original tool names are `read`, `edit`, `write` and **`shell`**, not `bash`.
Bash is the pinned executable used by the two verifier commands. Every emitted
function schema must exactly match its entry in the existing source-derived
`schemas.json` corpus; no field or constraint is filtered or rewritten.

Supported built-in enablement directives disable `opencode.tool.*` and re-enable
the four intended stock modules. This is catalog selection, not an added custom
or harness plugin. The stock `patch` module shares the `edit` permission action.
The separate `opencode.tools` module remains enabled and exposes the extra tool
described above. Permissions target the specified file operations and verifier
command; they do not establish an exact offered-tool allowlist.
No source, provider, schema, tool executor or plugin implementation is patched.

The runner uses the baseline transport's user/mount/network namespace boundary:
private HOME/XDG/project tmpfs, masked `/etc` and root configuration/instructions,
and enabled loopback only. Its only addition is a stable fixture path for the
pinned Bash executable. A supported SDK fetch hook rejects every nonfixture
destination before sending; the network namespace is the backstop. Credentials
are explicitly synthetic and stored only in the private SDK profile. Public
execution/oracle output contains fixed classifications and counts, never raw
exceptions or tool output.

Title completion uses a finite barrier on the actual committed title returned
by `sdk.sessions.get`, not session-idle state or a fixed sleep. The harness adds
no title hook. Automatic compaction and warming are disabled for these cases.

## Artifacts and reproduction

`fixtures/` retains original `body_utf8`, request headers and parsed bodies,
synthetic rejection/SSE responses, actual SDK error history, unchanged initial
files and committed titles. The repair case's `completed` status means only
that collection finished; its assistant finish is `error`. The create case
fails collection when its expected new file is absent. Neither is success.
`manifest.json` hashes the captured bytes and preregistered
plan/profile/harness. No request fields or generated identifiers are normalized.
These public artifacts contain synthetic data only.

```sh
python3 tests/opencode/coding-profile/test_coding.py
```

The success oracles above fail on the retained capture, as required. To verify
the integrity and exact rejected outcome instead:

```sh
python3 tests/opencode/coding-profile/test_coding.py --failure-evidence
```

`nix/check-opencode-coding-profile.nix` takes `{ pkgs, src, transport }`, reuses
the existing transport runtime/Bun closure and exposes `runner` for an explicitly
authorized isolated capture or parent VM check. Its default check runs only the
static rejection-evidence and independent verifier checks; its passing result
does not mean coding compatibility passed. A capture requires a new output
directory; the runner refuses to overwrite an existing attempt.

The parent VM can run `runner --output PATH` and inspect the sanitized result.
Actual schema-worker/codec integration, sandbox qualification, independent
review, retry safety, live useful workflows and every frozen release gate remain
separate obligations.

## Second configured candidate

`candidate-2/profile.json` specifies a native configuration change:
append `"-opencode.tools"` to the original `plugins` array. The SDK resolves this
stock module disable before registering tools. A tool-name permission deny
would not work because `worktree_remove` uses the `edit` permission action.
`candidate-2/SOURCE-PROOF.md` cites the pinned implementation and documentation.
There is no custom plugin, SDK patch or HTTP/schema filtering.

`candidate-2/plan.json` preregisters two new synthetic cases, fresh project
paths/canaries, exactly four offered tools and ten total POSTs. Its harness
rejects extra tools, unsupported fields or sends without altering their capture.
The first candidate's profile, harness and four-POST failure fixtures remain
unchanged and independently checked.

The runner's mandatory independent subprocess budgets are 120 seconds for full
source/lock verification, 180 for SDK execution and 10 for oracles. Parent VM
wiring must provide a 320-second outer limit. The reusable transport verifier
is imported in the bounded verification subprocess; its files are not edited.

The second capture uses `runner --candidate-2 --output NEW_PATH`.
Only an explicitly authorized attempt may run. Static checks do not start SDK
sessions. `test_coding.py --candidate-2` checks the second candidate against the
unchanged success criteria. `--failure-evidence` verifies the selected candidate's
retained failure without claiming workflow success.

**Second candidate result: workflow failed; declaration selection confirmed.**
Its one capture contains six POSTs: two initial main requests, two titles, and
two rejected main continuations. Every main request offers exactly
`edit`, `read`, `shell`, `write`, with original matching schemas and no extra
request fields. `opencode_worktree_remove` is absent before HTTP.
Both titles are observed through the committed-title barrier.

Both actual built-in `read` calls finish in permission errors. The plan targets
`repair-2/` and `create-2/`, but the inherited configuration permits paths under
`repair/` and `create/`. The unchanged native permission enforcement denies the
new paths. The continuation lacks the preregistered read-result canary, so the
fixture rejects it. This is a candidate configuration error, not an upstream
workflow blocker. There are two attempted read calls, **zero completed tool
rounds**, no edit/write/shell execution and no verified resulting artifact.
The expected ten-send/six-round success oracles fail.

`candidate-2/fixtures/` preserves all six requests and responses, original body
bytes, errored SDK history, unchanged initial files, committed titles and
execution counts. Neither of these two candidates is a coding pass.

```sh
python3 tests/opencode/coding-profile/test_coding.py --candidate-2 --failure-evidence
```

The Nix static check uses unmodified `pkgs.bash` on PATH, without adding it as a
native build input or requesting `bashInteractive`. An unavailable fixed-hash
build dependency is an environment/build blocker, not a coding-test result.
The second-candidate static derivation built offline and verified both retained failures,
the exact second-candidate declaration set and the independent Bash oracles.
This is evidence-check success, not coding-workflow success.

## Third configured candidate

`candidate-3/` keeps the two failed candidate corpora unchanged. Its native
permission resources explicitly match its new case paths and two exact verifier
commands. The source-grounded preflight imports the pinned native policy matcher
and shell scanner, checks 31 allow/deny decisions and records no SDK sessions or
HTTP sends. See `candidate-3/README.md` for the rules, immutable source citations,
preregistration and the measured 320-second parent composition.

The one third-candidate capture fails at the fixture declaration allowlist:
the original SDK emits `function.strict: false`, which the fixture omitted.
It retains four POSTs, zero tool calls and two committed titles. This is a
harness error, not an upstream or permission blocker; no capture is retried.
All three failed corpora remain independent. Their passing Nix integrity checks
do not establish coding-workflow success.

## Fourth configured candidate

`candidate-4/` uses one request-contract implementation for both offline replay
and its controlled HTTP server. The full audit uses the pinned native body
decoder, the existing transport whitelist and all 14 original request bodies.
All candidate-2/3 requests and first-candidate titles pass; the two original
five-tool requests remain intentionally excluded. The only candidate-3 contract
mismatch is its omitted native `function.strict: false` field.

Its ten-post/six-state mutation-test fixture is explicitly synthetic static
input, not executed SDK evidence. Metadata, exact shell output and readonly
file checks follow the pinned source. Configuration, two-case plan and the
31-decision permission proof are reused unchanged in a fresh isolated profile.
See `candidate-4/README.md` and its hash-bound offline report. Candidates 1–3
remain immutable harness-error evidence, not upstream failure claims.

The fourth candidate's one capture completed exactly ten POSTs and six real
serial tool rounds, with both shell verifiers exiting zero, expected repaired/
created file bytes, unchanged readonly inputs and two committed titles.
Its immutable capture is under `candidate-4/fixtures/`. This is bounded
synthetic compatibility evidence only; no TOOL-04/05, V14, G2, live inference
or deployment approval is claimed. The pure Nix check independently passes
27 Python test executions, all source checks, 31 native permission decisions,
the 14-body/38-mutation audit and the retained ten-request/six-round contract.
It starts no SDK sessions and makes no HTTP sends.

## Retained-body codec/crypto replay

`nix build .#checks.x86_64-linux.opencode-coding-codec --no-update-lock-file
--no-link --print-build-logs` passes the contained VM. It prepares all ten
original `body_utf8` values with the current codec and mandatory immutable
schema worker. Six synthetic call completions and four synthetic text
completions pass real crypto/wire decryption and protected validation.
Names, exact JCS arguments, unique call IDs, models and finish reasons are
checked. No SDK session or model is executed by this replay.

The VM retains private networking/devices, empty capabilities, a readonly
filesystem and the existing worker ceilings. Its 90-second service limit is an
aggregate test budget, not a larger worker deadline. The successful replay
establishes input/output component compatibility, not observed encrypted model
compliance, fresh SDK execution, admission or release qualification.

## Independent fresh SDK VM boundary

At frozen `01685ebb4983b9ea8f94af10ff45a031848cbe58`, independent replay first
passes the original 21-oracle/47-request transport profile and its 42/5 codec
split. A subsequent fresh fourth-candidate SDK invocation retains the same
service restrictions and 120/180/10-second stage bounds.

Source verification passes in 19,051 ms. SDK execution exits one after
86,461 ms without timeout. The last recorded phase is `catalog`, with zero
cases, requests and responses. Source narrows the failure to catalog or
credential setup; its exact cause is unrecorded. Six of ten post-hoc
success-oracle methods fail. Captures are retained and process cleanup is
confirmed. No retry follows this actual setup failure.

The earlier host capture and synthetic codec replay remain valid within their
scope; neither qualifies the fresh VM boundary at that checkpoint. No fifth
configured candidate is included in that checkpoint, and no live model,
inference or admission operation occurs.

## Sixth-harness reliability qualification

At `eb21917e10f7ed87cccd8f8865dc53c5894f3d14`, five serial fresh guest boots
each pass ten original requests, six real native tool rounds, all ten
independent oracles, a full native-body audit and actual contained
codec/schema-worker/crypto replay. The source/SDK/oracle bounds stay
120/180/10 seconds; service and worker restrictions are unchanged.

The harness uses native prompt activation instead of premature catalog
polling, shares the original absolute SDK allocation across completion
barriers and audits with loaded native modules after SDK closure. Native
configuration disables three unused stock local-provider discovery plugins.
The successor requires zero nonfixture attempts; file, permission, body,
schema and artifact success criteria are unchanged.

All 23 investigation boots remain retained, including seven failed drivers.
See [the source-bound commands, diagnoses and complete outcome ledger](../../../docs/qualification/sdk-reliability.md).
This is mocked-native-model compatibility plus separate synthetic crypto
replay, not actual encrypted model compliance, admitted workflows or completion
of issue #6.
