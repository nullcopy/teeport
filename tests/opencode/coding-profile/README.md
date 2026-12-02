# Pinned OpenCode coding-tool compatibility

This is an offline mocked-model compatibility profile, not TOOL-04/05, V14,
admission, a production route, or deployment qualification. G2 remains blocked.
The model fixture emits native OpenAI tool calls; it does not exercise Teeport's
encrypted transcript emulation or prove model compliance.

## Preregistered cases

**Observed result: blocked.** The single bounded capture contains four POSTs:
two main requests rejected with HTTP 400 and two successful title requests.
There are zero executed tool rounds and no repaired or created artifact.
The four desired schemas match the accepted corpus, but the original main
requests also offer `opencode_worktree_remove`, which is outside that corpus.
The fixture rejects the complete original requests without filtering them.
No second capture attempt is included.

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
harness. The safety cap is sixteen captured POSTs and a 150-second runner limit.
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
