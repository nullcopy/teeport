# Pinned OpenCode SDK: real offline HTTP transport

This runs **unmodified OpenCode V2 2.4.3 source at
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`** through its embedded SDK,
configuration, credentials, session runner, built-in read tool, native provider,
HTTP client and SSE parser. A controlled loopback API supplies synthetic
responses. **No model, attestation service or production Teeport daemon is
called.** This is offline compatibility evidence, not TOOL-04/05, V14 release
qualification, or an approved route.

## Pins and isolation

`provenance.json` identifies the immutable source archive, its complete
non-`node_modules`/non-`.git` source-entry digest, and Bun **1.4.4**, as required
by that source's `packageManager`. The runner verifies 15,759 source entries
and the original lock before execution.

`nix/check-opencode-transport.nix` installs the production SDK closure using
the original `bun.lock`, `--frozen-lockfile`, and `--ignore-scripts`. Its
recursive fixed-output hash is:

```text
sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=
```

The pinned upstream's declared dependency patches remain part of its original
installation. No additional OpenCode, provider, cryptographic or attestation
patch is applied. Nix performs its normal ELF-loader packaging for the pinned
Bun binary. The OpenCode source and copied descriptions retain the MIT notice
in [`../upstream/LICENSE`](../upstream/LICENSE); dependency license notices stay
in their locked archives. This is not an aggregate license/advisory clearance.

During execution, a private user/mount/network namespace contains only an
enabled loopback interface. Private tmpfs mounts replace `/tmp` and `/run`;
an empty view masks `/etc` and any root-ancestor instruction/config files.
HOME, all XDG locations, SQLite files, cache and the synthetic project are
ephemeral. Environment variables are allowlisted and executable paths are
pinned. The SDK opens no service listener; only the fake API listens, at
`127.0.0.1:8787` inside that namespace.

The SDK's supported fetch hook denies nonfixture destinations **before**
calling the HTTP client. Three stock local-provider discovery destinations are
attempted during catalog initialization; they carry no fixture credentials or
conversation canaries and are denied before socket sends. No existing local
service, global account store, user project, proxy, NRAS or inference endpoint
is accessed.

## Explicit test profile

`fixtures/configuration.json` is the complete tested **fake-API** profile, not
a production configuration. `automatic-configuration.json` changes only
automatic compaction.

- The effective tool catalog is exactly the actual built-in `read` function
  schema. Permissions allow only `fixture-1.txt`, `fixture-2.txt` and
  `fixture-3.txt`. Other tools, including subagent, Code Mode, namespaces,
  browser and external/MCP tools, are unavailable. No schema assertion is
  removed or rewritten.
- All ordinary, title, compaction and summary selections explicitly name the
  Teeport custom provider, with text-only capability, no freeform format,
  `maxTokensField: "max_tokens"`, and `parallel_tool_calls: false`.
- `capabilities.reasoning: { supported: false }` explicitly prevents native
  reasoning-control variants. This matters for the title path's minimal-variant
  selection in `core/src/session/context.ts`. A scalar `reasoning_content`
  returned by the fixture is still preserved on replay.
- Prompt-cache body affinity, warming, model-catalog fetching, file watchers, Claude
  instructions and project-config discovery are disabled. Global/system
  configuration is absent inside the namespace.
- Provider-level header/chunk deadlines are 1,000 ms and the whole-request
  deadline is 5,000 ms, appropriate only for the local fixture. These are not
  suggested deadlines for actual admitted inference.

The profile does not qualify arbitrary tool permissions, attachments, plugins,
alternative providers or existing sessions with unrelated configuration.
OpenCode still sends opaque session/project HTTP headers to the local API;
Teeport must terminate them rather than forward them upstream.

## Captures and independent oracles

`fixtures/` retains **47 actual HTTP POST requests**, original UTF-8 request
bodies, parsed copies, headers, synthetic response bytes, SDK message state and
the complete configurations. All prompts, results, reasoning, error responses
and Bearer values are explicitly synthetic canaries. There are **no
normalizations**, schema substitutions or stripped fields; original
Content-Length and body bytes are checked together. `manifest.json` pins every
fixture file. Generated IDs and timestamps describe that one run, not a frozen
runtime clock.

The 21 independent Python tests assert:

- Four main generations with three actual serial built-in read executions and
  paired tool results, followed by the UTF-8 answer.
- Automatic title requests, actual manual and automatic summary compaction,
  retained summary history, and explicit invocation of the built-in summary
  agent. The explicit summary-agent invocation is not claimed as an observed
  automatic summary trigger.
- Public credential API addition, sequential A → B → A switching, SQLite
  persistence across SDK restart, and a separate empty credential profile.
  Invalid credentials produce one local 401; missing credentials produce one
  unauthenticated local request and one 401, not an inference send.
- Real native-provider wire forms for auto/none/required/named choices through
  the pinned lower-level AI SDK. That additional choice test does not invent a
  session-level choice-setting API.
- Actual header and chunk stalls each exhaust **four** client attempts,
  release no model content, and terminate inside the fixture deadline. Explicit
  session interruption produces one send and no new model content.
- A 503 is retried, a 400/401 is not, and a 503 with
  **`x-should-retry: false` produces exactly one send**.
- The actual exported retry policy, evaluated without sleeping, clamps an
  enormous Retry-After to 900,000 ms, allows ten general retries, and then ends.

Automatic compaction is triggered with deliberately synthetic usage accounting;
this does not qualify token estimation, context budgets or billing.

Five additional real SDK requests are negative profile controls:
default `max_completion_tokens`, `reasoning_effort`, parallel calls, `stop`,
and the original subagent `pattern` schema. They remain intact and incompatible.

## Findings that remain gates

The SDK accepts a complete stop event without `[DONE]`, and a `length` finish
causes two automatic continuation generations before terminal failure. Neither
behavior authorizes Teeport to accept an incomplete upstream generation or
release a length completion.

The malicious fixture deliberately sends one schema-invalid native tool call.
OpenCode records a tool-input validation error and no completed malformed tool
execution. This **does not** establish Teeport's zero-malformed-call release
gate: no production Teeport output boundary is running here.

For a completed HTTP failure response, the locally generated
`x-should-retry: false` header is a tested way to retain a 5xx classification
without a client resend. It must be an explicit local API decision, never an
unreviewed forwarded upstream header. Header loss, transport failure and client
timeouts can still cause ambiguous new requests; no response header can prevent
a retry when that response never arrives. Aggregate admission/budget controls
and the full ambiguous-send contract remain required. There is no claim of a
global retry-disable configuration or idempotency/deduplication.

The public credential API exercises the backend used for account storage, not
the CLI `/connect` UI. Concurrent account switching, browser/CLI interaction,
real daemon authentication, encrypted upstream transport, attestation,
admission, production deadlines and live useful workflows remain unrun.

## Reproduction and VM wiring

The fixture check needs only Python:

```sh
python3 tests/opencode/transport/test_transport.py
```

For content-free diagnostics on a fresh capture:

```sh
python3 tests/opencode/transport/test_transport.py \
  --capture-dir /tmp/sdk-capture --summary-only
python3 tests/opencode/transport/test_summary.py
```

Summary mode preserves the oracle exit status and prints only known failed
method names, aggregate counts for allowlisted phases, and numeric timeout
elapsed times. Unknown phases are counted under `unknown_phase`; incomplete
captures report `oracle_setup_error`. Assertion text, exceptions, request
content and credentials are not printed. The packaged runner uses this mode.

The runner flushes fixed JSON `start` and `end` events for
`source-verification`, `sdk` and `oracle` before and after each stage. End
events contain a numeric monotonic `elapsed_ms` and a fixed status. An SDK
subprocess timeout reports `sdk_timeout`, exits 124, and never prints captured
stdout/stderr or the exception. All result and summary reports are flushed too.
Oracle reports are validated against known identifiers and numeric aggregates
before printing.

On SDK failure, `failure_diagnostics.py` accepts only one complete
`TEEPORT_TEST:<code>:<phase>:<kind>` record: a fixed harness failure code,
known source phase, and allowlisted JavaScript/client error kind. Arbitrary
error names, extra output, malformed records and oversized records produce
only `classification: unclassified`; raw stdout/stderr are never printed.
Recognition identifies the harness catch location and error kind, not a cause.

The runner also reports bounded partial-capture diagnostics on SDK failure or
timeout. It reads at most 16 KiB of `summary.json` and 4 MiB/128 entries of
`requests.json`, without following file symlinks or reading nonregular files.
Only fixed file-status identifiers, known phases and numeric counts are
reported. Unknown phases are counted under `unknown_phase`. Files older than
the current SDK launch are marked `stale`, not attributed to the run.
Messages, headers, bodies, outputs, exception payloads and destination URLs
are excluded. Missing, malformed, unreadable and oversized captures have fixed
statuses. These partial diagnostics never substitute for oracle success.
`test_failure_diagnostics.py` tests the closed grammar, privacy and bounds
without launching an SDK.

### SDK checkpoint and request metadata

`sdk-diagnostics.json` is a separate content-free sidecar, not a request fixture
or an oracle input. Checkpoint and fixture request/response transitions mutate
bounded in-memory records only: no snapshots, serialization, disk I/O,
background timers or periodic writes. Its vocabulary is fixed in
`diagnostic-vocabulary.json`. Checkpoints cover import/setup, SDK creation,
catalog discovery, prompt admission, session wait, title completion, context
reads, main-request verification, profile/credential operations, compaction,
cancellation, direct streams, retry-policy evaluation and disposal. Each records
its known phase, running/completed/failed state, and bounded monotonic start and
elapsed milliseconds. Running operations retain a null elapsed time.
Step start clocks precede checkpoint bookkeeping. In-memory enum checks,
allocation, clock reads and async wrappers still have observer effects;
instrumentation does not establish causal closure for an intermittent failure.

The sidecar is persisted atomically at explicit boundaries only: once after
the first known failure is latched, once after its optional bounded context read,
and once after the final capture-write checkpoint completes. A successful run
has only the final write; a failed run has at most three. These explicit writes
are outside the checkpoint they report. Normal fixture response construction
never waits for a sidecar write.
Hard termination can leave no sidecar; the reporter then emits the fixed
`missing` status, which is not a cause classification. Parent-owned
source/SDK/oracle stage events retain their existing flushed behavior.

The first caught failure records only an allowlisted error kind and a branded
harness ensure code. Codes are attached by object identity when the harness
creates an error; `Error.message` is never inspected. An SDK error that happens
to have the same message cannot impersonate `title-completion-deadline` or
`missing-main-request`. Arbitrary error names are projected to `unknown`.

Requests are recorded in fixture-arrival order, with only the fixture model
enum, known phase, bounded tool-result count, relative start time, prepared
fixture response status and elapsed time. Before parsing a body, its model/count
are unknown; before constructing a response, its status is `pending` and its
response elapsed time is null. A recorded 200 means the fixture constructed a
response, **not** a client-received acknowledgment or evidence that the SDK
accepted a complete generation.
Known response statuses are 200, 400, 401 and 503. Model counts are computed from
that same sequence. Original request bodies, headers, phase labels and oracle
inventory are not rewritten.

After a caught failure, the harness makes at most one best-effort read of the
active private session's supported `sessions.context` API, before host disposal.
The read has an abort signal and a separate promise-race bound of at most 3,000 ms,
shortened by the remaining local SDK clock budget. It shares the unchanged
180-second parent subprocess bound. It does not prompt, resume, rename, switch
models, or request new title generation. Already active background work can
still progress while this read is pending. The pinned `core/src/session.ts`
implements this endpoint with `get` and `store.context`, without an execution wake.

Only tool-state totals and counts of exact relative fixture read paths with the
structured `permission.rejected` error type are retained. That type is defined
by the pinned `core/src/session/to-session-error.ts`; error messages are never
searched for permission text. Other error types/paths do not become denial
claims. An unavailable/timeout/limited read reports its status without zero
denial counts. Context objects, session IDs, tool outputs and error bodies are
never serialized into the sidecar.

Sidecars are capped at 512 checkpoints and 128 request records. Context traversal
is capped at 128 messages and 128 content entries. Python revalidates all fields,
enums, bounds and model-count consistency before emitting the sidecar on failure,
using the same no-symlink/staleness rules and a 256 KiB read limit. Unexpected
fields or strings classify the file as malformed, without exposing its payload.
Sidecar write failures cannot replace the tested operation or error predicate.

`diagnostic_metadata.test.ts` exercises the producer and parses `sdk.ts` without
executing it; `test_metadata.py` exercises the independent Python validator.
Neither invokes the SDK or model transport.

`serial-failure-evidence.json` preserves only observed safe facts: seven requests
in `serial`, a recognized `Error`, successful verification and failed SDK exit,
with no oracle invocation or qualification claim. Its request capture is not
available at the inspected approved paths. The serial source has separate
prompt/wait, title-barrier, context and main-request-verification boundaries;
the aggregate evidence cannot identify which boundary failed, whether the seven
requests were main or title calls, or whether a specific read was denied.
The new instrumentation requires review and a separately authorized diagnostic
run before any such conclusion.

The stages have independent fixed subprocess bounds:

| Stage | Bound |
| --- | --- |
| Full source-tree verification | 120 seconds |
| SDK execution | 180 seconds |
| Oracle checking | 10 seconds |

Before any SDK spawn, the runner must receive a successful exit from
`source.py --verify-tree <source>`. That child invokes the same full
`verify` implementation: all 15,759 source entries, source digest, original
lock bytes and Bun package-manager pin are mandatory. It is silent on success.
The runner captures and discards its native diagnostics. Failure or timeout
stops the run before SDK execution; there is no skip flag or cached receipt.
`source.py --archive <archive>` remains the separate, mutually exclusive
provenance-generation mode.

A 320-second enclosing **test-only** service budget composes these allocations
as 120 + 180 + 10 + 10 seconds of margin. The SDK's 180-second allocation is
unchanged; the additional aggregate allowance accounts for mandatory preflight,
not more SDK time. Production worker, broker and request limits are unaffected.
The title regression's fixed outer budget is also 320 seconds per invocation.
Any stage timeout exits 124 with a fixed stage-specific code; oracle timeout
does not constitute a successful check.

The 200-second service-timeout failure and original captureless oracle failure
remain unresolved. The measured 45,136 ms preflight establishes a composition
problem, not a causal explanation or closure of those failures.

`test_runner.py` tests stage ordering, flushing, timeout privacy, rejection of
unknown report identifiers, mandatory successful verification before SDK
execution, independently bounded failures, and unique result selection without
launching an SDK or namespace. `test_source.py` checks both CLI modes using
synthetic trees. The title regression selects its process, oracle and summary
reports by fixed keys, not by the number or order of stage-event lines.

### Title completion boundary

The pinned SDK's title generation is background work. In
`packages/core/src/session/runner/llm.ts` it runs in a service-scoped `FiberMap`;
`session/session.ts` implements `wait` using only `execution.awaitIdle`.
The wait endpoint returns when the agent execution is idle, not when its
title is committed. The title generator commits the selected title through
`SessionEvent.Renamed` in `session/title.ts`.

Before advancing the `serial` and `summary-agent` phases, the harness separately
polls supported `sessions.get` until the synthetic title is committed, with
a 30-second bound. This is a completion predicate, not a fixed delay. Request
phase labels are captured on arrival and are never rewritten. Duplicate or
retried requests still fail the unchanged inventory assertions.

`title_regression.py` exercises a supported SDK `session.hook("title")` that
blocks before the HTTP request without modifying the event or SDK source.
Its unbarriered control holds the first title until main execution is idle,
advances to `reasoning`, then releases the hook. Its barrier case holds both
initial and summary-agent titles through main idle, releases each hook, and
awaits the title commit before advancing. Both cases must retain exactly 47
requests and the original schemas; the unbarriered case must fail only
`test_complete_case_inventory` with `serial: 4` and `reasoning: 2`.

```sh
python3 tests/opencode/transport/title_regression.py \
  --source /immutable/opencode-source \
  --bun /immutable/bin/bun \
  --tools-path /immutable/test-tools/bin \
  --output /tmp/title-regression --repetitions 3
```

This is a controlled scheduling regression, not a reproduction or causal
explanation of an earlier VM failure whose capture is unavailable. Full VM
qualification is a separate gate. `title-regression-evidence.json` records
the three controlled pairs, unchanged inventory, and original capture hashes.
The raw regression captures are not vendored; the original frozen fixtures
remain unchanged.

Import the Nix expression with the repository's pinned `pkgs` and `src`.
It returns the fixture check with `runtime`, `bun` and `runner` passthru values.
In a disposable Linux VM with user namespaces enabled:

```sh
teeport-opencode-transport --output /tmp/sdk-capture
```

Use the packaged `${runner}/bin/teeport-opencode-transport`, not an installed
user OpenCode command. It verifies source, runs the isolated real SDK and then
all 21 oracles. The fixed 120/180/10-second stage bounds and 128-request cap are finite.
Runtime source/profile failures deny the check; raw dependency/SDK errors,
requests and credentials are never printed to the test log.

For a workspace containing `teeport-codec`, the standalone probe feeds the
**original captured request bytes** through its real parser:

```sh
python3 tests/opencode/transport/codec.py \
  --workspace /path/to/teeport \
  --requests /tmp/sdk-capture/requests.json \
  --target /tmp/codec-capture-target \
  --launcher /immutable/bin/teeport-helper-launcher \
  --worker /immutable/bin/teeport-schema-worker
```

Run this inside the Rust 1.88 Nix shell. The result is **42 unchanged supported
bodies accepted/prepared and five incompatible bodies rejected**, including
actual isolated schema compilation when the immutable worker paths are supplied.
No root Cargo manifest or codec source modification is required.

Host namespace execution passes. `codec-evidence.json` scopes the preparation
count to previously compiled codec/schema artifact digests and immutable
workers; its exact source snapshot and candidate/reviewer identities are unset.
It is diagnostic evidence, not a clean integrated-candidate rebuild, VM test or
independent-builder report. A locked rebuild and rerun against the integrated
candidate's immutable workers in the required VM remain mandatory. `freeze.py`
can retain a newly reviewed synthetic capture; it is not an oracle generator.
