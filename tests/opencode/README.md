# OpenCode V2 source-derived offline inventory

This is **P2-01b subset evidence**, not V14, a live workflow or an approved
route. The stock integration pins the unmodified **2.4.3 source**
`anomalyco/opencode@81e5d488bcc24575cf27c8fd5754b70f598ff27b`; it does not
establish live qualification of that release. `provenance.json` records the immutable
archive URL/SHA-256 and exact SHA-256 of all 65 copied files.

## Extraction and reproduction

`upstream/` contains unmodified public source, including the MIT notice in
`upstream/LICENSE`. No service, credential database, or private conversation
is read. No OpenCode application, plugin, tool executor or transport is started.
`history.py` creates synthetic common-LLM input, not observed user traffic.
These statements describe the source-extraction harness only. The separate
[transport](transport/README.md), [coding](coding-profile/README.md) and
[actual-daemon client](daemon/README.md) have their own execution boundaries.
The [stock configuration](stock/README.md) is decoded by the pinned runtime
schema and requires no OpenCode patch or custom plugin.

`capture.ts` evaluates exact source line slices from the pinned archive:

- Built-in `Input` declarations and their actual schema dependencies.
- Effect **4.1.0**, pinned by upstream's catalog and this directory's
  `package.json`/`bun.lock`. The Nix check pins its unmodified npm archive to
  SHA-256 `41705a35c964192dfc742863f0e099727ccda7ff2bd67a06d09b093a336f2b0e`.
- The actual `core/src/tool/runtime.ts:224–320` conversion/normalization.
  Upstream itself flattens conjunctions, inlines references and removes the
  redundant safe-integer extrema. Teeport's numeric domain still applies.
  This harness does not delete, rename or rewrite schema constraints.
- The actual Chat Completions `lowerMessages` and supporting functions
  (`ai/src/protocols/openai-chat.ts:402–755`). Only text/JSON function-call
  branches are exercised. Unloaded dependencies remain unbound: reaching
  those branches fails extraction rather than supplying a mock behavior.

`slices.json` lists exact file/ranges. Namespaces, imports, function invocation
and output serialization are harness scaffolding, not an OpenCode source patch.
`schemas.json` is actual converted schema output. `transport.json` is actual
**message lowering output**, not a full HTTP capture: route/body overlays,
header/auth handling, serialization validation and response consumption are
outside this executable subset.

From a Rust 1.88 Nix development shell:

```sh
python3 tests/opencode/extract.py
python3 -m unittest discover -s tests/opencode -p 'test_*.py'
CARGO_TARGET_DIR="$TMPDIR/teeport-opencode-schema-target" \
  python3 tests/opencode/check.py --rust
```

To independently compare copies to the downloaded immutable archive:

```sh
python3 tests/opencode/extract.py --archive /path/to/81e5d488.tar.gz
```

With Bun and the exact Effect package available, `bun capture.ts --check` from
this directory regenerates in memory and rejects any fixture or slice drift.
`bun install --frozen-lockfile --ignore-scripts` provisions that single
dependency; it is a public-source acquisition step, not an offline test.
The Nix check instead supplies the content-pinned archive, without network in
the check. It uses the caller's pinned Rust platform and adds no root manifest.

## Schema/profile matrix

`profile.json` exhaustively partitions the 25 tool-plugin modules imported by
`core/src/plugin/internal.ts:74–100`. Module inventory is not a claim that
every dynamic tool or plugin has been runtime-extracted.

| Disposition | Captured built-ins |
| --- | --- |
| Real preflight accepts unchanged; positive/negative/extra-key arguments checked by the real isolated compiler/evaluator | read, glob, grep, shell, write, edit, patch, skill, webfetch, websearch, question, todowrite, cd |
| Real preflight rejects unchanged | subagent, opencode_session_interrupt |
| Excluded; no schema compatibility claim | artifact, automation, Code Mode agents, image/video generation, machine, MCP events/resources, opencode namespace, session search |

The incompatible schemas contain `sessionID.pattern: "^ses"`. Optionality of
subagent's argument does not permit ignoring its assertion. The interrupt
tool is `interrupt` in namespace `opencode.session` (flattened to
`opencode_session_interrupt` by `runtime.ts:339–342`) and only registers with
full Code Mode enabled. The complete stock
catalog therefore **does not pass** the narrow dialect. A supported Teeport
integration needs an explicit restricted tool profile, excluding incompatible
and unqualified tools using supported catalog selection/permissions.
`core/src/tool.ts:361` filters denied tool actions; effective schema suppression
still needs an isolated application test. Do not extend the dialect, strip
patterns, translate aliases, or claim that this proposed profile already works.
Schema compatibility alone does not authorize executing shell/web tools;
synthetic workflows still require their independent sandbox and approvals.

`arguments.json` contains independently authored positive/negative cases.
The patch positive tests the **schema only**, not patch grammar or execution.
Read's integer offset can be negative; its description is not a minimum.
Current parameter names are `path`, `patchText`, and skill `id`; historical
`filePath`, `patch`, or `name` spellings are not silently accepted.

## Provider and conversation source audit

Paths below are relative to `upstream/packages/`.

| Boundary | Source finding and disposition |
| --- | --- |
| Endpoint | `ai/src/protocols/openai-compatible-chat.ts:14–20` reuses OpenAI Chat and appends `/chat/completions`. It is not Responses. Real endpoint/Host/headers remain V14 work. |
| Root body | `ai/src/protocols/openai-chat.ts:873–925` emits stream true; usage streaming defaults on. Explicit `maxTokensField: "max_tokens"` is essential: an unknown custom provider otherwise defaults to the rejected `max_completion_tokens`. |
| Conditionally emitted extras | `openai-chat.ts:849–869,909–919` can emit penalties, seed, stop, metadata, safety identifier, cache/affinity keys, reasoning effort, verbosity, service tier and tool_stream. They are incompatible unless absent; these fixtures do not approve them. Unknown-field rejection stays intact. |
| Tool declarations | `openai-chat.ts:402–466` emits function schemas/argument JSON; freeform can instead emit custom tools. The profile must advertise no freeform. |
| Serial choice | `open-responses.ts:878–883` honors explicit `parallelToolCalls` or negates `disableParallelToolUse`. A root body overlay needs actual route testing; false does not repair already parallel history. |
| History | `transport.json` and independent Python oracles cover initial/three paired rounds, parallel calls, orphan result, pending call, interposed user, reasoning, and late system update. Parallel/orphan/pending/interposed forms are preserved by upstream and incompatible with Teeport. No auto-serialization is permitted. |
| Reasoning | Explicit reasoning_content/requireReasoning false yields the supported scalar on replay. Structured/opaque/other aliases can be emitted by other configurations; no alias guessing or acceptance is authorized. |
| Late system | Upstream deliberately XML-escapes and lowers chronological system updates to user text. That is an OpenCode provider transformation, not permission for Teeport to rewrite roles. |
| Compaction | `core/src/session/compaction.ts:282–320` selects compaction agent model or current model and distinguishes native from summary. Summary route must be selected explicitly; actual kept-tail history boundaries and manual/automatic compaction still need V14 coverage. |
| Auxiliary paths | `core/src/session/model-request.ts` exposes title and other preparations; `session/title.ts:152–156` may retry using the primary model. `session/runner/model.ts` has catalog fallback. Route all configured hidden agents and fallback catalog entries to Teeport; unavailable selections must not become another provider. Warming source is retained; leave it disabled. |
| Accounts/auth | `core/src/credential.ts` defines active integration credential selection, while `ai/src/route/auth.ts:43–47` constructs a Bearer header. Source inspection does not establish `/connect`, account switching, request-local credential binding, or header uniqueness. No account data is inspected. |
| Retries | `core/src/model-retry.ts:22–49` has ten general retries and a separate unreachable-network budget; timeout handling has its own cap. Do not infer a global three-attempt bound from timeout documentation or claim ambiguous-send safety. The transport harness measures actual sends. Residual stock-client ambiguous reexecution is accepted and documented; Teeport itself never retries inference and encryption remains mandatory. |

## Actual checks and remaining gates

On Teeport base `e5904abb72a57dbe0246e9dacdee233dc1fbcf9e`, Rust 1.88:
12 Python tests pass. The Rust probe executes the real `teeport_schema`
preflight: 13 accepted, 2 rejected, 41 assertions. Against immutable Nix-store
launcher/worker binaries it reports 80 assertions, including 13 valid,
13 invalid and 13 extra-property compiler/evaluator decisions. These are
content-free counts; no requests, outputs or error bodies are logged.

`nix/check-opencode-schemas.nix` reproduces source hashes, 12 Python tests,
byte-for-byte source recapture and real preflight offline. Its `probes` passthru
supplies immutable worker/launcher/probe binaries. For the required VM check:

```sh
opencode-schema-probe /immutable/tests/opencode \
  /immutable/bin/teeport-helper-launcher /immutable/bin/teeport-schema-worker
```

The fixtures directory must match this source candidate. Host isolated-worker
execution is not a VM or independent-builder report. The separate transport
harness covers real SDK HTTP/SSE, credential APIs, compaction/auxiliary routing
and retry/cancel behavior against a synthetic server. The coding harness
exercises real builtin tool execution. Neither is an actual production-daemon
encrypted integration or a live three/twenty-workflow result; source-schema
inventory alone cannot establish those boundaries.
