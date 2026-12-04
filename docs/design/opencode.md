# OpenCode V2 integration

The stock integration pins unmodified OpenCode V2 **2.4.3**,
`anomalyco/opencode@81e5d488bcc24575cf27c8fd5754b70f598ff27b`.
Its source archive SHA-256 is
`1bf9845df7d92e99cada2bd4c2c22081b977a180a95932cbc029f6569615105f`;
the offline SDK runtime NAR is
`sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=`.
[Transport provenance](../../tests/opencode/transport/provenance.json) records
the immutable acquisition and Bun 1.4.4 identity. This is an integration pin,
not an authenticated serving-path or live workflow qualification.
Implements OC-01–04, CRED-01–03, TOOL-01 and DOC-03.

## Documented configuration

V2 source references consulted for this contract:
[providers](https://opencode.ai/docs/providers),
[CLI provider accounts](https://opencode.ai/docs/cli/providers),
[config](https://opencode.ai/docs/config),
[models](https://opencode.ai/docs/models),
[agents](https://opencode.ai/docs/agents),
[compaction](https://opencode.ai/docs/compaction),
[policies](https://opencode.ai/docs/policies) and
[CLI](https://opencode.ai/docs/cli).
Recheck these against the exact pinned V2 candidate during qualification.
Do not replace V2 `providers`/`settings` with deprecated V1 field spellings.

### Stock setup

The complete [stock provider configuration](../../tests/opencode/stock/opencode.json)
uses only fields accepted by the exact pinned runtime. Copy it into the intended
project as `opencode.json`, preserving unrelated local settings. Its enabled
`teeport/coder` selection requires a separately configured daemon route alias
`coder` at `http://127.0.0.1:8787/v1`; adjust both sides together. The conservative
local limits are not a claim about any upstream model. Set them from the usable
decoded budgets of the selected encrypted route, including codec overhead.
Starting OpenCode does not start or configure Teeport.

The profile offers the stock `read`, `edit`, `write` and `shell` tools.
Supported built-in plugin directives disable the other tool modules, including
the separate `opencode.tools` module. The unrelated Ollama, LM Studio and vLLM
discovery plugins are also disabled, so their periodic local catalog probes are
not part of this Teeport-only setup. No custom plugin, schema rewrite, fork or
OpenCode patch is installed. Normal tool permissions and the surrounding
execution sandbox still apply. Broader catalogs need their own schema/profile
qualification. Do not add `model_reexecution`: the stock pin does not support it.
The retained proposal under `tests/opencode/reexecution/` is historical
experiment evidence, not a shipping dependency or configuration.

After the daemon is configured, use `/connect`, select **Teeport — Venice
E2EE**, and enter the Venice API key interactively. Use `/models` and choose
`teeport/coder`. Add a second account through `/connect`; selecting an existing
provider opens its account list for activation. The supported CLI alternative is
`opencode auth login teeport --method key`, then
`opencode auth switch teeport ACCOUNT_LABEL`. Run these yourself in the same
OpenCode server/profile that owns the session. Do not put the key in a file
committed to the project, in a Nix expression or on a command line.

The [transport fixture](../../tests/opencode/transport/README.md) exercises actual
SDK credential addition, switching, persistence, request-local Bearer propagation,
manual/automatic compaction and auxiliary routing against a synthetic HTTP
server. This is not a TUI interaction test or an actual-daemon encrypted
integration test. The stock configuration is decoded offline by
`tests/opencode/stock/check.ts` against the pinned source schema with unknown
properties rejected, including the unsupported retry control.

### Inert route-review example

The following complete credential-free `opencode.jsonc` is an **inert template**.
`REVIEWED_ROUTE_ALIAS` must become the local alias of a separately approved
route; replace the three token limits with that route's conservative *usable
decoded* budgets after accounting for codec expansion. The illustrative numbers
below are local caps, not assertions about a Venice model. Keep `disabled:true`
until that review and the live admission gate pass. A disabled-only catalog
cannot demonstrate a working MVP.

```jsonc
{
  "$schema": "https://opencode.ai/config.json",
  "model": "teeport/REVIEWED_ROUTE_ALIAS",
  "policies": [
    { "action": "provider.use", "resource": "*", "effect": "deny" },
    { "action": "provider.use", "resource": "teeport", "effect": "allow" }
  ],
  "compaction": {
    "auto": true,
    "background": false,
    "keep": { "tokens": 2048 },
    "buffer": "25%"
  },
  "agents": {
    "build": { "model": "teeport/REVIEWED_ROUTE_ALIAS" },
    "plan": { "model": "teeport/REVIEWED_ROUTE_ALIAS" },
    "general": { "model": "teeport/REVIEWED_ROUTE_ALIAS" },
    "explore": { "model": "teeport/REVIEWED_ROUTE_ALIAS" },
    "compaction": { "model": "teeport/REVIEWED_ROUTE_ALIAS" },
    "title": { "model": "teeport/REVIEWED_ROUTE_ALIAS" },
    "summary": { "model": "teeport/REVIEWED_ROUTE_ALIAS" }
  },
  "providers": {
    "teeport": {
      "name": "Teeport — Venice E2EE",
      "package": "@opencode/ai/providers/openai-compatible",
      "settings": {
        "baseURL": "http://127.0.0.1:8787/v1",
        "encoding": "none",
        "headerTimeout": 240000,
        "chunkTimeout": 30000,
        "timeout": 270000,
        "compaction": { "type": "summary" }
      },
      "compatibility": {
        "maxTokensField": "max_tokens",
        "reasoningField": "reasoning_content",
        "requireReasoning": false,
        "streamUsage": true,
        "requireFinishReason": true,
        "supportsPromptCacheKey": false
      },
      "body": {
        "parallel_tool_calls": false
      },
      "models": {
        "REVIEWED_ROUTE_ALIAS": {
          "name": "Reviewed encrypted text route",
          "modelID": "REVIEWED_ROUTE_ALIAS",
          "disabled": true,
          "capabilities": {
            "tools": true,
            "freeform": [],
            "input": ["text"],
            "output": ["text"]
          },
          "limit": {
            "context": 16384,
            "input": 12288,
            "output": 4096
          }
        }
      }
    }
  }
}
```

No provider `env`, static `apiKey`, Authorization override, inherited canonical
provider, plugin or database edit is needed. A native upstream `tools` flag does
not imply encrypted tools: `capabilities.tools:true` describes Teeport's emulated
function calling only when its codec and route have passed the tool gates.
Freeform, image, native reasoning extensions and Responses API are not enabled.
The fixed body overlay requests serial calls; the local API also rejects
parallel requests or histories. `reasoningField` preserves validated reasoning
when a qualified route supplies it, without enabling provider reasoning-budget
controls.
Any fields the pinned runtime adds must have an approved codec/API disposition
or cause qualification to fail; do not relax unknown-field rejection to make
the client work.

Run `/connect`, choose **Teeport — Venice E2EE**, and enter the Venice API key
interactively. OpenCode stores that provider account in its server SQLite
database; Teeport has no credential database. Run `/models` to select the
qualified alias. `/connect` again permits adding/activating another account;
the documented CLI equivalent is `opencode auth switch teeport ACCOUNT_LABEL`.
Do not print, query or edit credential rows. OpenCode's credential store and
conversation database are trusted plaintext storage outside Teeport's no-store
promise; protect that server account and backups accordingly.

The intended wire contract is exactly one `Authorization: Bearer <active key>`
per local completion request. Public docs describe connection storage, not proof
of byte-for-byte custom-runtime propagation. That behavior, including any model
discovery request, is a mandatory phase-3 local-stub gate below. Do not assert
it has been verified by reading the docs.

## Protect every conversation-bearing path

The root default is insufficient: sessions retain previous selections; agent,
command and variant references can override it, and unavailable defaults can
fall back. Review effective configuration from all ancestors through filesystem
root, `.opencode` directories, user/system/managed config, connected workspaces,
agent Markdown and command definitions. Select Teeport on existing sessions or
create new isolated sessions. Every custom agent/command must use the approved
alias or inherit a verified Teeport parent. No alternate-provider fallback is
permitted in the supported deployment.

The template explicitly routes hidden title/summary/compaction agents and
built-in primary/subagents. Summary compaction must use Chat Completions, not
native provider compaction; both manual and automatic compaction are tested.
V2 documents these hidden agents rather than a `small_model` setting; do not
invent a deprecated small-model field. Enumerate any additional small/auxiliary
requests the pinned release actually makes and prove they also use Teeport.
Leave warming disabled (the documented default), and reject unexpected cache
fields; warming, native compaction and arbitrary plugins are not qualified.

The provider policy denies other normal model-provider selections, but Teeport
does not control other configured providers, plugins making direct HTTP calls,
MCP services, web search, arbitrary tools or other applications. Project policy
can be superseded by higher-authority policy; it is not a global sandbox.
Deployment-wide enforcement requires separately reviewed managed policies and
network controls. Do not change user/global settings as part of this example.

## Timeouts and retries

With the [local API](local-api.md), first response headers wait for full upstream
completion. The 240-second header and 270-second total client bounds exceed the
default 15-second body receive plus 180-second Teeport execution budget and
network scheduling margin; increase them if local limits increase. Chunk timeout
only applies after replay begins and must exceed the bounded replay gap. Both
client and daemon remain finitely bounded.

The provider docs state that OpenCode retries timed-out requests up to three
times. They do not document a provider retry-disable setting; no such setting
is asserted here. Teeport never automatically retries inference and provides no
idempotency token/deduplication cache. A retry by OpenCode, a user, or compaction
recovery is a distinct request that may execute and bill again. Timeouts are
chosen to avoid the normal retry trigger, not to eliminate ambiguity after
transport failure. Qualify retries for all relevant error statuses as well.
The residual possibility of stock-client reexecution after an ambiguous send is
accepted for this integration and remains visible to operators. It is not a
claim of at-most-once client behavior. A client retry is a separate daemon
request: Teeport itself never retries inference, and encryption is mandatory
for every attempt. Do not patch OpenCode, invent a retry-disable field, or add a
plaintext fallback to mask this limitation. Live runs still need aggregate
request/token/cost bounds that count ambiguous attempts.

## Qualification

The source inventory, synthetic transport and coding-VM checks provide scoped
offline evidence, not live attestation or encrypted model-compliance results.
The [integrated `133d6758` full-driver ledger](../../tests/opencode/daemon/evidence/full-133d6758.json)
records one fresh four-scenario pass through the actual stock SDK, integrated
daemon and its own immutable schema helpers/encrypted HTTP fixture. All twelve
original oracles and natural SDK/fixture zero exits pass. It records thirteen
native requests, thirteen encrypted POSTs, six tool rounds, two titles and zero
privacy violations; each hostile case releases no text or tools. This uses
private synthetic admission and a test-owned kernel-clock trust input, not
authentic attestation, live model compliance or deployment.
The [five-run coding ledger](../../tests/opencode/coding-profile/candidate-6/series-3.json)
records five consecutive fresh full SDK/native-audit/codec VM passes:
50 native POSTs, 30 real tool rounds and 50 independent oracle executions.
The [actual-daemon ledger](../../tests/opencode/daemon/evidence/passing-vm.json)
records a separate passing four-scenario VM through the actual SDK, daemon,
isolated schema helper and encrypted HTTP fixture. Its happy path performs ten
encrypted inference POSTs and six real tool rounds. Each hostile response case
performs one encrypted POST and releases no text or tools. Credentials and
plaintext canaries remain confined. That fixture uses explicit test-only
synthetic admission and a root-initialized guest kernel clock, not authentic
hardware verification or independently established serving-path evidence.
The restored named check has a separate
[failed execution ledger](../../tests/opencode/daemon/evidence/named-check-cfc4266.json)
on `cfc4266`: its happy path and two hostile scenarios pass, but the
invalid-protected client and its oracles fail for an unclassified cause.
The rebuilt fixture executable differs from the expression-based pass.
The `cfc4266` named check is not qualified by that earlier passing artifact.
A single [targeted diagnostic](../../tests/opencode/daemon/evidence/targeted-invalid-protected-1.json)
passes invalid-protected with the same immutable named fixture, SDK and workers,
but does not reproduce the named failure or establish its cause. It is not a
passing full check and adds no timeout, retry or terminal-observation workaround.
The [readiness contract audit](../../tests/opencode/daemon/evidence/readiness-contract-audit.json)
separately establishes source/unit-only corrections: the first existing planned
prompt awaits native plugin activation before a single strictly bounded catalog
assertion. Credentials and fetch guards are installed first; no model operation
is added. Catalog work consumes the existing post-prompt wait window without
resetting it. Its [fresh full-driver execution](../../tests/opencode/daemon/evidence/full-c20e069.json)
on `c20e069` fails at the unchanged 160-second happy SDK-process limit after
persisted workflow completion; all three hostile scenarios pass. Eleven of
twelve oracles pass and all four catalog observations are timely, but that
failed execution does not qualify its source. The separate integrated pass
neither explains nor regrades either historical failure.
Read-only [shutdown triage](../../tests/opencode/daemon/evidence/lifecycle-triage.json)
and units distinguish final persistence, owned-request cancellation, runtime
disposal and process quiescence. The added fixed lifecycle diagnostics have no
effect on budgets or termination acceptance. A
[scoped happy-only diagnostic](../../tests/opencode/daemon/evidence/happy-diagnostic-55f4c9b.json)
passes all six original oracles with natural SDK/fixture zero exits and
observed SDK close/main return. It measures SDK close at 6,203 ms and retains
ten encrypted POSTs, six tool rounds and zero privacy violations.
This is not full four-scenario qualification or evidence of either historical
failure's cause.
The [integrated `133d6758` preparation](../../tests/opencode/daemon/evidence/prepared-133d6758.json)
records evaluation-only identities for that source's own fixture, workers and
full-check driver. It performs no heavy build or VM execution and establishes
no ELF identity or new qualification result.
Use synthetic content and test credentials until the separately authorized live
gate. Fill route and policy values from the release manifest rather than guessing
budgets or evidence provenance. The following procedures distinguish the
remaining UI, actual-daemon and live boundaries.

1. Provision a disposable NixOS VM or isolated user with no real accounts,
   ancestor/project configs, ambient provider variables, connected Console,
   imported legacy credentials or user plugins. Pin an exact OpenCode V2
   binary/runtime package and record hashes. `--standalone` selects a private
   server; it does not by itself isolate data/config or system policy.
   Inside that environment:

   ```sh
   opencode --version
   opencode --standalone /work/teeport-synthetic-project
   ```

2. Use a loopback stub, not a production-network exception. Install the template
   only in that disposable project, substitute a synthetic alias and enable it
   for the stub. The stub checks exact endpoint, method, Host, Content-Type,
   Accept, identity body encoding, one Bearer value, request fields, JSON/SSE
   consumption and cancellation. It returns no real content and logs no bodies
   or headers; its in-memory assertions report boolean/counter summaries only.
3. Through `/connect`, add synthetic keys A and B, send a completion after each,
   switch back to A via the account UI and CLI, and exercise concurrent requests
   around a switch. Assert in memory that each request carries its selected
   account's exact key, no duplicate Authorization, no stale default header,
   and no unexpected forwarding to discovery/verifier endpoints. Test missing
   credentials, malformed header handling and upstream 401. Test that account B
   cannot reuse account A's admission/evidence partition.
4. Exercise new/existing sessions, explicit model choice, all built-in and
   custom agents, commands, title/summary, and manual/automatic compaction.
   Capture synthetic sentinels only inside the stub and assert every
   conversation-bearing call goes to Teeport. Try an unavailable model and
   alternate-provider selection; assert policy blocks them. Catalog capability
   flags are not acceptance evidence for these paths.
5. With the daemon and synthetic upstream/evidence fixtures, test every emitted
   client field against the strict API registry. Compare complete JSON and SSE,
   full history and encoded context limits, tool schemas/choice/call IDs/results,
   invalid/truncated generation denial, delayed headers and no partial calls.
   Test completion near each deadline, client cancellation, disconnect before
   headers and mid-replay, all error classes and OpenCode retry counts.
   Assert zero upstream inference on every pre-admission denial.
6. In a separately authorized live run, replace the alias and budgets from the
   reviewed route/policy record; do not enable a route solely because it appears
   in Venice's catalog. Complete the required three multi-round workflows, then
   the frozen twenty-workflow qualification with at least nineteen correct
   completions without manual repair under the acceptance contract. Record
   first-attempt failures, every retry, ambiguous sends, total tokens and spend
   against explicit aggregate limits. Stop when any budget is reached.
7. A separate reviewer records exact versions/hashes, policy and route, all
   request-path observations, retry/cancel behavior, sanitized evidence and
   pass/fail/blocked findings. Pin that exact OpenCode version in the release;
   upgrades require repeating these gates. Documentation-only source inspection
   is not a passing integration test.
