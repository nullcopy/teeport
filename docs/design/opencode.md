# OpenCode V2 integration

This specifies the supported integration, not a claim of tested compatibility.
The exact qualified OpenCode release, package hash, Teeport revision, policy
fingerprint and route are **unset until qualification**. No live route is
approved by this example. Implements OC-01–04, CRED-01–03, TOOL-01 and DOC-03.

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
If the pinned release's retry behavior violates the agreed request/cost bounds,
record a blocker rather than claim retry safety. Never resume via plaintext.

## Qualification

These are required future tests, not commands executed by this documentation
assignment. Use synthetic content and test credentials until the separately
authorized live gate. Fill placeholders from the release manifest rather than
guessing versions, routes, budgets or test-runner filenames.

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
