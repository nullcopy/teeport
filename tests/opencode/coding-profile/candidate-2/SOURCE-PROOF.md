# Native configuration control at the source pin

Source: `anomalyco/opencode@81e5d488bcc24575cf27c8fd5754b70f598ff27b`.
Paths and line numbers below refer to that immutable revision.

## Declaration selection

- `packages/core/src/tool/plugin/opencode.ts:99,213-229` registers the
  `opencode.tools` module and its `worktree_remove` tool with namespace
  `opencode` and permission action **`edit`**. Execution also asserts `edit`.
- `packages/core/src/tool.ts:355-367` skips hidden tools and whole-action-denied
  tools using `tool.options?.permission ?? name`. A permission rule denying
  `opencode_worktree_remove` does not match `edit`. Denying all `edit` would
  remove the needed edit/write tools too.
- `packages/core/src/permission/policy.ts:99-145` computes whole-action denial
  over reachable resource effects. Narrow file allows keep `edit` reachable.
- `packages/schema/src/config/agent.ts:11-26` provides native agent permissions,
  not a native agent `tools` allowlist. No guessed `tools` map is used.

## Supported module disable

- [Plugin control](https://opencode.ai/docs/plugins#control) documents `-ID`
  removal, prefix wildcards and later re-enablement; this is not deprecated.
- `packages/core/src/config/plugin/source.ts:119-123` translates `-ID` into a
  remove operation.
- `packages/core/src/plugin/supervisor.ts:25-40,94-98` resolves exact IDs, removes
  their enabled entries unless guarded, and excludes disabled modules from
  activation. This is before tool registration, not HTTP request filtering.
- `packages/core/src/plugin/internal.ts:229,277` includes `OpenCodeTools.Plugin`;
  the only guarded IDs belong to the Console provider and config-policy
  modules, not `opencode.tools`.

The candidate appends **`"-opencode.tools"`** to the original profile's native
`plugins` configuration. This explicitly disables the entire intrinsic module;
it does not claim a tool-name permission deny works. The original four stock
tool modules, original file/command permissions and provider are unchanged.
No package is added, no plugin implementation is supplied, and no HTTP tools
declaration or schema is rewritten.

## Preregistered sends and completion

- `packages/core/src/session/runner/step.ts:282-330` settles real tool results;
  `packages/core/src/session/runner/llm.ts` handles step outcomes and continues
  after tools. Three serial fixture tool calls then `stop` require four main
  generations.
- `packages/core/src/session/runner/llm.ts:205` schedules an initial title for an
  untitled root session. `packages/core/src/session/title.ts:79-109,152-169`
  streams one title attempt and commits the rename. A successful selected
  title avoids its fallback attempt.

With warming/automatic compaction disabled and successful bounded SSE replies,
the preregistration expects four main and one title POST per case, ten total.
Extra sends, fields or tools reject the original request and fail the oracles.
The title barrier observes the committed title via supported `sessions.get`,
not session idle. The first candidate's four POSTs and zero tool rounds remain
independent failed evidence.

Budgets are mandatory: source verification 120 seconds, SDK 180 seconds,
oracles 10 seconds; parent outer limit 320 seconds. Source verification imports
the unchanged transport verifier in its own subprocess and checks all 15,759
entries and the lock before SDK startup.
