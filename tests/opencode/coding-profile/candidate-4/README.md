# Fourth candidate: full native request contract

This is offline mocked-model compatibility evidence, not TOOL-04/05, V14,
G2 approval, live inference, production admission or deployment qualification.

## Immutable failed candidates

The first three candidates remain separate and byte-preserved: 4, 6 and 4
POSTs respectively, with zero completed tool rounds. Their failures are harness
configuration/contract defects, not upstream failures:

1. The intended stock-module selection also offered the intrinsic worktree tool.
2. Permissions targeted different paths than the new cases.
3. The declaration allowlist omitted native `function.strict: false`.

## Complete offline audit

`offline.ts` imports the pinned native `OpenAIChatBody` fields and validates
**all 14 original bodies**, including their message structures and value types.
It checks the original HTTP target, content type, length, synthetic key and
decoded/body equality without modifying or reserializing the stored bodies.
Every selected four-tool declaration, including descriptions, parameters and
strict mode, is compared across the original captures.

The body whitelist is checked against the successful transport suite's existing
whitelist (`transport/test_transport.py:110-120`) by reading that file only.
The old 47-request suite is not executed, changed or recaptured. The candidate
allows only the relevant native/transport-whitelist intersection: model,
messages, tools, tool choice, stream/usage, serial-call control, max tokens,
temperature and top-p. The transport whitelist's `n` is not in the pinned
native body schema, is not emitted here, and is not admitted by this profile.
Reasoning/cache/media/provider-specific controls remain outside this profile.

Audit result for candidate 3:

- No mismatch with the native request schema or supported body whitelist.
- Exact original wrapper keys: `type`, `function`.
- Exact function keys: `name`, `description`, `parameters`, `strict`.
- The sole mismatch with its previous fixture contract is the omitted
  `strict: false` member. Its complete body and selected schemas need no rewrite.

The **same `httpContract`/`requestContract` functions** are used by offline replay
and the fourth capture server. All 14 requests are replayed from `body_utf8`:
12 pass; the first candidate's two main requests are intentionally rejected
because they include the unsupported intrinsic fifth tool. Both candidate-2
and all candidate-3 requests pass as native requests, including the native
histories containing permission-error results. Admission of a native request
does not turn its failed workflow into success.

Mutation tests reject extra fields at body/message/tool/function levels,
strict true or omission, changed schemas/descriptions, other names, duplicate
declarations, malformed history, missing output, nonzero/missing/string exit
codes, signals, timeouts, killed/truncated/background states, changed readonly
files, absent/unrepaired artifacts, error tool states and extra/missing sends.
The healthy ten-request/six-completed-state input is explicitly **synthetic
static data**, not observed SDK/tool execution. It is also checked by the
native body decoder. Synthetic shell metadata comes from the actual pinned
`ShellResult.metadata` function, not a guessed shape.

## Source proof

All citations refer to
`anomalyco/opencode@81e5d488bcc24575cf27c8fd5754b70f598ff27b`:

- `packages/ai/src/protocols/openai-chat.ts:55-65,180-207,222-249` defines native
  wrappers, messages, fields and types.
- `:420-428,823-830,890-905` emits `strict: false` for this generic provider/base
  URL. Its omission is not permitted by this exact profile, even though the
  general native schema makes strict optional.
- `packages/core/src/tool/plugin/shell.ts:113-133` preserves output text and
  records status plus `ShellResult.metadata`; `:210-220` sets completed status
  for a settled foreground result.
- `packages/core/src/shell/result.ts:23-31,51-73` defines exit, truncation and
  failure metadata. A successful foreground verification has status completed,
  integer exit zero, no truncation and no signal/timeout/killed flags.
- `packages/core/src/shell.ts:771-796` preserves the complete small UTF-8 output,
  including its final newline. Exact verifier output is the planned canary
  plus one newline, with no appended error/notice text.
- `packages/core/src/tool-output.ts:84-99` preserves already bounded shell
  results and small untruncated results.
- `packages/core/src/tool/plugin/write.ts:58-62` returns the new file resource;
  `tool/plugin/edit.ts:360-361` returns the edited resource. Completed states
  must also have exact original arguments, the planned result canary and no
  error field.

## Reused permissions and bounded preregistration

The exact candidate-3 configuration, two-case plan, paths and commands are reused
in a **new namespace/profile/output path**. `profile.json` makes this explicit.
No permission or command resource changes, so the existing 31-decision native
policy proof is reused by hash without rerunning it.

Expected traffic remains ten POSTs: read/edit/shell and read/write/shell,
each followed by a final generation and one observed committed title.
All initial readonly verifier/specification bytes must remain unchanged;
the repaired function and new script must match their independent expected
bytes. Both real foreground shell verifiers must exit zero with exact output.

Mandatory subprocess budgets remain 120 seconds for original source/lock
verification, 180 for SDK execution and 10 for oracles; measured parent cap
320 seconds. The runner checks the offline proof hashes before SDK startup.
It preserves original HTTP bytes and never filters/normalizes requests or tools.
No SDK/provider/schema/plugin implementation is changed.
Only one explicitly authorized fourth-candidate capture may run. If it fails,
the capture is retained and no subsequent attempt is authorized.

## Observed single-capture result

The fourth candidate completed exactly **ten original POSTs**:

| Case in the new private profile | Main POSTs | Title POSTs | Actual completed tools |
| --- | ---: | ---: | --- |
| `repair-3` | 4 | 1 | `read`, `edit`, `shell` |
| `create-3` | 4 | 1 | `read`, `write`, `shell` |

All six real built-in tool states completed successfully. Both foreground shell
verifiers returned integer exit zero, completed/untruncated metadata, and the
exact canary output with one newline. The addition function was actually
repaired; the UTF-8 greeting script was actually created. Their observed file
bytes equal the independent expected artifacts. Both verifier scripts and the
readonly specification remain unchanged. Both final assistant messages and
actual committed titles match the preregistration.

All eight main requests offer exactly the four selected tools with original
schemas and native `strict: false`. No fields or body bytes are normalized.
The fetch hook blocked three built-in nonfixture discovery attempts before
send; none carried sensitive data. Only the ten fixture POSTs were sent.

All 15,759 original source entries and the lock verified. Source verification,
SDK and independent oracle stages succeeded in 1,506 / 2,533 / 143 ms, under the
mandatory 120 / 180 / 10-second limits. The measured parent composition
succeeded in 4,264 ms under 320 seconds.

`fixtures/` preserves original request/response bytes, actual SDK histories,
file snapshots, titles and measured execution. Its manifest hashes the capture
and contract/proof inputs. `verify-capture.ts` rechecks those frozen bytes and
states using the unchanged pre-capture contract without starting an SDK.

```sh
python3 tests/opencode/coding-profile/test_coding.py --candidate-4
bun tests/opencode/coding-profile/candidate-4/verify-capture.ts
```

These results establish only the bounded synthetic SDK/tool compatibility case,
not live-model usefulness, Teeport encrypted-transcript compliance or any
release/admission approval. Candidates 1–3 remain immutable failures. No fifth
configured candidate is included. Independent source review and the pure Nix
contract check pass. The check reruns the 31 native permission decisions and
14-body/38-mutation audit, validates the retained capture, and starts no SDK
sessions or HTTP sends. The separate contained codec/crypto replay also passes:
ten prepared original bodies, six synthetic call completions and four synthetic
text completions. It uses the real immutable schema worker and crypto/wire APIs
without starting SDK sessions. Independent fresh SDK VM setup at frozen
`01685eb` fails after successful source verification: SDK exit one without
timeout, last phase `catalog`, zero cases/requests/responses. The exact catalog
or credential setup failure cause is unrecorded; no retry follows it.
The host capture and synthetic replay do not qualify that VM boundary or
encrypted model compliance.
