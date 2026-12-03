# Pinned OpenCode retry policy

## Status

**BLOCKED:** OpenCode V2 2.4.3 at
`81e5d488bcc24575cf27c8fd5754b70f598ff27b` has no supported configuration-only
control that disables ambiguous automatic reexecution across all required
request paths. This is not a deployment qualification. Admission, evidence,
credential isolation and release checks remain separate mandatory gates.

The immutable [source archive](https://codeload.github.com/anomalyco/opencode/tar.gz/81e5d488bcc24575cf27c8fd5754b70f598ff27b)
has SHA-256
`1bf9845df7d92e99cada2bd4c2c22081b977a180a95932cbc029f6569615105f`.
All source citations below refer to that revision.

## Configuration and retry ownership

The [named provider settings](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/schema/src/provider.ts#L80-L103)
include timeouts, compaction, cache, transport, encoding and TLS, but no retry
control. [Provider/model settings](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/schema/src/config/provider.ts#L10-L18)
also accept package-specific JSON; acceptance alone does not make a field a
supported OpenCode control. `maxRetries: 0` is not a recognized native
model-request retry control at this pin. An inner AI/provider library's retry
setting would not disable the separate server retry loops.

No universal retry switch exists in the pinned root, agent, model, session,
project or experimental configuration. Relevant definitions include the
[root schema](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/schema/src/config.ts#L26-L121),
[agent schema](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/schema/src/config/agent.ts#L11-L26),
[compaction schema](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/schema/src/config/compaction.ts#L16-L27)
and [experimental flag registry](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/schema/src/config/flag.ts#L10-L40).

The official V2 [configuration guide](https://opencode.ai/docs/config) and
[provider timeout guide](https://opencode.ai/docs/providers#timeouts) document
timeouts, not a universal retry-disable control. These documentation URLs are
mutable; the pinned source determines this finding.

| Request path | Server behavior |
| --- | --- |
| Ordinary session generations, including those surrounding built-in `read`, and explicit summary-agent sessions | The [session step](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/session/runner/step.ts#L237-L258) schedules eligible failures for retry; [post-output failures](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/session/runner/step.ts#L317-L318) can also produce another attempt. |
| Manual and automatic compaction | The shared [delivery loop](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/session/compaction.ts#L666-L735) uses the session retry policy. |
| Buffered session generation | Calls are explicitly wrapped in [ModelRetry.retry](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/session/generate.ts#L125-L144). |
| Title generation | Its [direct stream](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/session/title.ts#L88-L111) has no retry wrapper, but [failure can trigger a primary-model fallback](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/session/title.ts#L152-L156) when the selected and primary model references differ. Equal references suppress that fallback, not other retry loops. |

The shared policy hard-codes [ten general retries](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/model-retry.ts#L22-L36)
and [three timeout retries](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/model-retry.ts#L63-L101).
The actual SDK transport fixtures observe **four attempts for header stalls and
four for chunk stalls**. The ten-general-retry allowance is a source/policy
finding, not an assertion that every failure path has exhausted ten retries in
an actual transport test.

Header timeout becomes a [Transport error with code `Timeout`](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/ai/src/route/executor.ts#L183-L192).
The [retry classifier](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/ai/src/schema/errors.ts#L213-L239)
allows transport failures with ambiguous or unspecified delivery; this is not
the separately non-retryable `Timeout` reason. Disabling timeouts removes only
those triggers, not disconnects or incomplete-stream failures. Agent step limits
and disabling automatic compaction do not disable retries within a call.

The [session retry hook](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/core/src/session/runner/retry.ts#L32-L54)
can veto a proposed retry through plugin behavior. It is not a configuration-only
solution and does not establish universal coverage of buffered retry paths.

## Response hints and framing

The actual SDK fixtures observe one send for a complete 503 response carrying
`X-Should-Retry: false`. The [retry-hint implementation](https://github.com/anomalyco/opencode/blob/81e5d488bcc24575cf27c8fd5754b70f598ff27b/packages/ai/src/schema/errors.ts#L196-L225)
uses the hint only for retained HTTP error responses with status **≥400**.
Missing headers cannot convey it. A successful 200 response's hint is ignored
for a later streaming failure. Teeport's fixed error hint is a local decision,
not permission to reflect upstream headers or a universal no-reexecution rule.

The SDK fixture also accepts a stop event without `[DONE]`. That observation
does not by itself establish a production client-release failure: Teeport's
successful encoder prepares complete, validated, bounded SSE with exactly one
`[DONE]`. It must continue to reject incomplete upstream generations and release
nothing before complete validation. Ambiguous transport loss and client resend
remain a separate unresolved gate; malformed fixture acceptance does not weaken
Teeport's own validation or encoding obligations.

## Required upstream resolution

A supported upstream change must provide a typed universal no-reexecution policy
and honor it across session retries, buffered generations, compaction/background
work and title fallback. It must suppress resend after ambiguous delivery,
including header/body timeout, disconnect and incomplete-stream failure, rather
than configuring only an inner library.

Qualification requires a newly pinned upstream revision and actual SDK fault
tests for every relevant path. Count dispatches per logical generation, including
failures before headers and during replay; assert no automatic redispatch after
an ambiguous send. Test intentional identical new requests separately.
Session/project metadata or a request-body hash cannot distinguish those new
requests from retries. No idempotency guarantee or deduplication scheme is
inferred or introduced here.

## Isolated upstream proposal and regression

[`../reexecution/`](../reexecution/README.md) contains an upstream patch artifact
against this pin, five policy regression tests and a real SDK fault matrix.
The proposal's typed root policy is **not supported by the unmodified pin**;
the shipped configuration and source pin are unchanged.

Across session, buffered generation, manual/automatic/background compaction
and title fallback, all five fault classes produce two baseline sends and one
proposal send per logical operation. The baseline fixture deliberately stops a
second retry with a terminal local error; it does not replace the four-attempt
timeout observations above. Intentional byte-identical new requests each still
dispatch separately. Source/dependency hashes, evidence and the title
observation-window limitation are explicit in that directory.

Source review of upstream V2 2.4.4 and the inspected `dev` revision finds the
same retry implementation, buffered wrappers and title fallback. Those source
reviews are not SDK qualification. The proposal still needs upstream review,
complete provider/lifecycle coverage, full upstream tests, and a supported
release before Teeport can repin and clear this blocker.
