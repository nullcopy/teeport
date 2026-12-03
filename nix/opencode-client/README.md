# Teeport-maintained OpenCode V2 client

This is explicitly maintained, patched OpenCode **2.4.3-teeport.1**, not an
unmodified upstream release. Its base is
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`. The patch changes no crypto,
attestation, provider protocol or upstream `bun.lock`. The upstream MIT notice
is retained. Only `x86_64-linux` is advertised.

## Integration contract

`import ./nix/opencode-client { inherit pkgs; }` returns:

| Attribute | Contract |
| --- | --- |
| `package` | Compiled terminal client/server; `bin/opencode-teeport` and `bin/opencode` |
| `runtime` | Exact patched embedded SDK source and frozen installed dependencies |
| `dependencies` | Fixed-output upstream source with CLI/SDK development and production dependencies |
| `bun` | Bun 1.4.4, pinned archive |
| `checks` | Official affected-package typechecks, core/AI regressions, typed config validation |
| `runner` | `bin/teeport-opencode-reexecution --output NEW_DIRECTORY`; actual SDK faults |
| `revision`, `version` | Upstream revision and explicitly suffixed maintained version |

An optional `src` argument selects Teeport sources for `checks`/`runner`.
Suggested parent-owned flake bindings: packages `opencode-teeport`,
`opencode-teeport-sdk`, `opencode-reexecution`; check `opencode-client`.

The upstream release builder uses a fixed version/channel and
`--single --skip-install --skip-web-ui`. It compiles the actual terminal binary
and server, not a TypeScript launcher. Embedded web assets are omitted; this is
not the desktop/web distribution. The wrapper disables automatic upstream
updates. Upgrade through this maintained Nix pin, not an unmodified binary.

`manifest.json` binds the upstream revision, unchanged lockfile, complete patched
source tree, per-file before/after hashes, patch hash, Bun NAR, dependency/source
NARs and compiled executable hash. `default.nix` contains the exact frozen
install command with lifecycle scripts disabled. The package retains its
manifest and exact SDK closure under `share/teeport-opencode/`. Qualification
refuses a different SDK closure or executable; a version string is insufficient.

## Supported provider configuration

`teeport.json` is a complete credential-free template for **this package only**.
`model_reexecution` is unsupported by the unmodified upstream pin. The published
`$schema` URL describes the upstream fields, not this maintained extension.
`verify-config.ts` decodes the template with the exact packaged typed schema
and normalization code.

Substitute a separately reviewed route alias and conservative usable token
budgets. Leave `disabled: true` until admission and live qualification authorize
enabling it. The template does not approve a live route.

Run `/connect`, choose **Teeport — Venice E2EE**, and enter the caller's Venice
key interactively. The native provider supports accounts without a plugin,
environment API key, fixed Authorization header or database edit. OpenCode
stores that account in its trusted plaintext server database; Teeport receives
the selected account's key on the completion request and must not persist it.
Switch through `/connect` or `opencode-teeport auth switch teeport ACCOUNT_LABEL`.
Never put real keys in Nix, examples, command arguments or test evidence.

Primary/subagents, title, summary and compaction explicitly name Teeport.
Summary compaction uses Chat Completions, not native compaction. Warming,
experimental Code Mode agents and memory are disabled. Provider policy denies
other normal provider selections, but is not a network sandbox. Review existing
sessions, overriding configs/agents/commands/variants, managed policies, plugins
and tools separately.

At this pin, stateless `experimental.generate.text` uses the server's **global
config Location**, not the current project. A project-only configuration cannot
route every stateless request. Put the approved provider, policy and
no-reexecution control in reviewed server/global scope when allowing stateless
calls, or prohibit those calls. Session `generate` uses its Session Location.
The isolated fixture explicitly readies both Locations.

## Retry policy and shipped provider audit

`model_reexecution: "never"` is captured per logical operation and disables
session retry hooks, post-output retry, full-request/context-overflow recovery,
output-limit continuation, buffered retry/tool-choice fallback, manual/automatic/
background compaction retries and shrinking fallback, title-model fallback,
stateless text/image/decision retry wrappers, and automatic resumption of
orphaned executions after server restart.

Intentional new requests and ordinary tool-result continuations remain new
operations. There is no body-hash cache, fake idempotency key, remote cancellation
promise or billing guarantee. Fixed errors and `X-Should-Retry: false` are not
substitutes for client-side control.

The profile selects bundled native
`@opencode/ai/providers/openai-compatible`, **not** `@ai-sdk/openai-compatible`
or a dynamically installed AI SDK provider. `Provider.loadPackage` selects the
built-in module. `ModelResolver` supplies the selected credential to bearer auth.
`OpenAICompatibleChat` uses the native route client, HTTP transport and
`RequestExecutor.executeOnce`; that path contains no internal inference retry
wrapper below the patched core controls. Full AI regressions and packaged SDK
requests exercise it. Media status polling is not Chat Completions dispatch.
Third-party provider packages, arbitrary plugins, explicitly retrying scripts
and direct HTTP tools are outside this supported profile.

The retained SDK checks also add/switch synthetic accounts, verify independent
in-flight A/B requests around a switch, and test missing/invalid credentials.
They call the credential API used by `/connect`; they do not claim an interactive
TUI walkthrough. Credential bytes remain in the isolated fixture's memory/tmpfs.

Title tasks emit one fixed, content-free `title generation settled` signal only
after the entire task, including fallback decisions and durable settlement.
The SDK fixture waits for that terminal barrier: `session.wait` is not a title
join and there is no observation sleep. Background compaction uses its existing
terminal failure signal.

## Maintenance and removal

Teeport maintainers own this distribution. Upstream acceptance is not a
prerequisite for using this explicitly maintained package.

1. Review each exact upstream source, typed config, provider call path, retry/
   recovery site, startup recovery and task lifecycle. Keep the base unless
   evidence justifies an update.
2. Apply the patch in a fresh scratch copy. Dependency changes require explicit
   review, an updated lock and new dependency NAR.
3. Run `update-patch.py --base BASE --source EDITED_SOURCE` to regenerate patch
   and source identities. Rebuild and update runtime/executable hashes and the
   package NAR in `evidence/maintained-build.json`. To calculate a new runtime
   hash, build `runtime.overrideAttrs (_: { outputHash = pkgs.lib.fakeHash; })`
   and use the reported hash. A cached fixed-output runtime is not evidence that
   a new patch was applied; package compilation independently checks its source.
4. Run `checks`, the actual release builder, an independent rebuild comparison,
   typed config validation and `runner` against that newly packaged build.
   Retain sanitized aggregate evidence with exact identities.
5. Rerun integration/credential/daemon/VM gates against the same package. SDK
   fault qualification grants neither live admission nor unrelated release gates.

Remove the patch only when an exact upstream release supplies the same supported
controls and passes these fault, lifecycle and integration tests. Pin and qualify
that release, remove the maintained-only field where appropriate, and retain
historical evidence under its original identity. Never relabel proposal evidence
or silently substitute upstream.
