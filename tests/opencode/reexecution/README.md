# OpenCode no-reexecution qualification

The maintained client is defined in
[nix/opencode-client](../../../nix/opencode-client/README.md). It retains the
exact V2 base below and supplies an explicitly maintained package; upstream
acceptance is not a prerequisite. `packaged-run.py`, `packaged-sdk.ts` and
`packaged_oracle.py` qualify that package's SDK closure, with title-terminal
barriers, summary/stateless paths and recovery/fallback cases.

The retained `evidence/maintained*.json` records 46 fault cases with one
dispatch each, two byte-identical intentional new operations with one dispatch
each, and seven credential propagation/account-switch controls, including
concurrent requests, missing credentials and invalid credentials. It binds the
patched source, installed dependencies, compiled executable, package NAR,
configuration and fixture hashes. The build record retains six official
affected-package typechecks, 441 core regressions, 2,351 passing AI tests
(29 upstream skips), and an identical same-machine sandbox rebuild. This is
offline client qualification, not live route or whole-product release acceptance.

A successful four-step session completes three actual built-in `read` tool
call/result rounds with one inference dispatch per step under `"never"`.
These are intentional tool-result continuations, not retries of a failed step.

```sh
python3 tests/opencode/reexecution/test_packaged.py
```

## Historical unmodified/proposal evidence

`proposal.patch`, `proposal.json`, `sdk.ts`, `run.py`, `oracle.py` and the
baseline/proposal evidence remain historical, not qualification of the
maintained package. Their unmodified OpenCode base is V2 2.4.3 at
`81e5d488bcc24575cf27c8fd5754b70f598ff27b`. That evidence alone clears neither
API-04 nor OC-04.

## Upstream source review

`upstream-audit.json` records the 2026-12-03 source review of V2 2.4.4
(`5b84793faccfc258d866080ae3d9bdc3586c6ae9`) and the inspected `dev` revision
(`1a8580d778bd8ebadd12a66ee0c36790b87ebadb`). Their shared retry implementation,
buffered-generation wrappers and title fallback are byte-identical to the
current pin. Their root, provider, agent and compaction schemas have no typed
universal no-reexecution control. This review does not qualify either revision
or claim an exhaustive search of every upstream development branch. No newer
revision is substituted merely because it has a higher version.

## Proposal

`proposal.patch` applies to the exact current upstream pin. It adds the proposed
typed root policy `model_reexecution: "automatic" | "never"`, normalization,
documentation and five regression tests. **That field is not supported by the
unmodified pin and must not be put in configuration for that unmodified pin.**

The proposal captures policy per operation and gates:

- ordinary session retry decisions, including post-output retry;
- full-request recovery, overflow recovery and output-limit continuation;
- buffered generation and tool-choice fallback;
- manual, automatic and background compaction, including shrinking fallback;
- title fallback to a different primary model;
- stateless text/image/decision retry wrappers.

A retry hook cannot override `"never"`. Invalid policy values produce a
diagnostic and normalize to `"never"`, rather than disappearing into the
retry-enabled default. Ordinary tool-result continuations and intentional new
calls remain new operations. The policy does not deduplicate requests and does
not promise remote cancellation or billing behavior. External provider-package
and plugin implementations still need their own review.

The patch changes only twelve explicitly enumerated upstream source, schema,
test and documentation files. It changes no lockfile, crypto, attestation or
installed dependency. Copied upstream context retains the
[MIT notice](../upstream/LICENSE).

## Actual SDK regression

`sdk.ts` exercises the actual embedded SDK, configuration, credentials, native
provider, HTTP client and parser. No production Teeport daemon, Venice endpoint,
attestation endpoint, real credentials or real conversation is involved.

| Path | Header timeout | Body timeout | Disconnect | Incomplete stream | Local replay failure |
| --- | --- | --- | --- | --- | --- |
| Session | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 |
| Buffered generation | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 |
| Manual compaction | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 |
| Automatic compaction | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 |
| Background compaction | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 |
| Title, including primary-model fallback | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 | 2 → 1 |

Each cell counts HTTP dispatches for one logical operation: unmodified pin →
isolated proposal. The fixture supplies a terminal local 503 with the fixed
`X-Should-Retry: false` hint on a second retry attempt to bound the **baseline
experiment**, not as a solution. This explains the two baseline dispatches;
the existing transport fixture's four-attempt timeout observations remain valid.
Title fallback instead succeeds on the primary model.

Header stalls last 1,500 ms against a 1,000 ms header deadline. Body stalls
leave an HTTP 200 SSE body open against the same chunk deadline. Disconnects
error the HTTP response stream. Incomplete streams send synthetic assistant
text then close without a finish. Replay faults first receive a complete
successful HTTP result locally, then fail the SDK-facing replay stream.
HTTP 200 body-stall/disconnect responses and replay responses carry the false
retry hint: receiving that header does not prevent baseline redispatch.

Logical operations are identified by fixture invocation, not by body hash or
session/project metadata. Two additional, intentionally new buffered operations
use the same session, prompt and byte-identical request bodies. Both still
dispatch independently: one send each with the proposal, two each on the
baseline. No fake idempotency key or body-based deduplication is introduced.

Background cases wait for a content-free terminal failure signal from the
SDK logger; the logger discards all attributes, causes and other messages.
Title tasks have no public SDK join at this pin. Title cases use an explicit
5,000 ms observation window after dispatch and inspect the resulting title.
Session `wait` is **not** treated as a title join. Upstream lifecycle/join
coverage is still required for release qualification.

## Provenance, isolation and reproduction

`proposal.json` pins the patch, complete non-dependency source trees,
installed dependency-tree digest and both full runtime NAR hashes. The
unmodified baseline NAR is exactly the existing transport closure:

```text
sha256-f85BiZGF2OSOCpquSZ/wu21qtHTNe5dlBYeMY6LUbQM=
```

The isolated proposal NAR is:

```text
sha256-2G6OwLBNRcX7Be3HvBpyuavrb5XT9glEDH3UhebAehQ=
```

The original source archive hash, Bun 1.4.4 archive hash and frozen
`bun.lock` installation command are retained in
[`../transport/provenance.json`](../transport/provenance.json). Both executions
use the same installed production SDK dependency contents; a source tree with
additional or modified installed dependencies is refused.

Use a **new isolated scratch copy** of that baseline runtime to apply the
proposal. Do not modify a deployed runtime, the Nix store, user settings or the
shipped OpenCode pin. The runner never applies a patch itself:

```sh
cp -a --reflink=auto "$BASE" "$SCRATCH"
chmod -R u+w "$SCRATCH"
git -C "$SCRATCH" apply --unidiff-zero "$TEEPORT/tests/opencode/reexecution/proposal.patch"
python3 "$TEEPORT/tests/opencode/reexecution/run.py" \
  --source "$BASE" --bun "$BUN" --tools-path "$TOOLS" --output "$BASE_OUTPUT"
python3 "$TEEPORT/tests/opencode/reexecution/run.py" \
  --source "$SCRATCH" --bun "$BUN" --tools-path "$TOOLS" --output "$PROPOSAL_OUTPUT" --proposal
```

`BASE` is the pinned transport runtime, `BUN` its pinned executable, and `TOOLS`
an explicit PATH containing pinned `sh`, coreutils, util-linux and iproute2.
The patch uses zero-context hunks; the runner requires the exact full source
and dependency digests, not a successful fuzzy application.
Output directories must not already exist. Linux user, network and mount
namespaces are required. The runner mounts source and fixture read-only,
masks `/etc` and ancestor configuration, creates tmpfs HOME/XDG/project state,
enables loopback only, and provides an allowlisted environment. The SDK fetch
hook rejects every nonfixture destination before sending.

Each operation retains its 30,000 ms deadline; the complete matrix has a
300-second process bound. Only fixed-vocabulary aggregate metadata is saved.
Raw SDK stdout/stderr, request bodies, headers, credentials and errors are not
saved. Expected synthetic server stream-error diagnostics are discarded; only
their byte counts are retained.

`evidence/` contains actual baseline/proposal reports and qualification records,
including source, dependency, fixture, runner, oracle and report hashes.
`test_qualification.py` validates this evidence and rejects redispatch, missing
or duplicated cases, false completion, fake deduplication, wrong source/fixture
hashes and extra content-bearing report fields:

```sh
python3 tests/opencode/reexecution/test_qualification.py
```

The upstream proposal's five unit tests pass with 21 assertions under Bun 1.4.4,
run from its `packages/core` directory. Full upstream typechecking, the full
upstream regression suite, external provider packages and a release build are
**not qualified**. The retained development-failure record is not passing
qualification evidence.

## Historical proposal limitations

The historical proposal lacks completed lifecycle/provider qualification,
affected service-layer fixtures, typechecks and a release build. It cannot stand
in for the maintained-package evidence above. Migrating to an unmodified
upstream release requires an exact new pin and rerunning the SDK matrix and
independent gates. No upstream repository is pushed to or filed against by
these fixtures.
