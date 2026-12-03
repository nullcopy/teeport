# Fresh coding SDK VM

This is a synthetic local-model/tool harness, not encrypted-model compliance,
admission, TOOL-04/05, V14 or release qualification. No live model is invoked.
The candidate reuses the exact candidate-3 plan/configuration and candidate-4
request/artifact contracts. Original schemas, permissions, HTTP bodies and
success criteria are unchanged. Candidates 1–4 remain byte-preserved.

## Setup diagnosis boundary

The frozen independent failure exits during `catalog` before any case or HTTP
request. That phase includes both `model.list` and `credential.create`; its
artifacts do not identify the failing call. Its exact cause remains unknown.

The fifth harness records fixed checkpoints for SDK creation, catalog list,
catalog checking and credential creation, their first elapsed times and catalog
call count. The first failure is latched before cleanup. Only a closed error
classification is retained; no exception text, error body, tool output or
credential enters this diagnostic. Unit tests check latching and exclusion of
unknown sensitive strings. The ten-second catalog bound, polling interval and
SDK options are unchanged.

## Retained diagnostic attempts

| Attempt | Source / SDK / oracle elapsed ms | Result |
| --- | --- | --- |
| Driver preflight | No VM execution | Pinned driver type checking rejects deprecated `copy_from_vm`; the harness uses `copy_from_machine` |
| `diagnostic-1` | 34,306 / 79,344 / 433 | SDK completes ten requests/six real rounds; VM oracle fails; all ten post-hoc host oracles pass |
| `diagnostic-2` | 20,402 / 39,497 / 880 | Explicit Bash runtime dependency alone does not fix VM oracle failure; SDK completes ten requests/six real rounds |
| Diagnostic CLI preflight | No VM execution | Driver requires an existing output directory |
| `diagnostic-3` | 24,665 / 67,952 / 961 | Unchanged committed-code VM/service passes ten independent oracles and the native ten-body audit; codec is not executed by this diagnostic script |

These SDK captures do not reproduce the earlier catalog failure. The second reaches its first
catalog check at 27,640 ms and credential creation at 31,646 ms from harness
startup, after thirteen catalog calls. SDK creation starts at 23,337 ms and
the first catalog call at 25,102 ms. The credential call finishes at 31,850 ms.
Import/startup time is not a catalog timeout. These observations cannot establish
the cause of an earlier unclassified failure.

`attempts/` retains each original request/response, case state, summary and
execution record, plus its historical SDK/setup harness and digest manifest.
Failed oracle stages remain failures, not workflow qualification.

## Independent oracle environment

The SDK creates writable `/tmp` inside a private child mount namespace.
Its parent oracle subprocess does not share that mount. The strict systemd
service provides only the capture tree as writable state. Independent verifiers
need temporary directories and Bash, including a nested Bash invocation.
Inheriting the parent environment does not supply these prerequisites reliably.

The runner gives the oracle a clean environment with the existing pinned
tool PATH, UTF-8 mode and `TMPDIR` inside the writable capture tree. Temporary
artifacts are removed by the independent verifier. No service filesystem
exception, `PrivateTmp`, capability, network access, memory/task ceiling or
deadline is added. A VM precondition requires `/tmp` to remain read-only.
Regression tests check missing/present Bash, scratch placement/cleanup and
closed oracle-report parsing. Only allowlisted method names and numeric counts
are retained, never raw subprocess diagnostics.

## Reproduction

```sh
nix build .#checks.x86_64-linux.opencode-coding-sdk-vm \
  --no-update-lock-file --no-link --print-build-logs -j 1
```

The fresh target requires source, SDK and independent-oracle stages to pass
before passing all ten original fresh bodies through the actual codec and
immutable schema worker. It synthesizes six encrypted call completions and four
text completions using the existing real crypto/wire replay; these are not model
output. The codec service retains its private network, empty capabilities,
read-only filesystem and worker ceilings.

## Fresh passing capture

`fixtures/` retains a successful fresh VM capture: source verification, SDK and
independent oracles pass in **20,601 / 12,927 / 267 ms**, respectively.
All ten success oracles pass. The capture contains ten original POSTs, six
completed real builtin tool rounds, two zero-exit shell verifiers, exact repaired/
created file bytes, unchanged readonly inputs and two committed titles.
Three nonfixture discovery attempts are denied before sending; none contains
sensitive data. All 15,759 source entries and the original lock verify.

The same VM passes all ten original `body_utf8` values through the actual
codec and immutable schema worker; six synthetic encrypted calls and four texts
pass protected validation and real crypto/wire decryption. The `/tmp` negative
probe confirms the parent service still receives `EROFS`. Stage bounds
remain 120/180/10 seconds, the aggregate service bound remains 320 seconds and
the separate codec service remains bounded to 90 seconds.

The standalone native decoder/unchanged full request and artifact contract
also passes every retained fresh body. Recheck without executing an SDK:

```sh
python3 tests/opencode/coding-profile/test_coding.py --candidate-5
OPENCODE_TEST_SOURCE=/path/to/verified/pinned/runtime \
  bun tests/opencode/coding-profile/candidate-5/verify-capture.ts
```

The preserved setup failure remains unexplained until equivalent classified
failure evidence identifies its cause. Production daemon integration (#4),
authenticated admitted-route evidence (#7), live workflow authorization/budgets,
three admitted workflows and the frozen twenty-workflow suite remain required.

## Failed committed-code repeat

The repeat at `b98127d` fails: source verification passes in 40,339 ms, then
SDK execution exits one after 83,798 ms without timeout. Oracles, the new
post-capture native audit and codec execution do not run. Static checks pass
41 Python executions, two Bun tests and the retained ten-body native audit.
`final-repeat-failure.json` retains this outcome. The earlier passing capture
does not establish a reliably qualified fresh boundary.

The driver asserts service success before copying that failure's capture, so
its setup checkpoint is not exported. Failure collection now precedes that
assertion. `diagnose-vm.py` is a supported test-script override for an already
built pinned driver; it changes collection only, not its VM or service. A
synthetic driver regression requires export before a failed execution rejects.

The separate diagnostic against that exact unchanged driver/service passes
source/SDK/oracles in 24,665/67,952/961 ms and the post-capture native ten-body
audit. Its complete capture and closed oracle report are under
`attempts/diagnostic-3/`. The diagnostic script does not run the codec service.
Its catalog takes 9,420 ms from first list call to credential creation, within
the unchanged ten-second budget. This near-bound observation does not identify
the unclassified repeat failure's cause. No further VM attempt is run.
