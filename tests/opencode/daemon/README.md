# Actual-daemon encrypted fixture client

`sdk.ts` is a reusable actual OpenCode SDK client for the service integration
fixture. It **does not start a fake local Chat Completions server** and does not
replay retained native-tool responses. All ten completion requests must reach the
external Teeport listener on `127.0.0.1:8787`.

The external test orchestrator must:

1. Verify the unmodified pinned SDK runtime with `transport/source.py`.
2. Create fresh private HOME/XDG/project/output directories, mask ambient config,
   provide the pinned Bash as `/run/teeport-bin/bash`, and allow loopback only.
3. Start the actual daemon/orchestration with routes `coding-main` and
   `coding-title`, the immutable schema worker and explicit synthetic fixture
   admission. This must be a test-only constructor or separately packaged test
   launcher, **not** a production verification-disable option.
4. Start an encrypted legacy HTTP fixture server. It must decrypt each actual
   request, validate the protected transcript, choose the next protected
   `{"kind":"call",...}` or `{"kind":"text",...}` result from the preregistered
   `coding-profile/candidate-3/plan.json`, and encrypt it to the supplied reply key.
   Native upstream `tool_calls` are not a substitute.
5. Wait for actual listener readiness, then run the client under the unchanged
   180-second SDK process bound with `OPENCODE_TEST_SOURCE`,
   `OPENCODE_TEST_PROJECT`, `OPENCODE_TEST_OUTPUT`, HOME and XDG paths set.
   Kill the complete process group on timeout and retain failures.
6. Independently assert ten encrypted inference HTTP requests, six validated
   calls, four texts, no plaintext forwarding, and no inference retry by Teeport.
   Compare these counters with the client's ten native sends and six real tool
   rounds. Verify the final files, committed titles and full serial history using
   the shared unchanged request/artifact contracts.

The client uses the same actual tools, schemas, permissions and two-case plan as
the coding VM. It uses the stock provider's 240/30/270-second header/chunk/total
HTTP deadlines rather than the fake native-model fixture's five-second cap;
real schema preflight must fit its existing worker bounds. The enclosing SDK
scenario still has a 180-second process bound. No request-body field changes.
Its fetch hook observes but never alters native request bytes.
Redirects fail rather than following another destination. Offline tests exercise
an actual synthetic HTTP 307 and prove no request reaches its target listener;
pre-SDK setup failure exits without raw diagnostics.
The fixture credential is synthetic. SDK logs and exceptions are discarded.
Private synthetic captures are permitted; public results should contain only
counts, fixed classifications, checkpoints and hashes.

This client alone is **not executed integration evidence**. The production
service/fixture launch interface must be supplied by the service implementation.
No authentic hardware serving-path proof or live model compliance is claimed by
synthetic admission. Legacy's active-intermediary compromise remains explicit;
encryption is mandatory and Teeport never retries inference.

`denial.ts` is the companion SDK client for an external fixture that sends
plaintext in an encrypted field, malformed ciphertext, or an encrypted invalid
protected assistant object. Run each scenario with fresh SDK/profile state and
the actual daemon. It requires terminal SDK failure and zero released assistant
text/tools, retaining only fixed counters. An explicit session title suppresses
unrelated title inference. The fixture orchestrator must separately count
inference sends and prove Teeport performs no retry per request; the client
retains up to four stock SDK sends rather than claiming at-most-once client
behavior. The client alone does not prove that a hostile scenario was injected.

## Contained VM orchestration

`nix/check-opencode-daemon.nix` accepts
`{pkgs, src, transport, workers, fixtureExecutable}`. The last argument is the
full immutable path of the `teeport` library test executable containing the
ignored `socket_fixture::sdk_server` test. It is not the production executable
and its fixture authorization is compiled only under `cfg(test)`.

The actual daemon and immutable schema helpers run as the non-root test user
outside the SDK user namespace, preserving real uid-0 Nix-store ownership.
Only the SDK enters the masked user/mount namespace with private HOME/XDG/tmp,
the original four-tool permissions and a pinned Bash. Both inherit the unit's
private loopback-only network; the SDK fetch hook still refuses every origin
except the actual daemon and rejects redirects.

The four scenarios get fresh SDK/profile/project state. The new check has
120 seconds for source verification, four 180-second scenario bounds, four
10-second independent-oracle bounds, and 40 seconds setup margin: **920 seconds**
in total. This is not an increase to the separate coding VM's 120/180/10/320
budgets. Whole-unit control-group cleanup applies on timeout.

The offline VM disables external NTP. Its test-owned root driver explicitly
marks its guest kernel clock untrusted, then initializes the real kernel status
and error bounds through `adjtimex` for this synthetic runtime fixture. It resets
the guest to untrusted after execution. The actual daemon continues sampling and
checking real kernel clock state at its normal boundaries; no production clock
API, constructor or permission is bypassed. This scoped fixture condition does
not establish trustworthy UTC or replace the separate clock-source tests.

The independent Python oracles distinguish client-side native HTTP capture from
the fixture's encrypted inference POSTs and evidence GETs. Request hooks do not
invent missing wire Host/Content-Length headers; the actual daemon HTTP parser
validates those on the socket. Original daemon SSE is cloned asynchronously for
capture without delaying or replacing the stream returned to the SDK.

## SSE oracle boundary

The source encoder emits a role event, a single index-zero tool header containing
its unique `call_tp_` ID/type/name and empty arguments, argument-only fragments,
then one terminal empty delta. An optional usage-only event follows the terminal
delta before `[DONE]`. The independent oracle assembles that exact grammar.
Repeated/redefined headers, noninteger or nonzero indices, unknown call fields,
mixed text, duplicate JSON keys, nonfinite numbers, incomplete/trailing JSON,
misordered finish events and missing/trailing completion markers reject.

`evidence/attempt-1.json` retains the first actual four-scenario VM and its
unchanged-driver diagnostic. Both execute the happy path and all three hostile
paths successfully, but the old happy SSE oracle incorrectly counts the header
and argument fragments as separate calls. Those VM results remain failures.
Post-hoc corrected-oracle results on the retained diagnostic capture are
separate evidence, not a retroactive passing VM result.

## Passing actual-daemon VM

`evidence/passing-vm.json` records a fresh full four-scenario VM at `f30b95e`.
The actual embedded SDK calls the actual Teeport service/parser/runtime and
immutable schema helper, with a separate encrypted HTTP upstream socket fixture.
The happy path completes ten native requests, ten encrypted inference POSTs,
ten evidence GETs, six real tool rounds, two committed titles and two successful
shell verifiers. Six independent oracles pass on original request/SSE bytes,
schemas, histories and exact file artifacts.

Plaintext-in-encrypted-field, malformed ciphertext and invalid protected-object
scenarios each make exactly one native request and one encrypted inference POST
plus one evidence GET. All three fail closed with zero released text/tools and
two independent passing oracles each. Every scenario reports zero canary leaks,
native tool fields in upstream JSON and credential mismatches. The service
terminates with MainPID zero and the guest clock is reset to untrusted.

The passing driver uses the same fixture executable hash and worker NAR as the
retained failed attempt; only the oracle and result collection change. Exact
output, source, executable, worker and capture hashes are in the ledger.
The test-only admission boundary and root-initialized guest-clock condition
remain explicit: this proves actual runtime wiring and encrypted framing, not
authentic attestation, an admitted live route, model compliance or deployment.

## Named-check evidence

`evidence/named-check-cfc4266.json` records the restored named flake check on
`cfc4266`, including the `ace6b0a` bounded-artifact hashing implementation.
It executes a new VM, not a cached verification. The stock SDK, harness,
fixture source, SSE encoder source and worker NAR match the expression-based
pass, but the rebuilt fixture executable differs.

The named VM passes the happy path and the plaintext and malformed-cipher
scenarios. The invalid-protected client and both associated oracles fail.
Its cause is unclassified: the retained private capture is owned by the Nix
builder and inaccessible to the host test user. No inference count or release
claim is established for that failed scenario. The service exits, MainPID is
zero and the guest clock is reset. This is a failed named check, distinct from
the passing expression-based artifact.

## Targeted denial diagnostics

`evidence/targeted-invalid-protected-1.json` records one authorized offline
invalid-protected diagnostic. The supported test-driver `--test-script` override
runs the exact named driver, fixture executable, stock SDK and workers with
host-owned captures. Only test-harness diagnostics change. The 120-second source,
180-second scenario, 160-second SDK process, 30-second session wait and 10-second
oracle bounds are unchanged.

The diagnostic passes with exactly one native request, one encrypted POST and
one evidence GET, zero releases and zero privacy violations. SDK and fixture
exit zero. The observed assistant has terminal `error` and empty content;
setup completes without a recorded failure. No timeout or kernel OOM is
observed. Both independent hostile-response oracles pass.

This does not reproduce or classify the original named failure. It is neither a
passing full check nor a regrade. No terminal-observation barrier, extra delay
or model retry is added. The failed named capture remains private and retained;
the ordinary Nix archive read fails because that output is not registered.

`denial.json` persists only fixed progress/failure labels, bounded assistant
finish/content counts, native-request counts and setup timings. `execution.json`
persists SDK/fixture exits, stdout/stderr byte counts and fixed timeout labels.
The diagnostic driver copies captures and exports service/kernel classifications
before assertions. Raw SDK errors, assistant content and credentials are not
included in public diagnostic summaries.

## Planned-prompt readiness contract

The source/unit audit in `evidence/readiness-contract-audit.json` pins the
unchanged SDK's native activation boundary. `SessionPrompt.prepare` awaits
`Plugin.awaitActivation`; `model.list` only reads current availability.
The clients install fetch guards, resolve the Location, seed the existing
synthetic credential and create the planned session. They then await the first
already-planned prompt before asserting the real Teeport catalog once.
There is no warmup prompt, extra model operation or pre-prompt catalog polling.
The happy and hostile plans still expect ten and one native requests.

Catalog success must complete strictly before ten seconds, including an
explicit elapsed-time check after the SDK call and diagnostic persistence.
An abort race bounds noncooperative asynchronous reads; the elapsed-time check
rejects late success when in-process work blocks timer delivery. This is not a
claim that JavaScript can preempt blocked synchronous work; the enclosing
process/stage bounds remain mandatory.

The original thirty-second session-wait signal starts at prompt acceptance,
before catalog observation, and is reused afterward without resetting it.
Source, SDK/process, oracle and aggregate ceilings do not increase.
Units cover blocked/failed activation, empty/late catalogs, ignored cancellation,
fixed diagnostics and both actual-client call orderings. The first full-driver
execution of this ordering is retained below; it is not a passing qualification.
The historical named failure remains unclassified.

## Full named-driver execution at `c20e069`

`evidence/full-c20e069.json` records one fresh four-scenario execution of the
exact pinned named driver. Its unchanged original test script and assertions
execute verbatim. The retained read-only host observer exports all fixed
client/fixture counters and host-owned captures before the assertions. This is
a direct fresh driver execution, not a cached or realized Nix check-output claim.
SDK, fixture executable bytes, schema-worker contents and original test-script
bytes match the `cfc4266` baseline. Only the test harness source differs.

The run **fails**. Happy persists ten requests, six completed tool rounds, two
committed titles and two successful shell verifiers, then reaches the unchanged
160-second SDK-process timeout without a successful SDK exit. Its fixture exits
zero with ten encrypted POSTs, ten evidence GETs and zero privacy violations.
Five happy payload/artifact oracles pass; the execution/wiring oracle fails.
The exact teardown cause is not established: there is no explicit happy close
checkpoint, so this does not prove a specific `sdk.close` failure.

All three hostile scenarios pass, each with one native request, one encrypted
POST, one evidence GET and zero released text/tools. All four scenarios make
one catalog observation with measured durations `36/22/25/30` ms, within the
strict ten-second success bound. Eleven of twelve independent oracles pass,
but neither completed artifacts nor these counts regrade the failed execution.
There is no kernel OOM observation; the service exits and the guest clock resets.
No rerun, timeout extension or model retry is performed.

The separate five-run native-audit/codec proof remains scoped to its immutable
historical driver. Those are not additional stages in this four-scenario check.

## Shutdown triage and diagnostics

`evidence/lifecycle-triage.json` records read-only source and unit findings.
The stock SDK's close operation aborts its owned in-process requests, awaits
response-body lifetimes/cancellations, then disposes the managed runtime.
Title generation has a separate scoped fiber map. The generated JSON client
consumes its response bodies. The harness also awaits every cloned native
response capture before declaring workflow completion. None of these source
facts establishes which shutdown phase consumed the `c20e069` process budget.

The diagnostics-only harness adds fixed before/after checkpoints for final
persistence and `sdk.close`, plus main-return and passive natural-process exit
observations. `lifecycle.json` separates workflow completion from SDK shutdown
and process exit, and counts outstanding native-header and cloned-body reads.
It adds no deadline, active keepalive, cancellation, forced exit, model operation
or acceptance-condition change. Uncollected fixture output byte counts are
explicitly unknown instead of reported as zero.

Units demonstrate close stalls in unchanged stock response cancellation and
runtime disposal without claiming either occurred in the failed VM. They also
prove a separate harness cleanup limitation: a final-persist exception skips
the following close call. The source/unit-only fix recorded in
`evidence/exception-safe-cleanup.json` makes that cleanup exception-safe.
Persistence failures still reject after successful close; close failures reject,
and both fixed failure records remain when both operations fail. A nested
cleanup boundary also prevents a checkpoint callback from skipping close.
Best-effort diagnostic writes do not suppress resource failures.
This independent fix is not established as the timeout cause. The scoped
happy-only execution below observes it without qualifying the full check.
All 160/180/30/10-second bounds and the termination oracle remain.

## Prepared happy-only diagnostic

`happy-diagnostic-driver.py` is a supported test-script override for the exact
immutable `c20e069` VM. It copies a frozen test harness into the guest and runs
only `--scenario happy`, preserving that VM's fixture executable, stock SDK,
schema workers, isolation and source/process/stage/oracle bounds. It exports
`lifecycle.json`, all fixed counters and capture hashes before assertions.
All six original happy oracles and natural zero SDK/fixture exits are required.
Additional diagnostic assertions require observed SDK close, main return,
natural process exit and no pending native/capture reads.

Preparation or mocked-machine unit tests are not execution evidence. Starting
this diagnostic requires separate approval; it is not a full four-scenario
qualification or a regrade of either retained failed run.

## Executed happy-only lifecycle diagnostic

`evidence/happy-diagnostic-55f4c9b.json` records one approved fresh execution of
the frozen 289-file harness, including exception-safe cleanup. The complete
file map/digest and immutable fixture, SDK, worker and driver hashes match
before launch. Captures and fixed metadata export before assertions.

The diagnostic **passes** all six original happy oracles and observes natural
zero SDK/fixture exits, completed SDK close and main return. It performs ten
native requests, ten encrypted POSTs and ten evidence GETs, six tool rounds,
two committed titles and two successful shell verifiers. Privacy violations,
pending native-header requests and pending capture reads are zero. No timeout
or kernel OOM is observed; MainPID is zero and the guest clock resets.

The source/SDK-scenario/oracle durations are `36162/120577/676` ms. Fixed
lifecycle markers measure dynamic SDK import at 85,536 ms, SDK creation at
2,077 ms, response-capture drain at 3 ms, final persistence at 30 ms and
`sdk.close()` at 6,203 ms, followed by natural process exit. The single catalog
observation is 86 ms; it is not a global SDK-startup measurement. Internal
owned-request counts and cancellation-versus-runtime-disposal durations are
not instrumented or inferred.

This is neither a full four-scenario qualification nor a retry/regrade of
earlier failures. It does not establish why the earlier SDK process timed out
or why the original invalid-protected client failed. The parent reports that
heavy VM/build work is held during this diagnostic; no prior-load causation
is inferred from that condition. No additional run is queued.

## Cleanup coverage across clients

`evidence/all-client-cleanup.json` records source/unit-only cleanup fixes.
The hostile client uses the same exception-safe owned-SDK finalizer as the happy
client. Its fixed lifecycle markers cover import, creation, workflow, close,
main return and natural process exit. Native-header counts do not stand in for
internal SDK ownership or quiescence. Terminal-error/empty-content assertions
and zero text/tool releases remain unchanged.

Candidate-6 nests its existing SDK-close/listener-stop cleanup around final
persistence, so a persistence exception cannot skip either resource release.
Units execute the actual finalizer bodies with stubs and require exactly-once
cleanup plus rejection/nonzero failure handling. No SDK, listener or VM is
started by those units. These changes add no timer, model operation, retry,
forced exit or budget increase, and do not explain either historical failure.

## Integrated full-check preparation

`evidence/prepared-133d6758.json` pins the approved integrated source and records
evaluation-only driver, fixture and worker derivations. The fixture constructor,
SSE encoder, independent oracles and original VM test script match `c20e069`;
production server/helper/acquisition sources and `Cargo.lock` differ.
Rust/Cargo sources match the `0b69` integrated baseline.

The evaluated fixture and worker paths are this source's own outputs. They
are not substituted with artifacts from the earlier diagnostic. Their ELF/NAR
identity remains unknown until actual realization and hashing; preparation
starts neither realization nor a VM. The canonical fixture package includes
the production measured-boot dependency feature without granting authentic
admission to the synthetic fixture.

`full-observer.py` exports host-owned fixed metadata, per-scenario lifecycle
snapshots and capture hashes before executing the original assertions verbatim.
It does not change guest source, clients, fixtures, limits or acceptance.
An eventual run still requires all twelve original oracles and natural
SDK/fixture zero exits. Build and execution require separate explicit approval
after the independent Nix series; nothing is queued automatically.

## Integrated full-check execution at `133d6758`

`evidence/full-133d6758.json` records one approved fresh full named-driver
execution with all twelve original oracles passing. The original named test
script and assertions execute verbatim; the read-only host observer exports
all four lifecycle snapshots and captures before assertions. This is a direct
fresh driver execution, not a cached or realized Nix check-output claim.

The actual canonical unit uses the integrated source's own fixture and worker
outputs. Their measured fixture ELF and worker NAR differ from the earlier
diagnostic artifacts. Exact source, Cargo-input, SDK/Bun, driver, helper,
fixture, log and capture identities are retained. No older artifact or guest
harness is substituted.

All four SDK and fixture processes exit naturally with status zero. SDK close,
main return and process exit are observed in every client. Totals are thirteen
native requests, thirteen encrypted POSTs, thirteen evidence GETs, six real tool
rounds, two committed titles and two successful shell verifiers. Each hostile
scenario makes one request and releases no text or tools. All privacy counters,
pending native-header requests and pending capture reads are zero. Counts are
not treated as direct internal SDK ownership measurements.

Source verification takes 43,762 ms. Happy/plaintext/malformed-cipher/
invalid-protected execution takes `67702/42534/78461/69898` ms; oracle stages
take `601/288/748/302` ms. Single catalog observations take `41/15/21/44` ms.
Observed SDK close takes `1545/292/2451/314` ms. All existing limits remain
unchanged. No timeout or kernel OOM is observed, MainPID is zero, and the
guest clock resets to untrusted.

This is scoped actual SDK/daemon/encrypted-HTTP runtime-plumbing evidence using
private synthetic admission and a test-owned kernel-clock condition. It is not
authentic attestation, hardware serving-path verification, live model compliance
or deployment. Earlier failed runs stay failed and unclassified; targeted
diagnostic passes remain targeted. No prior-load cause is inferred and no
additional VM is queued.
