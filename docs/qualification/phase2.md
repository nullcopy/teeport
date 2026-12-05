# Phase 2 qualification

**Live model/tool compliance: NOT RUN. No production route is approved by this
record; no host deployment is authorized or reported.**

The [operating contract](../design/decisions/0006-limited-assurance-operating-contract.md)
separates independently executable production delivery from live qualification.
Missing authenticated CPU–GPU attachment/complete serving-route evidence does
not halt daemon, stock OpenCode, package/module or controlled VM work.
`legacy-operator-trusted-route-v1` permits only those two additional unknowns
under explicit operator trust. `legacy-confidential-v1` retains strict semantics.
Workload provenance/approval and independent CPU/GPU authenticity, security
state, freshness, revocation and exact-key/challenge binding remain required.

## Delivery status

| Level | Recorded status | Evidence boundary |
| --- | --- | --- |
| Packageable engineering | PASS for the recorded offline package/build/local-lifecycle components | Revision-scoped aggregate below, not one current whole-flake execution or a usable model-route verdict |
| Deployable-for-use limited-assurance MVP | NOT ESTABLISHED | No enabled usable approved route with complete validated public approval/verifier inputs and positive route-specific admission-eligibility evidence is recorded; packageability cannot satisfy this outcome |
| Offline qualification | All planned offline engineering VM boundaries have recorded revision-scoped PASS results | Final two-target continuation and full SDK driver pass; historical failed commands stay failed; no fresh hardware, positive authenticated admission, independent-builder or live-performance qualification |
| Live model/tool compliance | NOT RUN | No admitted three-/twenty-workflow model execution is recorded |
| Deployed on a host | NOT PERFORMED | Package/example/VM results are not authorization or evidence of host deployment |

### Frozen offline engineering aggregate

The reporting base is `402b40d7e4a3d8735073af9aa87e9a30719327c5`.
The following are separate executions of pinned component revisions, not a
single current whole-flake check or independent-builder reproduction.

| Boundary | Recorded PASS evidence | Exact scope |
| --- | --- | --- |
| Rust implementation/hardening | Full workspace tests, five actual-executable hardening regressions, Clippy and formatting under pinned Rust 1.88 | Component/source results; no authentic route authorization |
| Production package, module and worker VM | [0b69e73 ledger](../../tests/nixos/evidence/0b69e73-qualification.json) | Package/module checks, ten ordinary library tests, two daemon privacy tests, worker-containment VM, inventory and notices pass; that original overall command remains failed/incomplete |
| Native SDK build | [5f4faa9 ledger](../../tests/nixos/evidence/5f4faa9-continuation.json) | Genuine pinned NVAT 2.1.0 source build completed, not a substituted prebuilt SDK; build proof is distinct from evidence execution |
| GPU transport and limited-route configuration | [41100a7 ledger](../../tests/nixos/evidence/41100a7-continuation.json) | Five native appraisals, descendant cleanup and actual GPU/schema shared-slot tests pass; configuration VM has two positive checks and thirteen mutation denials, not admission |
| Enrolled GPU denial and full service lifecycle | [dfd1c88 ledger](../../tests/nixos/evidence/dfd1c88-continuation.json) | Both remaining fresh VMs pass; archived-signature partial appraisal/zero upstream connections and packaged shutdown/restart/privacy/reboot-floor behavior, detailed below |
| Full stock SDK/daemon encrypted fixture | [133d6758 ledger](../../tests/opencode/daemon/evidence/full-133d6758.json) | Four fresh scenarios, twelve oracles, thirteen POSTs/GETs, six tool rounds, two titles, natural zero exits and zero privacy violations; synthetic admission |

The native build output is
`/nix/store/gf7nwrr9v27b6aibqyr0qlz674lj25jq-teeport-nvat-native-2.1.0`;
later continuations reuse that genuine build, not a prebuilt replacement.
The `0b69e73` worker-IPC, manifest and example outputs were cached successes,
not fresh reexecutions in that command. No notice/inventory pass implies legal
clearance. All historical failed ledgers and diagnostic-only results retain
their original scopes; later passes do not regrade them.

Final independent source/evidence review of `402b40d` **passes, with no
production defects found**. The entire `crates/` tree, `Cargo.*` and production
Nix module/workers/IPC/package/public-config sources have zero changes from
`0b69e73` through this base. The later changes are qualification fixtures and
test/harness/documentation work. SDK execution/oracle files are unchanged from
`133d6758`, and the actual fixture/worker executable hashes match its passing
ledger. Final parent workspace tests, strict Clippy and formatting pass again
under pinned Rust 1.88. This review/equivalence result is not an independent
builder, a whole-flake-at-HEAD execution or approval of a usable model route.

### Actionable prerequisites for use

The missing usable configuration is separate from the unrun paid workflow
suite. A user-supplied reviewed policy is allowed, but this record does not
presume one exists. Before ready-for-use can be declared:

| Required input | Required action and evidence |
| --- | --- |
| Public production policy and active route | Supply a reviewed policy, approval digest, epoch/floor, exact-byte configuration digest, model mapping and finite limits; validate it under the explicit profile, without fixture sentinels |
| Runtime inventory and verifier closure | Supply inline runtime data, schema and direct admission/collateral pins, complete official images and both Intel/replay five-pin manifests; check actual private invocation identity, not merely installed hashes |
| Independent workload/custody approvals | Supply substantive review of build correspondence, shared-key recipients/release policy, plaintext/log export and finite worker selection, plus actual policy artifacts; the [GLM dossier](glm-enrollment.md) identifies bounded missing inputs, not a new attachment-proof demand |
| Complete positive LocalNvat software path | Current appraisal v2 rejects CC-On/DevTools-off passes and `gpu_requirements_established:true`, so accepted findings cannot construct `VerifiedGpu`. Obtain vendor-canonical mapping and authentic positive/negative fixtures before implementing a separately reviewed complete protocol; approvals or enrollment files alone cannot fix this software gate |
| NVIDIA state semantics | Establish the exact GB110/595.91.07/97.10.64.00.0C/opaque-v1 implication: signed SPT plus every accepted production-RIM alternative excludes both CC-off and DevTools-on; see the [bounded semantic request](glm-enrollment.md#gpu-state-candidates-and-precise-semantic-gap) |
| Shared responder revocation proof | Four target pairs share one unresolved responder-status proof. Supply one applicable complete Provisioner-issued CRL covering that responder or independently covered noncircular GOOD OCSP; see the [bounded revocation request](glm-enrollment.md#bounded-revocation-request) |
| Complete independent CPU/GPU appraisal inputs | Supply the matching supported workload/image bundle and authentic applicable reference/revocation/verifier material; archived partial appraisals and controlled clocks do not supply fresh complete admission evidence |
| Positive exact-pinned actual enrollment | Independently establish a positive authenticated path for the actual approved route/configuration, including fresh CPU/GPU evidence, exact key/nonce binding and trusted time; readiness, schema parsing, archived partial findings and synthetic proof injection are insufficient |

See the [ready-for-use runbook](../design/operations.md#ready-for-use-prerequisites)
for the input contract. The offline engineering passes do not establish
use-readiness. Missing software capability and approval/collateral inputs prevent
deployable-for-use; unrun paid workflows separately prevent live compliance.
The four remaining use gates are the complete-protocol software change,
external exact state semantics/shared responder proof, independent build/source/
logging/shared-key/finite-worker-boundary approval, and positive exact-pinned
actual enrollment with fresh evidence. None asks the user to accept another
unknown, and an always-denying configuration cannot satisfy use-readiness.

The [runtime inventory](../design/operations.md#runtime-inventory) and
[GPU trust/evidence inputs](../design/operations.md#gpu-trust-and-evidence-inputs)
specify exact public record shapes. They do not authenticate unknown GPU state,
manufacture workload approval, or establish an integrated passing candidate.
Independent local immutable source/custody approval, actual trust-anchor approval
where used, and authenticated
measurement matching remain required; only the residual complete remote runtime
enforcement claim can fall under the accepted serving-path uncertainty.
Missing GPU RIM/revocation/security-state findings remain denials under the
approved limited profile, regardless of CPU verification or configuration
success. Signed NRAS requires genuine token compatibility and approved
acquisition/aggregate semantics; local raw reports require an enrolled bridge
and supported complete-state protocol. Neither adapter's independent
CC/DevTools semantics are inferred from a raw `nvidia_payload` field.

Stock OpenCode automatic reexecution/continuation and duplicate-cost risk are
accepted residual risks, not a requirement to patch the client. Teeport itself
must never retry inference. Existing retry traces and failed captures below
remain evidence; they are not deleted, relabeled as passing exactly-once tests,
or grounds to block independently executable production work.

### Nonqualifying alternative-enrollment research

The captures are dated **2026-12-05 UTC**. This bounded research does not change
the frozen engineering PASS, select a model or qualify an alternative route:

| Record | Finding and limit |
| --- | --- |
| [Alternative-route audit](alternative-route-audit.json), through `c91d995` | Three NEAR-declared tool/E2EE routes each expose eight Hopper/PPCIe reports. If authenticated as PPCIe, they cannot satisfy mandatory CC-On. The fifth GET captures Kimi's Phala-declared TDX aggregator with zero local GPUs and eight GB110 reports with legacy opaque v1, feature 1 (SPT); SPT is not complete GPU-state proof. |
| [Offline CPU diagnostics](alternative-cpu-diagnostics.json), `fa02693` | Computational key/address/report-data comparisons only. Genuine CPU QVL was not executed: signature, chain, revocation and TCB authentication remain unknown. The two CPU-diagnosed captures already exceed the unchanged sixty-second freshness window and deny; cached collateral metadata does not authenticate them or revive freshness. |
| [NVIDIA mode-semantics audit](nvidia-mode-semantics-audit.json), `d94f159` | Retained Hopper guidance makes CC and PPCIe mutually exclusive. This is a conditional eligibility exclusion, not capture authentication, an assertion that PPCIe has no confidentiality protections, a Blackwell/SPT decision or complete state mapping. |

Kimi's captured OS, VM configuration, compose and KMS metadata match the selected
GLM gateway boundary, whose capture has four GB110 reports. That raw equality
does not authenticate a distinct machine or independent serving/custody
boundary. Kimi's eight reports require their **own** complete device/reference/
revocation appraisal; neither GLM's six-of-ten pair findings nor its four-pair
shared-responder gap transfers to Kimi.

The latest provider-read ledger records **five of six** newly authorized GETs,
846,339 response-body bytes, and **one reserved, unspent read**. This is distinct
from the historically exhausted initial six-read allowance. The CPU diagnostic
record's earlier two-reserved snapshot does not supersede the latest count.
A remaining budget is not an instruction to fetch; this record authorizes no
additional request.

The finite next inputs are external proof, not more catalog polling: the exact
vendor-canonical state mapping and authentic fixtures prerequisite to any
complete-protocol implementation; the bounded shared-responder proof for
**GLM**; and independent source/build, custody/shared-key, logging and finite
worker-boundary approvals. After those gates, the selected route still needs
fresh complete exact-pinned enrollment evidence. Such enrollment and live
workflows are not authorized here. No policy change, admission, host deployment
or usable-MVP claim follows from this research.

### Canonical service interface record

The historical service test checkpoint is
[`57005cf206f9c1d441f8d650c17e7fcb66afa3e4`](https://github.com/nullcopy/teeport/commit/57005cf206f9c1d441f8d650c17e7fcb66afa3e4).
Its locked offline workspace tests and all-target/all-feature Clippy pass;
privileged/packaged/SDK tests ignored by that unprivileged command remain
separate. These are not a complete integrated-candidate, package or VM grade.
The parent integration checkpoint
[`fd31998c955f8e8adfce886b24a7723666c7255a`](https://github.com/nullcopy/teeport/commit/fd31998c955f8e8adfce886b24a7723666c7255a)
collects component work; it does not inherit full qualification by aggregation.
The interface below includes the raw-report bridge and `2084a55` token-budget
contract collected at `69ba37c`, plus resource/cleanup/hardening changes
integrated through `0b69e73`. `dc096b0` also collects the failed full SDK ledger
and `f97d011` shutdown diagnostics. The later exact-revision passes in the frozen
aggregate grade their stated engineering boundaries, not a usable route.

- The daemon/CLI and actual test-only encrypted socket backend are implemented.
  Actual SDK-to-daemon encrypted integration is not established by the stock
  compatibility series below.
- Inline runtime data includes direct `admission_launcher`, `admission_worker`,
  `admission_config` and `intel_collateral` pins. Full CPU/replay verification
  executes in the isolated network-denied admission worker. Both Intel/replay
  claim mappings require closed five-pin manifests and actual invocation/
  collateral identity matching. Recorded worker/service VMs qualify their
  controlled containment/lifecycle boundaries, not authentic positive admission.
- Policy `quote_framing` explicitly selects `exact` or `venice-zero70-v1`;
  strict canonical inner verification and distinct envelope/quote digests are
  retained. Framing implementation is not authentic route approval.
- The limited CPU/replay profile matches local gateway topology independently
  from required `serving_devices.gpu_count`. Versioned custody policy bounds
  local observed use, not remote issuance or private-key rotation.
- Policy selects signed NRAS (`v1`/`nras-es384-v1`) or the implemented enrolled
  raw-report bridge (`nvat-local-v2`), with no automatic fallback. Signed NRAS
  uses unmodified `jsonwebtoken 10.3.0` with explicit AWS-LC/PEM features and
  requires independently approved keys/claim semantics and an actual approved
  token-acquisition/aggregate contract. Raw reports are not signed NRAS tokens.
- The local `teeport.nvidia.appraisal.v2` protocol rejects CC-On/DevTools-off
  passes and `gpu_requirements_established:true`; accepted partial findings
  cannot construct complete `VerifiedGpu`. Completion needs a reviewed protocol
  revision, authoritative independently approved semantics, authentic matching
  fixtures and complete required chain/revocation findings, not just a mapping
  approval. No operational GPU route is enrolled.
- Limited routes require authenticated policy-owned `token_limits` under
  `2084a55`: exact `context_tokens`, `input_tokens`, `output_tokens` and
  `token_estimator="utf8-bytes-v1"`. Configuration may narrow, not widen, these
  ceilings. Encoded system/transcript bytes plus exactly 256 framing tokens
  and the full requested/default output reservation are checked at request,
  protected-transcript sealing and dispatch boundaries. Strict rejects the new
  field unchanged. Pinned-Rust and limited configuration-VM results are recorded
  separately, not model approval; see the [token contract](../design/attestation-policy.md#route-token-limits).

Candidate-specific packaging, containment, provider-shape compatibility and
usable real approval inputs must be reconciled before any ready-for-use verdict.

### Current runtime engineering scope

- `5396c57` applies authenticated policy resource ceilings before verification
  work. Effective evidence/collateral byte limits, fetch counts/attempts and
  verification/fetch deadlines are the minima of local settings and policy
  ceilings; narrower policy values do not require widening local configuration.
  The separate `2084a55` protected-transcript token ceilings remain mandatory.
- C/Rust cleanup transport is integrated, with independent source-review PASS.
  Runner and GPU SocketClient share the actual helper slot; exact framed
  supervisor confirmation plus EOF permits release after confirmed cleanup.
  Reserved exit 125 or other uncertain cleanup quarantines capacity. This
  includes `10cff8b`/`5326316` and subsequent C/Rust integration. The `41100a7`
  transport VM separately passes native exchanges, descendant cleanup and
  actual shared-slot checks without authenticating GPU state or freshness.
- The four Rust executable images (`teeport`, schema worker, attestation worker
  and admission worker) harden themselves after exec and before input. The
  `28576e1`/`f4ef146` hardening collected at `0b69e73` checks non-dumpability
  and zero soft/hard core limits, failing closed if protection cannot be
  established. Five actual-executable regressions, the full pinned-Rust-1.88
  workspace tests, warnings-denied Clippy and formatting pass. Later package/
  worker/service VM results retain their own exact-revision ledgers.

### SDK integration execution status

| Check | Recorded result | Qualification boundary |
| --- | --- | --- |
| Initial three VM checks | PASS, scoped component executions | Not a completed actual SDK-to-daemon encrypted integration |
| Fourth native-decoder audit | FAIL: cold import exceeds the unchanged ten-second audit bound | Retain the failure; no downstream success is inferred |
| Bundled exact native-decoder equivalence | Corpus covers 71 original bodies and 284 mutations | Corpus/equivalence work does not establish a passing new integrated execution |
| Intermediate refresh/discovery series | One full pass, then an independent-oracle failure after ten requests/six rounds | Periodic denied discovery count exceeded that historical profile's exact-three oracle; failure retained, no native audit/codec after it |
| Five consecutive fresh full stock VM runs | PASS, retained at `fa8ce73` in the candidate-6 record | 50 native POSTs, 30 real tool rounds, 50 independent success-oracle executions, separate native audits and contained codec/crypto replay; zero nonfixture fetch attempts |
| Separate expression-based actual-daemon fixture VM | PASS, retained at `f30b95e` in the actual-daemon ledger | Four scenarios through actual SDK/service/runtime and immutable schema helper; synthetic admission and root-initialized guest clock, not authentic attestation |
| Restored named `opencode-daemon` check | FAIL on `cfc4266`; invalid-protected cause unclassified | Happy path and two hostile scenarios pass; invalid-protected client and both oracles fail; private capture is inaccessible and that scenario's inference/release counts are unknown |
| One targeted invalid-protected diagnostic | PASS, retained by `893f4c2` | Same immutable named driver/fixture, SDK and workers with a test-script override; one native request, one encrypted POST, one evidence GET, zero releases; not a full-check pass, reproduction or regrade of the named failure |
| Earlier fresh full four-scenario named-driver execution | FAIL at `c20e069`, retained by `89d87b6` | Happy SDK process times out at its unchanged 160-second limit after persisted completion; five happy content/artifact oracles and six hostile oracles pass, execution/wiring fails: 11/12 overall, not a passing check |
| Shutdown lifecycle diagnostics | Diagnostics only at `f97d011` | Fixed before/after persistence/close and process-exit checkpoints plus source/unit triage; no qualifying VM execution, timeout extension, model retry or acceptance change |
| Happy-only lifecycle diagnostic | PASS at `55f4c9b`, [retained separately](../../tests/opencode/daemon/evidence/happy-diagnostic-55f4c9b.json) | Six happy oracles and natural SDK/fixture zero exits; not four-scenario qualification or a timeout/load-cause explanation |
| Integrated full four-scenario named driver | PASS at `133d6758`, [exact ledger](../../tests/opencode/daemon/evidence/full-133d6758.json) | Its own fixture/workers, all twelve original oracles, natural SDK/fixture zero exits and zero privacy violations; original script executed directly, named Nix check output not realized |

The decoder is bundled under the same ten-second budget, not given a longer
deadline to hide the failed cold import. The retained result at
[`fa8ce73fd761b52ebe6840513596f8b041ebe7be`](https://github.com/nullcopy/teeport/commit/fa8ce73fd761b52ebe6840513596f8b041ebe7be)
records five fresh executions with original capture/runner hashes, all source,
SDK, oracle, native-audit and codec stages completed. Native built-in directives
disable unrelated discovery providers; this is stock configuration, not an
OpenCode patch. Historical failures remain separate. These runs prove scoped
stock-client compatibility against controlled fixtures and synthetic encrypted
codec replay, not actual-daemon integration, authentic CPU/GPU admission or live
encrypted model/tool compliance.

The [actual-daemon record](../../tests/opencode/daemon/README.md) keeps the
expression-based pass, failed named check and targeted diagnostic separate.
The expression-based happy path has ten encrypted POSTs and six real tool rounds;
its three hostile scenarios each have one encrypted POST and zero releases.
The named check uses a different rebuilt fixture executable from that earlier
pass. Its invalid-protected failure remains unclassified: no release/inference
counts, timeout explanation or successful denial are inferred for it.
The one targeted diagnostic uses the exact named fixture executable and passes
both hostile-response oracles without added delay, timeout, terminal-observation
barrier or retry. It neither qualifies the full named check nor explains the
original failure. All of these are controlled synthetic-admission executions,
not fresh CPU/GPU attestation, a usable approved route or live model compliance.

The [earlier full-run ledger](../../tests/opencode/daemon/evidence/full-c20e069.json)
records one exact pinned named-driver execution with fresh disks and the
original script/assertions executed verbatim. A read-only host observer exports
captures before assertions; no cached check result is substituted and no named
check output is realized. The happy client persists completed ten-request,
six-tool-round, two-title workflows and two successful shell verifiers, but
does not successfully exit before the unchanged inner 160-second SDK-process
bound. Its five content/schema/SSE/history/privacy oracles pass; execution/
wiring fails. Each of the three hostile scenarios and its two oracles passes,
with one encrypted POST, one evidence GET and zero released text/tools.
Eleven of twelve oracle passes do not regrade the whole FAIL.

The ledger has no explicit happy close checkpoint. It does not establish that
`sdk.close` caused the timeout or classify the teardown failure. No kernel OOM
was observed; that is not a causal explanation. `f97d011` adds lifecycle
diagnostics only and has no qualifying VM result. Neither this run nor its
diagnostics reclassifies the original `cfc4266` unclassified failure, the one
targeted invalid-protected pass or the historical expression-based pass.
The five-run native-audit/codec ledger remains a separate immutable execution,
not extra stages in this later four-scenario run.

The final recorded full execution at `133d6758` uses that integrated source's
**own** immutable fixture and workers, with no older diagnostic artifact or
guest overlay substituted. The fixture was already available as its pinned
output; workers/driver were built for this preparation. A fresh VM executes the
original named-driver script/assertions verbatim with a read-only capture
observer. All twelve oracles pass. Totals are thirteen native requests,
thirteen encrypted POSTs and thirteen evidence GETs, six real tool rounds,
two committed titles and two successful shell verifiers. Each hostile scenario
has one POST/GET and zero text/tool releases. All four SDK/fixture process pairs
exit naturally with status zero; SDK close, main return and process exit are
observed. Privacy violations and pending native-header/capture reads are zero.
Those counts do not measure internal SDK ownership or prove general quiescence.

This is a full passing **direct named-driver execution**, not realization of
the named Nix check output or a new native-audit/codec series. It uses private
synthetic admission and a test-owned kernel-clock condition, not fresh hardware
or positive authenticated route admission. All earlier full failures remain
failed and unclassified; targeted passes remain targeted. No prior-load,
`sdk.close` or live-performance causation is inferred.

### Native GPU appraisal checkpoint

The scoped result at
[`4888a798d53e70448e22f23665181aa311852ec2`](https://github.com/nullcopy/teeport/commit/4888a798d53e70448e22f23665181aa311852ec2)
records:

- Four real Blackwell report signature/path/signed-nonce checks and eight
  matching driver/VBIOS RIM signature/path/time checks pass offline.
- Eighty-seven native CRL/independent-responder-OCSP checks and 74 pinned-SDK
  policy/RIM checks pass. Generated CRL controls use compile-time test roots;
  they do not authenticate missing NVIDIA production collateral.
- Genuine collateral authenticates six of ten required certificate pairs.
  Four device-intermediate pairs share one missing delegated-responder-status
  proof. UNKNOWN signed by that same responder is circular, not clearance;
  the responder certificate is **not self-signed**. The
  [bounded request](glm-enrollment.md#bounded-revocation-request) identifies the
  issuer/responder and the independent coverage needed.
  The real SDK path therefore still denies.
- Full GPU measurement/security-state appraisal and an independently approved
  CC-On/DevTools-off mapping remain unestablished. At this checkpoint the 16
  broker tests/five compile-fail tests do not replace six unrun real-worker/
  healthy-clock cases. These counts describe that historical execution, not the
  later transport/enrolled-denial VM results. Neither scope overcomes the v2
  completion rejection.

No complete GPU handle, usable route or live workflow pass follows from these
component results.

The precise remaining state-semantics request is scoped to GB110 / driver
595.91.07 / VBIOS 97.10.64.00.0C / legacy opaque v1 in the
[GLM enrollment record](glm-enrollment.md#gpu-state-candidates-and-precise-semantic-gap).
Partial signed-mode and verifier-derived debug-state candidates exist, but do
not establish each required CC-On/DevTools-off predicate. A reviewed protocol
revision and authentic fixtures remain required, separately from the four
delegated-responder coverage gaps and mandatory independent workload/custody
approval. No additional permitted unknown is introduced.

The fresh enrolled-GPU VM at `dfd1c88` **passes both** real-native and production-
selector tests. Archived authentic report signatures pass before incomplete
findings yield typed `RequiredClaimMissing`; the production selector also denies
and an actual TCP listener receives zero upstream connections. Worker units
are inactive after each test, the socket remains, and the daemon/listener is
absent. No complete `VerifiedGpu` or positive admission follows.

Its root-only `healthy_clock.c` sets `clockEpoch=1646096400`
(`2022-03-01T01:00:00Z`) inside the archived certificate-validity intersection,
with the explicit fixture margin. This is a controlled historical guest kernel
clock, not current NTP, authentic freshness or new hardware evidence.
The [exact two-target ledger](../../tests/nixos/evidence/dfd1c88-continuation.json)
records these outcomes separately from the failed earlier clock/setup attempts.

### Packaging and environment scope

Historical Nix package/module work at
[`d30c8e257918d609543d29439d7c37d5f6a5e803`](https://github.com/nullcopy/teeport/commit/d30c8e257918d609543d29439d7c37d5f6a5e803)
is not a completed deployment-VM or ready-for-use result. That checkpoint's
nested-helper interface is not the canonical direct admission-pin interface.
The committed module uses direct pins; current package/containment/runtime
qualification must target the final candidate, not inherit a historical grade.

The historical expanded development-shell launch failed fetching a bootstrap/
config input before any Python/Rust test started. That is environment setup failure,
not a failing test or the cause of an independently executed SDK VM result.
Tests using the lightweight `2dc25f6` shell with the same flake lock and Rust
1.88 toolchain must still target the current candidate's working tree/manifests;
they do not qualify the expanded or replacement development shell. Native GPU
derivation bootstrap failures and the passing stock SDK series retain their
own execution records. No pinned input or check is waived.

The committed shell split has a lightweight default (Rust 1.88/Cargo/rustfmt/
Clippy, Python and pkg-config) and optional `qualification` tooling (additionally
cargo-audit, nixfmt, QEMU, jq and curl). Tool availability does not grade the
final Nix candidate, GPU VM or restored SDK named check.

| Historical attempt/regression | Recorded result | Boundary |
| --- | --- | --- |
| Qualification attempts at `6cdd3e0` and `e86e0dc` | Both FAIL during Nix derivation/string-context handling, before VM execution | Preserve both failures; neither is a GPU/service VM result |
| Ordinary production package/check set | Eight of ten PASS | Package/check results, not VM qualification or a complete set pass |
| `24cffe4` deployment-module regression | PASS, actually executed | Buildable derivation-context regression; worker-ipc/examples were cached, not reexecuted |
| Original hardening command at `0b69e73` | FAIL/incomplete overall; package/module/worker/inventory/notices PASS | Command hit 1800 seconds during native compilation and the GPU harness lacked a feature; cached outputs and unrun targets are identified in its ledger, not promoted to passes |
| `5f4faa9` continuation | FAIL overall; genuine pinned native SDK build completed | GPU/transport driver builds failed before VM; service property assertion and limited-fixture schema failed in executed VMs; [exact ledger](../../tests/nixos/evidence/5f4faa9-continuation.json) retained |
| `41100a7` continuation | FAIL overall; transport and limited-config VMs PASS | Enrolled-GPU clock setup failed before Rust tests; service shutdown assertion failed; [exact ledger](../../tests/nixos/evidence/41100a7-continuation.json) retained |
| `871bab0` continuation | Both requested targets FAIL | Enrolled-GPU template query failed before tests; service client passed but reboot reconnection failed before durable post-reboot assertions; [exact ledger](../../tests/nixos/evidence/871bab0-continuation.json) retained |

The executed module regression's exact derivation is
`/nix/store/43hhymcbq1j0ygh94vdjfkdifsj5l0x2-teeport-deployment-module.drv`,
with output
`/nix/store/xyyqrbappjf5040pqaljn89r0lnz8avc-teeport-deployment-module`.
That execution and later passes do not erase the earlier pre-VM or executed-VM
failures. Their exact outputs and failure stages remain in the linked ledgers.

The final two-target continuation at `dfd1c88` executes **fresh** enrolled-GPU
and packaged-service VMs; both pass. It does not rerun or subsume the earlier
transport/selected-route passes. The service test holds an authenticated
incomplete request pending before stop and permits only exact fixed 408
`request_timeout` or empty closure, plus process absence, within the original
absolute eleven-second oracle. The observed result is **empty EOF, zero bytes,
PID gone**; the fixed-408 branch is not observed and exact elapsed seconds are
not retained. No deadline was extended.

The same service VM passes auth/origin/loopback, malformed helper suppression,
aggregate limits, secret-sentinel and non-dumpability/core checks; restart,
readiness, SIGABRT restart and piped-core exclusion also pass. It executes an
actual guest reboot, reconnects successfully, compares exact durable policy-floor
bytes and denies post-reboot policy rollback with no listener. These are
complete recorded local-lifecycle passes, not a universally denying deployment
being labeled tool-usable. The real native SDK build and archived-GPU denial
are distinct from fresh hardware/full-state proof.

All planned offline engineering VM boundaries now have their stated passing
executions in the aggregate. No single current whole-flake check,
independent-builder reproduction, usable-route approval, host deployment,
paid workflow or live-performance success is claimed.

## Offline lifetime and slice boundary

The policy's production `timing` module evaluates supplied acquisition and clock
observations, dispatch windows, whole-lease artifact validity, fixed execution
deadlines and release-time validity. Nine synthetic timing tests and the policy's
fourteen compile-fail doctests pass on Rust 1.88. Timing success is a necessary
predicate, not authentication, policy appraisal, a route handle or permission to
dispatch/release. The private lifecycle delegates its time checks to this module;
its synthetic proof markers remain exclusively `cfg(test)`.

The [offline slice oracle](../../crates/teeport-policy/README.md#offline-slice-oracle)
connects that test-only lifecycle to actual provider sealing, bounded complete
generation parsing/decryption, transcript/tool validation, the immutable schema
worker and local JSON/SSE encoding. Counted fake transport checks run after
sealing and before send, and release checks run after validation/encoding.
No socket, real credential or model execution is involved.

The Rust 1.88 policy package passes 48 default unit/integration tests and 14
compile-fail doctests; 16 tests remain ignored in that host command. A separate
serial host invocation with immutable packaged schema artifacts passes all five
slice tests. The other eleven ignored tests require their existing privileged
fixtures and are not rerun by the slice command. Formatting, strict policy
Clippy and documentation checks pass. No full-flake reproduction is claimed.

The initial build-sandbox slice attempt fails all five tests at
`SchemaWorker::new` with `Worker`, before request preparation or fake sends. It
does not establish any slice behavior. The dedicated Nix target packages the
test binary for a disposable network-denied VM; immutable artifact ownership
checks, helper resource limits and syscall confinement remain mandatory.
`nix build .#checks.x86_64-linux.admission-slice --no-link
--no-update-lock-file --print-build-logs` passes all five tests in that VM.
The tests take 0.54 seconds; the service start completes in 0.83 seconds under
its 35-second component-test bound. The journal contains no fixture
canaries. This is contained synthetic orchestration, not daemon qualification.

This historic slice result is not a qualified positive route or completion of
G2-L. It does not qualify production proof assembly, request/credential and
policy/revocation coordination, actual HTTP EOF, resource ownership/cancellation
or dispatch/release. Later controlled service/SDK qualification is recorded
separately above; authentic positive proof assembly and exact-pinned route
admission remain unestablished.
The strict-profile authentic CPU–GPU attachment and serving-path evidence tracked in
[issue 7](https://github.com/nullcopy/teeport/issues/7), complete GPU appraisal
and independently approved workload/custody inputs remain unresolved. Limited
explicitly permits only the attachment/complete-route unknowns. Complete GPU
appraisal and independent workload/custody approval still gate real inference
in both profiles; missing inputs do not halt independent production engineering.

## Public route observations

A bounded, unauthenticated inspection of `/api/v1/models` and
`/api/v1/tee/attestation` on `api.venice.ai` used 22 GETs: three catalog reads and
nineteen attestation reads, including one HTTP 502. The initial inspection's
host-reported UTC window was 2026-12-02 05:29:53–05:33:03; five auxiliary-log
follow-ups completed at 05:51:34–05:52:20. Each attestation request used a fresh 32-byte
nonce. No account credentials, inference requests or NVIDIA appraisal POSTs were
used. Error bodies were discarded; raw quotes, keys, device reports and
conversation content were not retained.

All ten catalog E2EE candidates were sampled:

| Candidate | Observed main event log |
| --- | --- |
| `e2ee-gemma-4-26b-a4b-uncensored-p` | 30 events |
| `e2ee-glm-5-3-p` | 30 events in earlier successful reads; sweep returned 502 |
| `e2ee-kimi-k3-1-pro-p` | 30 events |
| `e2ee-qwen-2-5-7b-p` | 30 events |
| `e2ee-qwen3-vl-30b-a3b-p` | 30 events |
| `e2ee-qwen3-6-35b-a3b` | 30 events |
| `e2ee-deepseek-v4-1-flash-1017` | 30 events |
| `e2ee-deepseek-v4-1-flash-1017-abliterated` | 30 events |
| `e2ee-glm-5-3-flash` | 33 events |
| `e2ee-qwen3-8-27b` | 30 events |

The successful responses' main logs contained `system-ready`, `boot-mr-done`
and `compose-hash`, but no `gpu-attestation` or `gpu-policy-hash` entries.
Their NVIDIA payloads contained 1, 4 or 8 device-report records. These are
**untrusted response-shape observations**, not authenticated measurements or
proof of any model's actual serving hardware.

No inspected bundle established the required authenticated CPU–GPU device-set
relationship. Separate CPU and GPU evidence cannot supply that relationship.
Five fresh responses covered every candidate whose sampled response contained
`compose_manager_attestation`. All five auxiliary event logs also lacked the
two GPU-binding event types, with zero such events before `system-ready`.
These responses reported `gpu_evidence_omitted:false`; that untrusted flag
does not establish attachment. No exact boot-time GPU evidence bundle or
explicit device commitment was identified in those auxiliary records.

The auxiliary quotes were not cryptographically qualified. This is not
a claim that every possible route or evidence interface is incapable of
satisfying the profile.

## Offline component results

Frozen `01685ebb4983b9ea8f94af10ff45a031848cbe58` passes the complete serialized
flake check. Independent Rust 1.88 reproduction passes **315 unit/integration
tests and 37 compile-fail doctests**, formatting, strict workspace Clippy,
rustdoc, documentation and dependency-pin checks. The host run leaves 23
privileged tests ignored; the mandatory VM suites and opt-in broker driver
exercise those boundaries separately. No ignored test is an acceptance waiver.
These results do not establish functional admission or deployment readiness.

### Frozen checkpoint and independent scope

| Surface | Result at `01685eb` |
| --- | --- |
| Combined offline closure | Complete serialized flake execution passes |
| Independent host reproduction | 315 tests and 37 doctests pass; independent flake checking is evaluation-only, not another full execution |
| Original OpenCode SDK | Fresh independent VM passes 21 oracles and 47 requests; actual codec/worker accepts 42 and rejects five incompatible controls |
| Coding-tool profile | Host capture passes ten requests and six real tool rounds; contained codec/crypto replay passes ten preparations, six synthetic calls and four texts |
| Fresh coding SDK VM | **Fails setup:** source verification passes in 19,051 ms; SDK exits one after 86,461 ms without timeout, with zero cases/requests/responses; last phase is `catalog` |
| NVIDIA broker | Five real-worker cases independently pass with genuine NTP-backed kernel time, final network-online ordering and exact root helper/config identities |
| VBIOS and historical OCSP | Independent deterministic VBIOS rebuild passes 70 checks; fresh historical OCSP replay confirms six expected denials |
| Dependency inventory | 492 packages; independently byte-identical to frozen Nix output; SHA-256 `98dc8e8696f4c7bb809e3c5990cb78754c4f5ee30257e9a334e120aac6a6b2ea` |

The combined SDK execution takes 25,992 ms for mandatory source verification,
152,305 ms for SDK execution and 419 ms for oracles. All stage deadlines remain
unchanged. Independent SDK replay confirms the original profile, but does not
explain the earlier intermittent failures.

The fresh coding VM reaches catalog/credential setup, not tool execution.
Its exact failure cause is unrecorded; six of ten post-hoc success-oracle methods
fail. The earlier host capture and synthetic codec replay do not qualify this
fresh VM boundary. No VM retry follows the actual coding setup failure.

An earlier independent launch ended with status 143 and no observable SDK
phases; cleanup was confirmed. This does not establish that its VM never
started. A host reproduction setup also failed a lock prerequisite. Three
NVIDIA preflight failures preceded all VM/network execution: source-path
construction, structured output-path parsing and an overinclusive dependency
audit. These failures remain recorded separately from the passing executions.
No new collateral or inference request was made during reproduction.

All evidence is same-builder. No second clean builder, legal clearance,
authenticated positive route or live-model workflow acceptance is claimed.
The full-flake result applies to the frozen revision above; subsequent
qualification-document updates do not claim another full execution.

| Component | Executed result | Remaining boundary |
| --- | --- | --- |
| Cryptography and encrypted stream | Independent frozen vectors; strict bounded complete-generation parsing/decryption; corrected k256 pin independently checked | Legacy origin/order/finality limitations remain |
| CPU and boot adapter | 38 tests, three compile-fail doctests; contained worker passes two positive and 42 negative protocol cases, plus actual Runner integration | Complete matching legacy OS-image bundle, authentic target-revocation corpus and freshness/admission integration |
| Transcript codec | 37 tests, three compile-fail doctests, two real immutable-worker/decrypted-generation VM tests; independent source review passed | Model compliance, runtime context/reply-key pairing and admission/release wiring |
| Acquisition | 19 controlled-TLS tests, one compile-fail doctest; all 19 pass in a private-network, loopback-only NixOS unit; independent review of resolver/framing fixes passed | Policy/helper integration and final closure qualification |
| Local API | 20 tests, four compile-fail doctests and two real encrypted-wire/schema-worker VM tests; independent source review passed; every error generates a local no-retry hint | Original-byte HTTP reception, listener/dispatch, cancellation and release integration; ambiguous client retries |
| Provider pairing | 11 tests, seven compile-fail doctests and two actual protected-transcript/schema-worker VM tests; independent source review passed | Admission-bound dispatch, actual HTTP EOF/deadlines and release checks |
| Resource runtime | 37 tests and two compile-fail doctests; deterministic queue-registration and panic-cleanup controls; independent review/reproduction and combined check pass | HTTP/helper integration, policy/route checks and actual complete-response replay |
| Policy | 39 default tests, 12 compile-fail doctests; nine privileged and two historical QVL-negative VM cases; independent source review passed | Genuine positive bound-key/workload fixtures, authenticated proof assembly and dispatch/release integration |
| NVIDIA appraiser | 61 native checks and 26 framed containment cases; explicit RIM interval/lease checks and actual GPU signature/path/nonce/device findings | Authenticated NVIDIA OCSP, matching RIMs, historical NRAS keys, CC/DevTools mapping and complete appraisal |
| NVIDIA Rust broker | Ten tests, three compile-fail doctests; five genuine-time real-worker tests, including configured empty-cache denial; independent final-driver reproduction passes | Complete authenticated GPU findings and admission integration |
| Raw OCSP cache | 68 authentication and 11 production-loader VM checks; configured helper passes 74 framed invocations; six genuine NVIDIA response replays deny on delegated-responder policy | Independently authenticated responder revocation and complete-chain coverage; no NVIDIA cache positive |
| Exact VBIOS collateral | 70 signature, production-root path and historical interval checks; no network/GPU opens | Matching driver RIM, combined report-measurement matching, revocation and admission |
| OpenCode corpus and SDK | 21 transport oracles pass against 47 original requests: 42 accepted and five incompatible; 57 Python and ten Bun diagnostic/corpus tests pass | Original transport profile exposes only builtin `read`; recorded staged SDK failures, ambiguous retries, real daemon integration and admitted live workflows |
| OpenCode coding tools | Fourth host and one fifth fresh-VM SDK capture each pass ten original requests and six real `read`/`edit`/`write`/`shell` rounds; that fresh VM's independent oracles and contained codec/crypto replay pass | Committed-code repeat fails SDK execution; frozen catalog/credential failure remains unexplained; encrypted model compliance and admitted live workflows remain unqualified |

The complete `nix flake check --no-update-lock-file --print-build-logs` passes
at `2fe41d9`, including the NVIDIA appraiser, acquisition, policy updater, API,
codec, provider pairing, resource runtime, OpenCode corpus, standalone OCSP and
notices. The inventory covers 492 active packages and does not imply advisory
or license clearance.

CPU policy matching, configured OCSP, SDK diagnostics, coding replay and
no-retry API changes postdate that baseline. They are included in the frozen
`01685eb` combined check, with the independent scope and failures stated above.

Independent reproduction at `2fe41d9` passes 303 Rust tests, 29 doctests,
Clippy, formatting, documentation and Python groups of 11 script, 20 workflow,
four NVIDIA inventory and 29 notice tests. Its 492-package inventory matches
the Nix output byte-for-byte. Forced rebuilds of the CPU worker, NVIDIA helper,
OCSP loader, notices and inventory pass without nondeterminism errors.
The notice bundle contains 9,764 files and 11,318,632 notice bytes, with
`legal_clearance=false`. These remain same-builder results.

Receipt binding is separately implemented and source-reviewed at `939716f`;
its targeted Nix build passes. That root flake bundle validates the supplied
candidate inventory and records its exact Cargo lock digest. This result is
not part of the frozen `2fe41d9` reproduction.

Independent reproduction at `b2f9135` passes 231 Rust tests, 16 doctests,
Clippy, formatting, documentation and fixture checks. Fresh forced VM rebuilds
pass all 19 acquisition, nine policy, two API and two codec tests, helper
confinement and 80 schema assertions. The full flake also passes from existing
outputs, and the 489-package inventory matches byte-for-byte. These are
same-builder regression results, not second-builder output comparison.

The isolated codec/API/provider suites compile with unified all-feature
workspace dependencies. The public JSON whitelist tests compare key sets,
independently of serde_json's feature-selected map ordering. No outer JSON
member order is part of the protocol.

The NixOS clock-confinement VM passes on the pinned systemd 261.3 deployment:
the actual Rust raw query and elapsed clocks work, unhealthy VM time is rejected,
and denying the raw query causes failure without wall-clock fallback. Separate
negative probes confirm clock adjustments and `clock_adjtime` are denied and
RTC devices are hidden. This is a clock-component test, not full service
deployment qualification.

The frozen twenty-workflow suite has twenty defective baselines and twenty
passing reference repairs. Its integrity and trace tests do not execute a model
or prove real tool rounds; see the [fixture evidence](../../tests/workflows/evidence/README.md).

Reproduction:

```sh
nix develop --command cargo fetch --locked
nix develop --command cargo test --workspace --all-features --locked --offline
nix develop --command cargo clippy --workspace --all-features --all-targets --locked --offline -- -D warnings
nix flake check --no-update-lock-file --print-build-logs
```

A combined run at `b0882a4` failed the CPU-limit probe's five-second outer
deadline during parallel builds. The unchanged pinned probe separately
terminates with SIGKILL after 2.000243 CPU seconds and 2.015195 elapsed seconds.
This is a test-scheduling failure record, not permission to increase the
production two-CPU-second or three-second elapsed ceilings. The later serialized
pass at `01685eb` does not erase this failure.

A serialized run at `b7db571` was interrupted by its executor's 600-second
limit. The unlimited-duration serialized run at `5c89e0b` failed the SDK test
service's 200-second startup deadline. A staged run at `e90a8d1` passed mandatory
source verification in 43,842 ms, then failed SDK execution after 123,992 ms
with exit one. It did not reach the oracles or the aggregate service deadline.
None of those runs establishes a passing combined flake.
A diagnostic-only wrapper with the same service limits passed source verification
in 29,949 ms, then failed SDK execution after 86,877 ms. Its closed classifier
reported `sdk-failed / serial / Error`, with seven requests in the serial phase
and zero sensitive denied requests. It did not invoke oracles. This narrows the
failure's location, not its cause; it does not distinguish the main-session wait,
title barrier or another serial checkpoint.

At frozen `a5ee5d4`, the actual SDK VM passes: source verification takes
48,182 ms, SDK execution 175,208 ms and oracles 865 ms. All 21 oracles and 47
requests pass; the current codec/immutable worker accepts 42 and rejects the
five incompatible controls. The 180-second SDK bound is unchanged. This pass
does not explain the earlier SDK failures.

The subsequent serialized combined flake fails the runtime contention test's
`queue not reached` assertion, followed by two shutdown tests reporting
`AlreadyRunning`. The runtime suite reports 32 passes and three failures.
The contention helper assumes queue progress after 1,000 scheduler yields;
the failure completes in 0.01 seconds, not at the production queue deadline.
The failed run is retained separately from the test-only correction below.
No production limit, singleton check or capacity assertion is waived.

The [test-only synchronization correction](../../tests/runtime/synchronization/README.md)
requires 64 receipts after actual first-`Pending` polls acquire real queue
permits, within one absolute unchanged two-second queue budget. Executor
teardown precedes serialization unlock, including on panic. Deterministic
controls reject yield-count readiness and preserve singleton ownership until
the last task drops. Independent source review and 37 unit tests/two doctests
pass. Production code, dependencies, clocks, capacities and deadlines are
unchanged. The later combined check passes at `01685eb`; this correction does
not explain the separate SDK intermittency.

## Inputs required to admit a route

The [strict profile](../design/attestation-policy.md#frozen-minimum-profile-legacy-confidential-v1)
requires either:

- Quote-bound, replayed pre-`system-ready` GPU commitments, the exact committed
  boot-time evidence bundle, authenticated device identities and state, fresh
  matching runtime reports, and reviewed attachment/channel enforcement; or
- An independently reviewed stronger authenticated relationship mechanism.

For a gateway, the reviewed measured enforcement of onward worker identity and
protected forwarding is also required. Provider success flags, shared nonces
and catalog capability flags cannot replace these inputs.

The [limited profile](../design/attestation-policy.md#limited-assurance-profile-legacy-operator-trusted-route-v1)
does not require authenticated attachment/complete-route proof. Those two
claims remain explicitly unknown under operator trust; separate CPU/GPU
successes never establish them. It still requires approved OS/workload/image
and custody provenance plus independent authentic current CPU/GPU appraisal,
required GPU state, nonce/exact-key binding, trusted time and revocation.
Unknown authoritative CC/DevTools mapping or incomplete OCSP/RIM appraisal is
not an attachment concession and still denies. No production measurements or
approval artifact is invented by this record.

Relevant immutable source contracts:

- [Venice legacy guide](https://github.com/veniceai/api-docs/blob/78821a7168a00d87089939f8530edb8ea76379fc/guides/features/tee-e2ee-models.mdx)
- [dstack security model](https://github.com/Dstack-TEE/dstack/blob/dad8326f89a76e60e5d4b61c424a3329c92f60e9/docs/security/security-model.md)
- [dstack TDX attestation](https://github.com/Dstack-TEE/dstack/blob/dad8326f89a76e60e5d4b61c424a3329c92f60e9/docs/attestation-tdx.md)
- [Gateway backend scope](https://github.com/Dstack-TEE/private-ai-gateway/blob/65ee9f24bda3f9ea2b525f3d5081cc780e848d6f/src/http/app/backend.rs)

### Evidence classification and independent work

| Blocking input or behavior | Required next evidence | Affected gate |
| --- | --- | --- |
| CPU–GPU attachment and complete serving scope | Strict requires authentic bound device/forwarding evidence; limited accepts exactly these unknowns under operator trust, never a verified claim | Strict G2-L/live qualification only; not a dependency of independent daemon/client/package work |
| GPU state semantics | NVIDIA-authoritative architecture/version-specific CC-On and DevTools-off definitions, authentic corresponding fixtures and independent approval | V04 and G2 |
| Full CPU/boot and revocation corpus | Matching complete image bundle and authentic issuer-applicable target-revocation fixtures; no generated substitute approval | V02/V03 and G2 |
| Complete GPU appraisal | Authentic OCSP coverage, matching RIMs and required signing-key material, with whole-lease validity | V04 and G2 |
| Ambiguous OpenCode reexecution | Use stock pinned OpenCode, retain fault traces and disclose automatic reexecution/continuation and duplicate cost; prove no inference retries inside Teeport | V11/V14 residual risk, not a client-patch blocker |

These historic component inputs do not qualify later production proof assembly,
the daemon, package or module. Functional admission, exact-candidate integration,
independent-builder comparison, legal/source-offer review and final live
workflows remain independently tracked. Complete all daemon/client/package/
module and offline integration work without waiting for G2-L. A package build
cannot satisfy real route admission or live workflow qualification; absent
required workload/GPU inputs remain visible and cannot be waived as routing
uncertainty.

## Verifier integration gates

Unmodified dstack-verifier 0.6.3 at the selected revision builds with Rust 1.88;
40 upstream library tests pass. That test run was not network-isolated and is
not Teeport offline acceptance. The full `CvmVerifier::verify` path fetches
collateral internally, so image-cache provisioning alone cannot make that API
a networkless helper. An adapter using the official lower-level measurement
interfaces and independently verified CPU claims is implemented in
[`teeport-attestation`](../../crates/teeport-attestation/README.md).
The selected QVL production root authenticates genuine stored quotes, and a
private bridge authenticates complete runtime replay. Image-miss paths deny
without fetching. Official image-document/VM-shape vectors are not a complete
positive OS-image/CPU/collateral bundle.

The context-bound contained worker passes two positive and 42 negative
protocol cases, and one actual Rust Runner test covering a positive diagnostic
and three denials. Its runtime enables timers without initializing network or
signal I/O; the no-network syscall filter and resource ceilings remain intact.
The positive cases use historical authenticated CPU/runtime material and
caller-owned historical UTC, not present clock health or challenge freshness.
CRL coverage adds eleven tests and 27 rejection contexts, including signatures,
issuer substitution, expiry and future-CRL rejection. Authentic signed fixtures
revoking the target root, intermediate and PCK remain unavailable; see the
[coverage map](../../crates/teeport-attestation/fixtures/CRL-COVERAGE.md).

The frozen quote authenticates OS-image identity
`14ad42d0270b444eaeb53918a5a94d9b17eec7a817cd336173b17c5327541c67`.
Its original official image URL returned 403. A bounded official investigation
covered 29 releases, 108 assets and two public measurement bundles with different
identities. Neither bundle matched the 1,388 distinct source/history blobs
examined at the pinned dstack revision. No substitute positive was enrolled.
A separate revocation investigation authenticated eleven distinct Intel CRLs
and checked 161 issuer-applicable certificate/CRL pairs without a matching
revoked target serial. These bounded negative searches do not establish that
no qualifying public fixture exists.

The selected NVIDIA SDK builds unmodified with a frozen native/Rust closure.
The native probe passes 65 checks and four inventory tests. The
[offline appraiser](../../crates/teeport-nvidia/QUALIFICATION.md) additionally
authenticates the frozen historical GPU report's signature, NVIDIA-rooted path,
signed nonce, exact device set and full requested certificate-validity lease.
Its 26 framed cases pass without GPU access or network syscalls.

The SDK disables certificate date checks in its RIM path operation. Separate
checks require every returned path certificate to cover the entire requested
UTC interval and lease, rejecting before-validity and expiry equality.
Current-time RIM coverage is reported separately from path authentication.
Complete local appraisal is actually invoked and denies on unavailable
authenticated OCSP.

The configured raw OCSP cache verifies original DER, exact CertID/nonce binding,
issuer/delegated-responder authentication and full interval/lease validity.
Its 68 authentication checks use isolated test roots; eleven production-loader
VM checks exercise immutable inputs and exclusion of those test roots.
Neither establishes a positive NVIDIA OCSP result. Matching RIM material,
historical NRAS keys, authenticated CC-mode/DevTools mapping, complete
revocation coverage remain unqualified. The configured-helper VM uses an
explicitly untrusted historical guest clock, not clock-health evidence. It runs
26 original and ten configured cases, advances two hours for two cache-expiry
controls, then restores the clock and repeats the same 36 cases against
unchanged immutable artifacts: 74 invocations in total. Production freshness
and verification checks are unchanged. See the
[OCSP scope](../../crates/teeport-nvidia/OCSP-CACHE.md) and
[native probe scope](../../nix/nvat/qualification.md).

The opt-in broker driver passes four baseline cases and one configured
empty-cache case using actual NTP-backed foundation time. Independent execution
at `01685eb` includes the `c287890` network-online ordering change and passes
all five cases in one 69.8-second run. The default driver is reconstructed
exactly; only its supported administrator-selected NTP peer differs. Root helper
and configuration identities match. Neither broker service gains network access
or clock-setting capabilities. This is diagnostic qualification, not current
revocation or admission authority.

The [genuine OCSP corpus](../../tests/nvat/nvidia-ocsp/README.md) contains six
original request/response pairs. All six advertise GOOD and match their request
nonces, but all six production-cache replays deny: the three delegated signers
lack the locally required `id-pkix-ocsp-nocheck` extension and have no independent
revocation proof. This is an unsupported local qualification condition, not a
claim that NVIDIA's responses violate RFC 6960. The responses cover none of the
three signer certificates' complete CertIDs.

A separate [two-GET CRL phase](../../tests/nvat/nvidia-crl/README.md) used only
locators from authenticated issuer metadata. Both returned 301; redirects were
denied and no CRL DER was retained. Every CRL authentication/coverage check is
unevaluated, not passing. Both acquisition budgets are exhausted. Historical
OCSP captures cannot be combined with later acquisition timestamps to create a
current positive.

The exact [VBIOS RIM](../../tests/nvat/vbios-rim-results.md) passes 70 offline
checks, including its XML signature, separate NVIDIA production-root path and
explicit historical whole-lease certificate interval. Twelve parsed measurements
and matching VBIOS version do not establish report-measurement matching. The
exact `NV_GPU_DRIVER_GH100_590.12` endpoint returned 404; the SDK's combined
measurement comparison remains unexecuted. The pure root `vbios-rim` and
`nvidia-ocsp-history` targets build successfully at `d8f2a2c`, without additional
collateral acquisition or current-revocation claims. Independent reproduction
at `01685eb` rebuilds the VBIOS result deterministically and freshly executes
all six historical OCSP denials.

The signed opaque feature enum is not an independently authenticated
CC-On/DevTools-off pair. Secure-boot and debug findings cannot substitute.
The [claim-mapping record](../../crates/teeport-nvidia/CLAIM-MAPPING.md)
identifies the missing authoritative version/architecture-specific definitions
and authentic fixtures. Both required properties remain unknown and deny.

One separate signing-key collateral GET to NVIDIA's official public JWKS
returned 206 unique key IDs on 2026-12-02; none matched the historical fixture's
ES384 signing-key ID. The [NVIDIA qualification record](../../crates/teeport-nvidia/QUALIFICATION.md#immutable-inputs-and-outputs)
retains the endpoint, UTC, byte count and response digest. This was not an
appraisal POST or a serving probe and did not authenticate the fixture or
approve any fetched key.
An offline check of both historical signatures against all 206 retained keys
performed 412 actual ES384 verifications with zero matches. It used the pinned,
unmodified jwt-cpp/OpenSSL primitives; no additional lookup or key approval
occurred.

### OpenCode transport qualification

The [actual SDK harness](../../tests/opencode/transport/README.md) uses the
unmodified pinned OpenCode V2 source and original HTTP bodies. A fresh parent
VM passes all 21 oracles and sends those 47 bodies through the current codec
and actual immutable schema worker. The tested profile exposes only
builtin `read`; lower-level choice probes are not session-level support.

The qualification history retains an initial SDK exit zero/oracle exit one
with an unidentified failed assertion, diagnostic passes, and 200-second
service timeouts without complete captures. A reproducible background-title
race has a focused regression: three unbarriered controls fail only inventory,
while three title-barrier runs and a default run pass all 21 oracles and 47
requests. The original captureless failure remains unexplained.

Mandatory verification of all 15,759 source entries has its own 120-second
subprocess bound, followed only on success by the unchanged 180-second SDK
allocation and a ten-second oracle bound. The 320-second enclosing test service
composes those stages plus ten seconds of margin; production worker, broker and
request deadlines are unchanged. The 57 Python tests, ten Bun tests and
independent source review pass. Both the earlier staged SDK failures and the
frozen `a5ee5d4` VM pass are recorded above. Safe reporting prints only fixed
identifiers and numeric aggregates, never raw SDK diagnostics or conversation
content. On SDK failure,
one complete allowlisted harness record may identify its phase and error kind;
bounded fresh partial captures provide only known-phase counts and fixed
statuses. Unknown output remains unclassified, and failed execution never
proceeds to oracles. Passing reruns cannot erase that failure.

SDK checkpoint, request/model counts and fixture-response timings are collected
in memory only. No sidecar persistence or JSON serialization occurs on normal
checkpoint/request transitions. At most three explicit failure/end boundary
writes persist the closed metadata. The first failure is latched before cleanup;
one read-only post-failure context query has a maximum three-second bound within
the unchanged SDK allocation. Constructed fixture-response status is not proof
that the client received it. Remaining in-memory observer effects are not a
causal explanation or a qualification pass.

The frozen `9c9f2b1` Nix attempt stopped in fixture setup before SDK execution:
57 Python tests and nine Bun tests passed, but the sidecar unit test assumed an
unavailable temporary parent directory. The unit test uses the builder-provided
temporary directory; its assertions and all execution deadlines are unchanged.
Neither the SDK VM nor the subsequent combined flake ran in that attempt.

The separate [coding profile](../../tests/opencode/coding-profile/README.md)
executes `read→edit→shell` and `read→write→shell` against a mocked local model.
Its fourth candidate records exactly ten original POSTs, six completed real
builtin tool rounds, two zero-exit independent shell verifiers, expected file
bytes and committed titles. All four tool declarations and schemas are
unchanged. Native `-opencode.tools` module exclusion removes the unwanted
intrinsic worktree tool before HTTP; it is not a custom plugin or schema filter.

The first three candidates remain failed harness evidence: four, six and four
requests with zero completed rounds, caused respectively by module selection,
permission-resource paths and an omitted native `strict:false` field. The
fourth candidate's pure Nix check passes 27 Python test executions, full source
verification, 31 native permission decisions, all 14 earlier bodies against the
native decoder, 38 rejected mutations, and its retained ten-request/six-round
contract. That check starts no SDK sessions or HTTP sends. The original
47-request suite's intermittent failure remains open. Neither this mocked
coding result nor static workflow repairs qualify encrypted model compliance,
TOOL-04/05, V14, G2 or an admitted live workflow.

At `d372298`, the separate contained `opencode-coding-codec` VM passes all ten
original bodies directly through the current codec and mandatory immutable
schema worker. Six explicitly synthetic call completions and four synthetic
text completions pass real crypto/wire decryption and protected validation,
including exact names/JCS arguments, model, finish reason and unique call IDs.
The service retains private networking/devices, empty capabilities, a readonly
filesystem and unchanged worker limits. This replays retained inputs; it does
not start SDK sessions, execute a model or establish encrypted model compliance.

The [fifth coding harness](../../tests/opencode/coding-profile/candidate-5/README.md)
retains two fresh diagnostic SDK captures and a separate passing SDK+codec VM
capture. Both diagnostic SDKs complete ten original requests and six real tool
rounds; their VM independent-oracle stages fail. Adding Bash alone does not fix
the second failure. The oracle's parent service has read-only `/tmp`; the SDK's
writable tmpfs exists only in its child mount namespace. The runner gives the
oracle a clean pinned tool PATH and scratch space inside the already-writable
capture tree. A negative VM probe confirms `/tmp` still rejects with `EROFS`.
No service restriction, catalog timeout, stage deadline or worker limit changes.

The passing fresh VM verifies all 15,759 original source entries and lock,
then passes source/SDK/oracle stages in 20,601/12,927/267 ms. All ten independent
oracles pass: six real serial rounds, two zero-exit shell verifiers, exact file
artifacts, unchanged readonly inputs and two committed titles. All ten original
fresh bodies then pass the actual codec and immutable schema worker; six
synthetic encrypted calls and four texts pass real crypto/wire validation.
The original captures, two new failed oracle attempts and historical harnesses
remain digest-bound and separate.

The frozen catalog/credential setup failure does not reproduce in these runs.
New fixed setup checkpoints and elapsed/count diagnostics distinguish catalog
listing from credential creation without exposing raw errors. A passing fresh
run cannot establish the cause of the earlier unclassified failure. This is
local synthetic compatibility progress, not encrypted-model compliance or
completion of issue #6. Qualification of the later daemon (#4), admitted-route evidence (#7), live
authorization/budgets and the three-/twenty-workflow gates remain unexecuted
qualification obligations, not prerequisites for independent production work.

The committed-code repeat at `b98127d` fails source/SDK stages with
40,339 ms/exit zero and 83,798 ms/exit one, without timeout. Oracles, the new
post-capture native audit and codec execution do not run. Static checks pass
41 Python executions, two Bun tests and the retained native ten-body audit.
The driver asserts service success before exporting the failed capture; its
setup checkpoint is lost. Failure-path export is corrected before further
diagnosis. This failed repeat prevents claiming reliable fresh-VM qualification;
the earlier passing capture and failed attempts remain separately recorded.

A supported diagnostic test-script override against the exact unchanged
`b98127d` VM/service then passes source/SDK/oracles in 24,665/67,952/961 ms and
the native ten-body audit. That script does not execute the codec service.
Its complete capture and oracle report are retained separately. The catalog
takes 9,420 ms before credential creation under the unchanged ten-second
bound. This does not establish the unclassified failure's cause or erase it.
The driver now exports captures and emits closed setup metadata before
asserting service success; a synthetic failure-path regression passes.

Complete 503 responses with `X-Should-Retry: false` produce one attempt.
Header and chunk timeouts each produce four attempts; missing `[DONE]` is
accepted by the SDK and `length` produces two continuations. Teeport's
successful encoder still requires complete validated output and emits its
complete terminal framing. The
[pinned retry-policy review](../../tests/opencode/transport/RETRY-POLICY.md)
finds no supported configuration-only control over all ambiguous automatic
reexecution paths. Response hints cannot resolve lost headers or replay loss;
no idempotency or request-body deduplication is claimed. Under the operating
contract, these stock-client behaviors are accepted residual reexecution and
duplicate-cost risks. No OpenCode patch/upstream resolution is required for
delivery. Teeport's own at-most-one-send-per-request rule remains mandatory.

### Offline resource and helper boundary

Qualified revision:
[`6c9259914171111f612b260b81654a8849ca2cfa`](https://github.com/nullcopy/teeport/commit/6c9259914171111f612b260b81654a8849ca2cfa).
The full `nix flake check --no-update-lock-file --print-build-logs` passes,
including 104 Rust unit/integration tests, two compile-fail doctests, the
resource probes, and the helper/schema-supervision VM. Formatting and Clippy
with warnings denied pass.

The compiler/meta-schema resource boundary and generic helper transport have
implemented offline qualification:

- Structural preflight counts boolean/empty branches and quadratic first-use
  `allOf` name merging. Graph indexing uses physical node identities rather
  than duplicating long JSON pointer prefixes.
- `SchemaWorker` runs cold compilation and boolean evaluation through a
  private supervisor. It reserves one worker slot, enforces a three-second
  wall deadline, rejects malformed replies, and completes child cleanup before
  releasing the slot. Numeric/work rejection starts no helper.
- The worker enforces cumulative allocation, address-space and CPU ceilings
  before reading input. Exhaustion, failed confinement, crash and cancellation
  never yield successful validation.
- Generic helper tests cover frame limits, partial/trailing records, errors,
  crashes, cancellation, timeouts, clean environment, and descendant reaping.
  Notification-owner, ioctl and asynchronous submission interfaces cannot
  bypass supervisor signal restrictions.
- The NixOS helper VM checks pre-input FD/network/filesystem confinement,
  immutable synthetic cache hit/miss, suppressed diagnostics and the actual
  supervised schema client with root-owned Nix store artifacts.

Scoped independent review of these boundaries passed at `e318bed`, including
the cancellation and graph-allocation corrections. These checks do not qualify
an official verifier's claim mapping,
native closure, positive hardware fixtures or a production route; see
[helper containment](../../crates/teeport-helper/QUALIFICATION.md).

The schema wrapper's accepted numeric domain has dedicated tests, including a
documented standalone engine limitation. Structural charges include empty and
boolean branches, and first-use `allOf` name merging. A cold compiler/meta-schema
worker enforces 64 MiB cumulative allocation requests, 256 MiB address space,
2 CPU seconds, and no file/network access. Adversarial resource probes and the
cold compiler corpus pass. The [source-derived OpenCode corpus](../../tests/opencode/README.md)
pins V2 2.4.3 at `81e5d488bcc24575cf27c8fd5754b70f598ff27b`. Thirteen unchanged
tool schemas pass; two retain unsupported `pattern: "^ses"` and reject.
Ten additional modules remain excluded/unqualified. The stock tool catalog is
not a supported profile, and message-lowering fixtures do not qualify complete
HTTP transport or live workflows. The complete dependency/advisory review
also remains open; see
[schema qualification](../../crates/teeport-schema/QUALIFICATION.md).

### Policy and dependency limits

The policy loader checks exact bytes, closed provenance references and root-owned
files. Positive descriptor-relative traversal of ordinary root-owned sticky
`/nix/store` at mode `1775` passes in the disposable VM. The exception applies
only to that exact parent; writable, unowned or symlinked descendants reject.
Floor ancestors retain the general writable-ancestor prohibition.

The root-only updater prepares private mode-0600 temporaries and locks, fsyncs
complete records, atomically replaces the floor and fsyncs its parent.
Published epoch/digest records are root-owned mode `0444`; unprivileged reads
succeed and writes deny. Tests cover actual CLI updates, competing epochs and
post-rename uncertainty without rollback. Lifecycle scaffolding is test-only;
its private fixture witnesses do not prove production admission or runtime
dispatch/release.

The corrected direct secret-ECDH path uses unmodified k256 0.14.0 and
crypto-bigint 0.7.11. Independent review verified the three selected
k256/crypto-bigint/libc archives and all 720 extracted files unchanged.
Tokio 1.53.3, Rustix 1.1.6 and Rustls 0.23.46 contain the reviewed runtime/TLS
fixes. These choices do not clear every dependency in the dstack closure.

Cargo-audit 0.22.2 against RustSec database
`8b46c1ad6c00f8bf237b4b12a64652364eb3b2e8` reports four residual vulnerabilities
in the URL-fixed combined lock, without ignores. URL 2.5.9 fixes
RUSTSEC-2026-0592; deep nested-`blob:` origin/evidence inputs also reject:

| Package | Scoped applicability evidence, not a broad waiver |
| --- | --- |
| crypto-bigint 0.5.5 | Retained transitively by dstack; absent from Teeport's direct secret ECDH dependency tree |
| curve25519-dalek 4.1.3 | Affected AVX-512 backend requires nightly; stable Rust 1.88 excludes it; CPU adapter explicitly selects ring |
| rsa 0.9.10 | Examined selected paths use public signature verification, not affected private-key operations |
| ruzstd 0.7.3 | dstack-mr uses object for PE constants; no decoder caller identified in the adapter |

The root scan also reports maintenance warnings for bincode, chrono, pin-utils
and serde_cbor. The Regorus lock scan reports zero vulnerabilities and maintenance
warnings for chrono, chrono-tz and unsafe-libyaml.

Independent integrity review at `395c4f3` verified 461 active registry archives
and 22,206 extracted files, 18 pinned dstack packages, the Regorus registry
closure (161 archives and 7,848 files), and all 12 native archives with their
selected top-level notices. That review predates the URL update and does not
clear nested notices or legal obligations. The pinned
[notice bundle](../../nix/licenses/README.md) collects original upstream
material for the thirteen registry notice gaps and native csbindgen, preserving
compound declarations and nested notices. All collector inputs are bounded,
hashed snapshots; parsers and outputs consume those exact bytes.
Per-file interpretation, distribution/source-offer obligations and final
Nix/toolchain/runtime notices remain open; `legal_clearance=false`.
Both ring and AWS-LC are active; dstack also enables report,
RustCrypto and network-capable features. Explicit offline/ring calls and OS
network denial support the scoped tests, not feature-absence claims.

Final whole-lock source/license/build-script review and helper scope remain open.
Use `scripts/dependency_inventory.py` to reproduce portable active-feature,
source/checksum, declared-license and build-script metadata; declarations alone
are not license clearance.

These gaps do not authorize dependency patches, disabled checks, weaker
admission or plaintext fallback. Installability, offline qualification, live
compliance and actual deployment require their own evidence. Offline verifier,
resource and production integration work proceed without live route evidence.
The live admission
and model-workflow [Phase 2 gates](../design/execution.md#phase-2--thin-admitted-routecryptocodec-slice)
cannot pass without that evidence.
