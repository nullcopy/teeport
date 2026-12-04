# Threat model

This is a normative design, not a report of implemented protections. Stable
requirements are in [requirements.md](requirements.md); admission details are in
[attestation-policy.md](attestation-policy.md). No production route is approved
by this document.

## Assets and trusted computing base

Protect conversation text, source code, system instructions, tool definitions,
names, arguments and results, reasoning, decrypted completions, request-local
private keys, and caller credentials. Tool calls are especially sensitive because
OpenCode may execute them with the user's authority.

OpenCode server, Teeport, their account, kernel, memory, local configuration and
credential store share one plaintext trust boundary. Loopback is an interface
restriction, not isolation from local malware. A compromised OpenCode, relay,
root account, browser-accessible local API, or debugging/crash facility can expose
plaintext before encryption. Deploying the relay on another machine changes this
threat model and is not the MVP deployment.

Remote trust includes Intel and NVIDIA hardware roots and applicable firmware,
the independent verifier implementations, approved workload and OS images, key
provisioning/custody components, and the reviewed confidential forwarding path.
Policy approvers and trusted time are security dependencies. A vendor signature
proves only its defined claim, not that its firmware or workload is bug-free.
`legacy-operator-trusted-route-v1` additionally trusts the service operator for
actual attachment/protected CPU–GPU transport and complete gateway/worker
routing. These are not independent hardware-evidence conclusions.

## Adversaries and assumptions

| Actor | Assumed capabilities and protection |
| --- | --- |
| Passive Venice intermediary | Observes routing, model IDs, account, timing, sizes and ciphertext. All accepted content-bearing fields must be sealed before crossing the local boundary. |
| Actively malicious Venice | **Outside the legacy protection claim.** Venice is assumed not to substitute keys, recipients, requests, responses or evidence, or manipulate routing/stream order. Independent evidence checks still run; this assumption is not permission to skip them. |
| Network attacker | Can replay, corrupt, delay, truncate and deny service. HTTPS authenticates configured service origins; fresh hardware challenges, independent collateral verification and fail-closed parsing limit replay/substitution. Availability is not guaranteed. |
| Remote host/operator, strict profile | May control host OS, disks and network. Hardware evidence plus approved non-debug workload, custody and protected CPU/GPU/forwarding configuration must establish the stated confidential boundary. Traffic analysis, side channels and vendor compromise remain residual risks. |
| Remote host/operator, limited profile | Trusted to attach the appraised devices, protect CPU–GPU traffic and honor declared protected forwarding/worker routes. Violation can expose plaintext or execute elsewhere without detection; attachment and complete serving-route claims remain unknown. CPU/workload/GPU evidence still must independently pass. |
| Untrusted local caller/browser | May submit malformed inputs, URLs, credentials and costly workloads. Loopback, host/origin/auth rules, strict field handling, resource bounds and credential partitioning limit exposure; local callers are not granted arbitrary forwarding or tool execution. |
| Malicious model/tool content | Can inject instructions and malformed tool calls. Teeport validates framing/schema and never executes tools. It cannot establish that a valid call is safe or that a model answer is true; OpenCode/user authorization remains necessary. |
| Supply-chain attacker | Can compromise updates, registries and self-published measurements. Reviewed immutable dependencies, policy provenance and rollback protection are required; successful installation is not approval. |

## Legacy cryptographic limits

Venice documents secp256k1 ECDH, HKDF-SHA256 with `ecdsa_encryption`, and
AES-256-GCM envelopes. The reply recipient public key is not authenticated as
part of a request-bound transcript. A valid GCM tag proves consistency with the
derived envelope key, not the identity of the responding server: anyone knowing
the client public key can generate an ephemeral key and an encrypted reply.
Legacy does **not** authenticate the reply recipient, request, response origin,
model identity, stream order or finality as one end-to-end exchange.

Independent attestation binds the selected server encryption key to an approved
workload under the specified legacy identity construction; it does not repair
these protocol omissions. Buffering and `[DONE]` validation are parsing/semantic
safeguards, not cryptographic finality. A signature lookup API is not a substitute
without a separately specified and verified binding to the exact request and
response. No such stronger legacy claim is made here.

Fresh message encryption keys/nonces and request-local client reply keys reduce
reuse risks. Later compromise of a long-lived server decryption key can expose
captured requests; forward secrecy is not promised. Zeroization is best-effort:
allocators, compiler copies, swap, registers and the trusted OS can retain copies.

The limited profile's `maximum_observed_key_use_seconds` restricts each local
authorization's post-observation use horizon. It does not reveal or authenticate
remote key creation, age or rotation. A fresh quote can bind the same long-lived
key again without making it cryptographically new. Strict custody lifetime
requirements remain separate; see [decision 0007](decisions/0007-observed-key-use-horizon.md).

## Evidence scope and required serving boundary

Both admission profiles require authentic fresh Intel evidence, exact
legacy key/challenge binding, approved workload/configuration provenance,
and authentic fresh NVIDIA appraisal with required state. The strict
`legacy-confidential-v1` profile additionally requires an evidenced CPU/GPU relationship.
A report for a gateway is not a worker report. A GPU quote from another machine
is not evidence of attachment to the quoted CPU. Matching nonces alone are not
an attachment or protected-channel proof.

A reviewed boot-bound GPU observation can establish the accepted CVM's GPU set
and device state **at boot**. It cannot be labeled runtime serving proof. The
strict profile accepts that limited relationship only with the associated
reviewed measured OS/workload and confidential forwarding configuration, as
specified in the policy. Fresh supplemental GPU evidence must concern that set.
Any hop that decrypts or receives plaintext must be accounted for. If a gateway
forwards to a worker, the approved workload must enforce authenticated worker
identity and a protected channel, with worker/GPU evidence meeting the same
strict profile. An unexplained plaintext forwarding hop fails strict admission.

Exact model-weight hashes and authenticated per-request complete GPU execution
provenance are not required by either profile. They remain explicitly unknown, rather than
inferred from CPU/GPU attestation. The minimum profile is not a claim that an
unbroken cryptographic receipt exists for every inference.

The separate `legacy-operator-trusted-route-v1` profile permits unknown
`cpu_gpu_relationship` and `confidential_serving_path` under the operator
assumption in [decision 0006](decisions/0006-limited-assurance-operating-contract.md).
It cannot claim boot-bound attachment, protected channel verification or complete
serving proof. This concession does not permit unapproved declared workloads,
mutable/unproven image provenance, invalid CPU/GPU evidence, unknown CC/DevTools
state, stale collateral or a missing challenge/exact-key binding. Approval of a
declared worker and proof that actual routing uses it are separate properties;
only the latter is the route concession. Known adverse evidence still denies.

## Abuse cases and controls

| Abuse | Required control | Requirements |
| --- | --- | --- |
| Provider says `verified:true` for a forged quote | Independently authenticate CPU and GPU evidence; never admit from provider summaries | ATT-01, ATT-04, ATT-06 |
| Valid quote with attacker encryption key | Recompute legacy identity from the exact parsed inference key and compare all REPORTDATA bytes | ATT-02 |
| Fresh quote for unreviewed/mutable workload | Explicit workload/configuration/custody provenance; no catalog/first-use enrollment | ATT-03 |
| Old quote, stale CRL, revoked cert or downgraded policy | Trusted time, strict validity/status checks, anti-rollback and bounded cache | ATT-01, ATT-05, OPS-05 |
| Valid CPU and unrelated valid GPU | Strict requires evidenced relationship; limited records attachment/route unknown and operator trust, never infers a relationship or skips device appraisal | ATT-06, ATT-07 |
| Gateway attestation advertised as complete serving proof | Enumerated scopes, confidential routing review, visible permitted unknowns | ATT-07, DOC-01 |
| Key/model/credential switched between check and send | Opaque admitted handle; dispatch checks exact tuple, epoch and deadline | ATT-04, ATT-05, CRED-02 |
| Evidence URL points to metadata service or local API | Fixed origins/paths, bounded retrieval, no redirects, DNS/IP enforcement | PROTO-05, CRED-03 |
| Error, trace or fixture leaks a key or prompt | Content-free codes, no upstream bodies, secret types, synthetic fixtures, disabled core dumps | CONF-04, OPS-02, OPS-03 |
| Plaintext response accepted as “compatible” | No plaintext/TEE-only/protocol fallback; buffer, decrypt and validate before release | CONF-03, PROTO-03, PROTO-04 |
| Tool schema downloads a URL or explodes evaluation | Disable external references; bound size, depth, regex/evaluation work | TOOL-02, TOOL-03, API-03 |
| Evidence/verifier unavailable | Deny after bounded acquisition deadline, never “temporary trust” | ATT-04, OPS-04 |

## Residual risks and qualification gate

Public metadata and traffic shape remain exposed. Denial of service, billing
ambiguity, model hallucination, prompt injection, authorized tool misuse and
local compromise remain possible. Attestation is a time-scoped observation and
software appraisal, not continuous monitoring. Revocation can become known
after an observation; cache bounds limit but do not eliminate that interval.
Stock OpenCode may automatically reexecute requests/continuations and incur
duplicate cost or repeated activity. No client patch is required; no end-to-end
idempotency guarantee is claimed. Teeport itself never retries inference.

Current inspected evidence does not establish a model route satisfying every
required property. This is a live qualification finding, not a reason to stop
independently implementable daemon, stock-client, packaging or controlled VM
work. A functionally qualified release must establish and explicitly approve
at least one route under its named profile and pass ATT-08 and the live
requirements. Empty policy, diagnostic success or synthetic evidence cannot
satisfy that gate. Packageable engineering, deployable-for-use limited
assurance, offline qualification, live model/tool compliance and actual
deployment remain separate statuses. Missing usable approval/configuration
inputs prevent ready-for-use; unrun paid workflows are a separate finding.

## Sources and review obligations

- [Venice legacy protocol and attestation guide](https://docs.venice.ai/guides/features/tee-e2ee-models).
  Its example server boolean, permissive plaintext response handling and
  user/system-only encryption are not sufficient for Teeport requirements.
- Provider source at
  [`65ee9f24bda3f9ea2b525f3d5081cc780e848d6f`](https://github.com/Dstack-TEE/private-ai-gateway/tree/65ee9f24bda3f9ea2b525f3d5081cc780e848d6f),
  particularly `src/aggregator/service/e2ee.rs` and
  `docs/providers/phala-direct/verification.md`. These describe distinct legacy,
  gateway, worker, boot and runtime scopes, not a live approved Teeport route.
- [Decision 0001](decisions/0001-evidence-admission.md) defines the chosen
  admission boundary. Its alternatives must be reconsidered if the trust model
  changes.
