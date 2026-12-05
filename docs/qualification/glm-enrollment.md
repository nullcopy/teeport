# GLM limited-profile enrollment and independent approval

**Status: partial public evidence, not approved production enrollment or
ready-for-use.** The selected candidate is `e2ee-glm-5-3-p` under
`legacy-operator-trusted-route-v1`. Independent approval remains mandatory for
unestablished build correspondence, key sharing, plaintext/log handling and
worker-selection assertions. None is waived as unknown CPU–GPU attachment or
complete serving-route enforcement.

This record summarizes the finite 2026-12-03 enrollment review and its retained
public inputs. The retained `enrollment-review.safe.md` has SHA-256
`73606a470696a788a85abd97081ca5fb9271f3d22d334fc1a762dc26d07ff5f3`.
No new credentials, provider requests or inference are authorized
by this document. [Overall qualification](phase2.md) separately records service,
stock-client, GPU and package results.

## Verified inputs and remaining boundaries

| Input | Established scope | Not established |
| --- | --- | --- |
| OS manifest `4597735f1a38ad8ec9f781356b88737fc052062deb7c9aaa4be89bf1b35643ca` | Four manifest-listed file hashes match; pinned unmodified measurement code reproduces MRTD/RTMR0–2 for the captured VM shape | Intel authenticity/freshness, RTMR3 workload approval, complete independently approved rootfs/source build |
| OS archive `c9f58fa195da0ebffc76efb4aa40b5e2435eeea4416de949b1893476a9a49c54` | Production-labelled OS 0.5.15; firmware/kernel/initramfs/metadata available from the official archive | The archive is not a complete rootfs or an independent security approval |
| Captured VM config `06d3a3208526fa988af1f03235f1271a6b2e3853150b4eb553ae56e710a295c1` | Computational correspondence with the captured, unverified quote; local gateway has zero GPUs | Four separately supplied serving GPU reports do not make the gateway a measured four-GPU VM |
| Compose `e9d893dc8e30a91fab7bda1563419301fe625b85309f34c1ee4363c100c99ace` | Seven OCI manifest/config identities checked against content digests | Registry hashes do not approve their source, build or plaintext behavior |
| Three build attestations | Official GitHub verification with exact source/repository/workflow constraints and self-hosted runners excluded | Publisher build provenance is not independent workload security approval or a byte-identical independent rebuild |
| Base KMS public reference | Captured root SPKI matches the published reference | Root-generation quote authentication, deployed authorization at a finalized block and independent release/custody approval |

The OS archive is available at
https://download.dstack.org/os-images/mr_4597735f1a38ad8ec9f781356b88737fc052062deb7c9aaa4be89bf1b35643ca.tar.gz.
The OS metadata names meta-dstack `ee82bd6a4fb5a33cb0cfe52df54b31d665f0488a`,
which pins guest dstack `95f2351ad6cb9419569c7f59ffac02b7e6d2cbc5`.
Guest GetKey review must use that deployed revision, not substitute a newer
SDK's behavior.

The captured quote's exact 70-zero outer tail motivates the explicit framing
adapter in [decision 0008](../design/decisions/0008-explicit-quote-envelope-framing.md).
An implemented adapter does not authenticate this capture or turn computed
measurement agreement into admission.

## GPU state candidates and precise semantic gap

The retained-source recheck uses official
[NVAT 2.1.0 at `14ac893d93b2a9e233bbade7971d51750ffeadd8`](https://github.com/NVIDIA/attestation-sdk/tree/14ac893d93b2a9e233bbade7971d51750ffeadd8).
Opaque field 34 is the version and field 36 the feature enum:
[0 = MPT, 1 = SPT, 2 = PPCIE](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/include/nv_attestation/gpu/evidence.h#L99-L104).
The [report-verification path](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/evidence.cpp#L332-L387)
verifies the report excluding its final 96 signature bytes, using SHA-384 for
Blackwell, then parses the opaque data. The
[mode extraction](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/verify.cpp#L437-L459)
uses opaque version ≥1. The four genuine captured GB110 reports, driver
`595.91.07` and VBIOS `97.10.64.00.0C`, have legacy opaque version 1 and feature
1: **SPT**, not an authenticated CC-On/DevTools-off conjunction.

There is also an official partial measurement-derived candidate:
[reference-measurement matching](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/verify.cpp#L417-L425)
sets `secboot:true` and `dbgstat:"disabled"` exactly when the measurements match;
both are null on mismatch. The
[claims serializer](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/claims.cpp#L204-L208)
exports those verifier-derived results, not an explicit signed DevTools field.
The pinned source alone does not establish the complete version-scoped
implication required below. NVML
[`ccFeature`/`multiGpuMode` queries](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/nvml_client.cpp#L251-L273)
and the [CC-or-PPCIe collection gate](https://github.com/NVIDIA/attestation-sdk/blob/14ac893d93b2a9e233bbade7971d51750ffeadd8/nv-attestation-sdk-cpp/src/gpu/nvml_client.cpp#L435-L451)
are unsigned local queries, not authenticated report state.

NVIDIA authority references supply a **documented conditional mapping
candidate**, not an absence of official semantics:

| NVIDIA reference and version/date | Established scope and limit |
| --- | --- |
| [Secure AI compatibility matrix v0.08](https://www.nvidia.com/content/dam/en-zz/Solutions/data-center/solutions/confidential-computing/compatibility-matrix/secure-ai-compatibility-matrix-v0.08.js), last modified 17 August 2026 | Lists the exact `595.91.07` / `97.10.64.00.0C` combination for HGX B300 / PG540 SKU216 as released with SPT/MPT support. Compatibility is not evidence of the captured deployment's state. |
| [R595 TRD1 release notes, RN-12817-001_v02](https://docs.nvidia.com/595trd1-trusted-computing-solutions-release-notes.pdf), April 2026 | Feature table identifies SPT as confidential computing; page 10 states that a GPU booted in DevTools mode is clearly identified and attestation fails. The baseline is `595.58.03` with older local-verifier numbering, not exact proof for the retained SDK pin or `595.91.07` patch. |
| [GPU Claims guide, v3/v4](https://docs.nvidia.com/attestation/advanced-documentation/latest/claims-guide/gpu_claims.html), updated 6 October 2026 | Defines `dbgstat:"disabled"` as GPU debug facilities disabled; V4 applies to C++ SDK ≥2.0.0. This gives the verifier-derived claim documented meaning, not an explicit signed DevTools field or the complete RIM implication. |
| [C++ SDK 2.1.0 command reference](https://docs.nvidia.com/attestation/nv-attestation-sdk-cpp/2.1.0/sdk-cli/command-reference.html), updated 20 November 2026 | Example policy requires `secboot` and disabled `dbgstat`. An example policy does not establish every accepted measurement alternative's production-state exclusions. |
| [Corelib introduction](https://docs.nvidia.com/attestation/corelib/latest/introduction.html), updated 6 October 2026 | Explicitly permits Blackwell SPDM evidence collection outside CC mode. Report availability or a valid signature alone therefore does not prove CC-On. |

Together with signed opaque field 36 = 1 (SPT) and the SDK's
measurement-derived `dbgstat`, these references support a conditional candidate;
they do not approve SPT alone or transfer Hopper state assumptions to Blackwell.
The dated/versioned scopes matter; `latest` documentation URLs are mutable and
do not replace the pinned implementation or independent review.

The precise missing implication is scoped to **GB110 / 595.91.07 /
97.10.64.00.0C / legacy opaque v1**: matching **all approved production-RIM
constraints**, together with signed SPT, must necessarily exclude **both CC-off
and DevTools-on**, including **every accepted measurement alternative**.
No located reference yet establishes that complete implication for this exact
scope. Independent review of that implication, a reviewed complete protocol
version and authentic matching fixtures remain required; current appraisal v2
cannot complete merely by supplying a mapping approval.
The separate revocation record still authenticates only six of ten required
pairs; the four remaining pair proofs share one missing responder-status proof,
as detailed below.
Independent workload/custody approval remains mandatory. This recheck supplies
no new collateral-API acquisition, inference, fresh attestation, complete GPU
state, usable route or deployment claim.

### Hopper PPCIe alternatives

The [bounded NVIDIA mode-semantics audit](nvidia-mode-semantics-audit.json)
binds the R595 release-note finding above to retained PDF response-body SHA-256
`056e02df1f33f52298d9dccfee1aa6d68e60cc0877828d68bb9111d7d5621c4e`:
the DevTools known issue is on **page 10**.
The retained [GPU mode guide](https://docs.nvidia.com/confidential-computing/virtual-machines/deployment-guide/gpu-mode)
displays v1.0.0 but has an unversioned URL: it is current retained content, not
an immutable release or historical configuration proof. It states, “The CC and
PPCIe modes are mutually exclusive for each GPU,” and directs Hopper PPCIe
setup to turn CC off before enabling PPCIe.

Retained observations for three reported E2EE/tool alternatives show Hopper,
driver `595.58.03`, VBIOS `96.00.CF.00.02`, legacy opaque version 1 and feature
field 36 = 2 (`PPCIE`). This audit has **not authenticated those captures**:
signature, provenance, nonce, device identity and exact signed-field binding
must be independently established. **If authenticated as PPCIe, that mode
cannot satisfy mandatory CC-On.** This is not positive attestation or a claim
that all confidentiality protections are absent; PPCIe provides protections.
No H100/H200 product identity is assumed from the Hopper label.

The driver matches the R595 baseline, but its page-7 PPCIe firmware table lists
`96.00.DA.00.XX`, not the observed `96.00.CF.00.02`; exact firmware applicability
is unestablished. This Hopper/PPCIe finding is not transferred to Blackwell/SPT
and does not close complete GPU-state mapping. The GLM state-semantics,
complete-protocol, shared-responder, four-image source/build and independent
workload/custody approval gates remain unchanged.

### Bounded revocation request

The offline independent input audit identifies missing pair indices **0, 3, 4,
5**, issued by **NVIDIA GB110 Provisioner ICA00000**, with target serials:

- `41C6952E8ECBEC7EF8`
- `418E8DCACA0CCA8C55`
- `417AC54019ADFF9AB4`
- `417A32B0CE88A709F0`

They share **one** blocking responder, **NVIDIA OCSP Responder L3 GB110
ICA00000**, serial `7AF86ACEB0675DDDEA3EABF6FD1177EA`. The retained issuer
certificate verifies all four targets and that responder; the audited AKI-to-SKI
link is `737A9DEE56CF959E4FECB87167D854BD180D9474`. The responder certificate
is **not self-signed**. Its critical EKU contains OCSPSigning and the OCSPNoCheck
OID, but the separate RFC `nocheck` extension is absent. An EKU entry cannot
substitute for that extension; this observation does not establish tampering
or a vendor defect.

The original target GOOD responses have valid signatures and matching nonces.
Offline regeneration confirms correct SHA-384 CertIDs and the
`http://ocsp.ndis.nvidia.com` / `https://ocsp.ndis.nvidia.com` endpoint identity.
The correct responder/issuer query at pair index 10 returned UNKNOWN signed
by that **same responder**: circular status evidence, not independent coverage
and not a self-signed responder certificate. The responder has neither AIA nor
CRL distribution points; the targets have no CRL distribution points.

Request **one** authentic, applicable **complete CRL signed by NVIDIA GB110
Provisioner ICA00000 covering its issued responder certificate**, or an
independently covered, noncircular **GOOD OCSP proof for that responder**.
Require the appropriate issuance scope and signed validity for the appraisal/
lease. Cached `l2-gb100.crl` covers the Provisioner's own parent-issued status,
not certificates the Provisioner issued. Guessed L3 URLs returned 403; the audit
found no justified corrected network route. This is a bounded provider/NVIDIA
collateral request, not authorization for another fetch. Historical missing
store-object checks are a separate packaging question, not revocation proof.
Six pair proofs remain established and four share this unresolved proof;
semantic, complete-protocol and independent workload/custody approval gates
are unchanged. No qualification result is regraded.

## Finite source/build inventory

| Component | Reviewed source/build correspondence |
| --- | --- |
| `dstack-ingress` | Verified GitHub build statement for image `60e682449534715a2f2e5b72326ca4229209c8e26c931c6f34d27e02200ac086`, source `Dstack-TEE/dstack-examples@d43a8e5c6a873e9e85ca67941cd08c988faa36a8` |
| `private-ai-launcher` | Verified build statement for `f1036f4008ade50ce894e1daa43c0cf997b534a004d014798c2cb9b782d1b236`, source `redpill-ai/private-ai-launcher@eba94d9bf8dbffcbbfd4e193eefb2a7c7cf22b6e` |
| `dstack-verifier` | Verified build statement for `a8f4d606ec53bbbf05bb128d618de1de8fbe2f0b8679d326b34710260a290ca4`, source `Dstack-TEE/dstack@350a0a73ffdb6041bda69118f13d81591870b565` |
| `privatemode-proxy` | Exact index/amd64/config links checked; scoped referrers, GitHub attestation and legacy `.att`/`.sig` checks do not establish source/build correspondence |
| `prom/node-exporter` | Exact index/amd64/config links checked; release checksums and CircleCI publishing configuration do not authenticate this OCI build |
| `grafana/alloy` | Exact amd64-subject SLSA-v1 statement is content-addressed by the pinned index, but unsigned; no publisher/builder identity or source/build correspondence authenticated |
| `cvm-log-collector` | Label identifies `Phala-Network/cvm-log-collector@13cd1064897ffb9160297f587d3dd97b45f74799`; source reviewed, image/build correspondence unestablished; scoped metadata 404s prove no general absence of provenance |

### Bounded OCI metadata and signing records

The sanitized [OCI audit data](glm-oci-metadata-audit.json) records exact compose,
index/platform/config digests, request URLs/methods/statuses/body hashes, subject
links and proof limits. Both metadata audits are stopped:

| Audit | Public HTTP calls | Response-body bytes | Result |
| --- | --- | --- | --- |
| OCI metadata | 39 of 40 | 121,246 of 8 MiB | Registry index/platform/config relationships checked; no new publisher-authenticated build correspondence |
| Publisher signing | 16 of 16 | 74,608 of 2 MiB | All seven distinct index/amd64 legacy Cosign `.sig` tag checks returned scoped 404s; no signature obtained |

The 39-call record is reconstructed from recorded tool results. Historical body
hashes are null unless a recorded successful content-digest comparison establishes
the exact response hash. The 16-call record contains all complete response-body
hashes. No response is refetched to fill a historical hash. Authorization headers,
token payloads and signed redirect queries are not retained.

Alloy's pinned index binds amd64 manifest
`2fc2ae17ed3b712e37047724efd1cdf7a4124016c0b7522ac469dab0ddf8a8d7`
to attestation manifest
`039b99d934b33a5a81439fb7ae4118b87dc3e85bbc936f546e01964dabcf1f09`
and 12,808-byte statement
`82a8176b3d71fb311bc1d1cbc5fbf8adde9d5ea9619d9bc435f75e137e071375`.
The statement has the exact amd64 subject and SLSA-v1 predicate, but no signature
envelope. Content addressing does not authenticate its publisher or builder.

The tagged publisher-workflow checks establish only published text:

- Alloy `v1.21.2` lists release-publishing workflows, but the fetched
  `.github/workflows/docker-images.yml` tests Docker builds, not release signing.
  The listed release workflows were not fetched within the audit cap.
- Node-exporter `v1.8.2` lists two GitHub workflows and its fetched
  `.circleci/config.yml` invokes release publishing. Its Darwin binary
  codesigning steps do not establish an OCI signature.
- Collector `v0.1.0` returns 404 for the exact `.github/workflows` contents
  endpoint. Its release metadata has no assets.

No publisher key, OIDC issuer, certificate identity, source commit/ref or
self-hosted-runner exclusion is authenticated for these four images. A scoped
404, empty referrers response, checksum asset or unsigned workflow cannot
establish general absence of provenance or substitute for signed exact-subject
build/release evidence. The missing input for each image remains publisher-
authenticated source/build correspondence with an independently reviewed scope.
No approval, rebuild, runtime qualification or usable-admission result is issued
by these metadata records; GPU-state, responder-proof and workload/custody gates
remain mandatory.

### Gateway Git source-content correspondence

The gateway is built at boot, not supplied as a missing eighth opaque OCI image.
The [source audit](glm-gateway-source-audit.json), recorded at `1297e63`,
independently reproduces the configured source-content digest:

| Identity | Verified value |
| --- | --- |
| Repository/commit | `Dstack-TEE/private-ai-gateway@9bbd127fae1de738e591ee78b6cf2b68e7bd5845` |
| Root Git tree | `b5640e88b121db60b3dc7c7317e37da28921d58e` |
| Configured and computed source SHA-256 | `df6b9eea497171a0d193e5dd2cc7d376b1fb145344a447faa59eb17d233f8e40` |
| Tracked entries | 907 regular files, including 19 executable files; zero symlinks or submodules |

The exact commit object, all tree objects and all blobs have recomputed matching
Git identities. The digest includes Git modes, raw paths and raw blob hashes
in Git tree-listing order, including tracked dotfiles and lockfiles.
The archive's `apps/desktop/cli/manage/alias.cmd` CRLF transformation is reversed
only when the resulting canonical bytes match that exact Git blob identity;
this is not blanket line-ending normalization. The independent calculation and
the previously cached, reviewed `source-sha256.sh` from pinned launcher revision
`eba94d9bf8dbffcbbfd4e193eefb2a7c7cf22b6e` agree. Commit-signature verification
and script/image-layer byte correspondence are not established by this audit.

The completed public-source audit used three anonymous requests and 9,159,934
response-body bytes; TLS wire bytes were not measured. No downloaded gateway
code was executed; no build, image-layer acquisition, inference or deployment
was performed.
Raw tracked `Cargo.lock` and `uv.lock` bytes are verified, **not** dependency
archives, Git dependency contents or Python distribution artifacts.

The launcher checks the revision/source digest, clears caches, resolves locked
Rust/frozen Python application dependencies and starts through supervisord.
Its declared UV image is immutable despite the tag:
`ghcr.io/astral-sh/uv:latest@sha256:b46b03ddfcfbf8f547af7e9eaefdf8a39c8cebcba7c98858d3162bd28cf536f6`.
That pin does not establish the UV binary/version, compiled Python download
table or actual interpreter-selection behavior. Provisioning requests `3.12`;
the selected Python artifact URL/hash remains unestablished. Source/build
approval must still cover these effective boot-build inputs and the rootfs,
not infer complete reproducibility from lockfiles or the source digest.

Independent approval can evaluate authenticated build evidence and an inspected
release mechanism; it must state its exact justified scope. The four missing
image correspondences and unresolved dependency/boot/rootfs boundaries cannot
be filled with publisher labels, guessed hashes or a route-trust annotation.
The gateway finding closes only configured Git source-content correspondence:
it is not a binary/image rebuild, authentication of the executed workload,
independent workload/custody approval or route admission.

## Plaintext, logs, keys and onward selection

The gateway decrypts and processes request plaintext. Its forwarding mechanism,
proxy/control-plane interactions and declared workers therefore belong in the
independently reviewed plaintext boundary.

- The measured compose seeds an empty upstream list and enables authenticated
  configuration pulling plus an external middleware control plane. Approving
  this source/configuration mechanism is not approval of every possible worker.
  A finite independently approved worker-selection boundary remains required.
- `public_logs=false` is not a no-content-logging proof. All compose services use
  journald; a collector reads guest journals and `/dev/kmsg`, forwards to Alloy,
  and Alloy has remote Loki delivery. Credential redaction is not prompt
  redaction. The reviewed gateway paths do not establish a blanket no-content-log
  guarantee for every component. Log/data-flow assertions need independent
  review, not a favorable interpretation of a provider flag.
- Ingress and launcher share the guest dstack key socket. The reviewed GetKey
  method derives private material from the application key and requested path
  without distinguishing those callers. Review the application/socket-access
  boundary, not a claim that only the gateway process can derive keys.
- Ingress derives per-domain TLS keys and has persistent certificate/key
  storage. Certificate renewal is not necessarily private-key rotation.
  Gateway public-custody responses do not disclose private scalars; that scoped
  source finding is not proof of no export path anywhere in the boundary.
- Reviewed KMS code supports application/epoch authorization, root history and
  authorized historical key release. Other authorized compositions can matter
  to stable application-derived keys. A public Base root match does not approve
  that deployed recipient/release boundary.

The Base reference is https://cloud.phala.com/reference-values/kms/base.
Its displayed machine state does not authenticate Intel signatures, and the
review did not independently establish contract state at a selected finalized
block. Local `allowed_kms_roots=[]` means no KMS-root-authenticated path claim
is used for admission; it does **not** waive review of key sharing, authorization
or the release policy.

## Concrete external approval dossier

Request one versioned **GLM release, plaintext-boundary and custody dossier**,
anchored to the exact compose, source/image identities and Base application:

1. Establish the remaining four image source/build correspondences and the
   boot-build/rootfs input boundary, with independently reviewable release
   evidence rather than self-published labels.
2. Identify and justify all plaintext/logging/control-plane recipients and the
   log-export policy. Include ingress, gateway, proxy, collector and Alloy.
   Obtain independent approval for the actual scoped assertions.
3. At one identified finalized Base block, identify deployed authorization
   implementation/state, application/root epochs and every composition still
   authorized to receive the same application-derived keys, including historical
   access. Cover shared socket access, stable-key reuse, TLS storage and actual
   revocation/authorization controls.
4. Define the finite approved onward-worker selection mechanism and worker
   boundary, including authenticated configuration updates and who can change
   selection. Approve source/configuration and declared recipients; do not claim
   that this establishes observed per-request routing.
5. Produce a substantive independent approval artifact for that bounded release,
   plaintext and custody review, linked by the versioned local policy. An empty
   review or a new hash cannot replace the missing findings.

For the limited profile this is **not** a demand for one-hour remote private-key
lifetime. `maximum_observed_key_use_seconds` limits each local authorization,
not remote issuance, age, rotation or forward secrecy. The provider must
describe stable reuse and the real sharing/revocation boundary honestly;
independent approval of those facts remains mandatory. A short-lived quote,
session, keyset document or renewed certificate cannot establish remote key
rotation. Strict remote-validity requirements remain separate and unresolved
requirements cannot pass.

This dossier does not request the CPU–GPU attachment or cryptographic complete
serving-route proof already permitted unknown by the limited profile. It also
does not close independent CPU authentication, complete GPU revocation/security
state, actual raw-report bridge qualification or live model/tool compliance.
Continue independently implementable service/client/package work, but do not
declare this route ready-for-use before substantive approval and all other
required checks have evidence.
