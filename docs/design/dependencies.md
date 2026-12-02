# Candidate dependency manifest

This is the researched Phase 1 selection for the proposed Rust runtime, not an
installed or qualified dependency graph. Workspace edition is **2021** and
`rust-version = "1.88"` in `Cargo.toml`. No build/install was performed for this
review. No claim that “all dependencies are pinned” is justified until the
workspace has a reviewed `Cargo.lock`, Nix lock and helper dependency closure.

Use established, **unmodified** cryptographic and attestation implementations.
No local cryptographic/X.509/SPDM fork, patch or “temporary permissive verifier”
is selected. Glue code may apply stricter application policy, bound inputs and
translate typed claims; it must not reimplement the verification primitive.

## Source identities and selection rules

Each Rust row below is an exact crates.io release inspected through
`https://crates.io/api/v1/crates/NAME/VERSION`. The immutable source reference is
the corresponding `https://static.crates.io/crates/NAME/NAME-VERSION.crate`
**plus its full SHA-256 in the checksum table**. Versions are candidates for
exact `=VERSION` requirements, not semver ranges or proof of current advisory
clearance. Repository URLs in metadata identify upstream ownership, not a
replacement for the archive checksum.

`D` means defaults enabled; `off` means `default-features = false`. MSRV is the
registry's declared `rust_version`, not independently demonstrated compilation.
`?` means not declared/verified, not “compatible.” Dual `MIT/A2` means
`MIT OR Apache-2.0` (order in metadata varies).

### Primary Rust runtime and test selection

| Package/version | Role and selected feature surface | License | Declared MSRV |
| --- | --- | --- | --- |
| tokio 1.48.0 | Async runtime; off: `macros,rt-multi-thread,net,signal,sync,time,io-util`; tests add `test-util` | MIT | 1.71 |
| axum 0.8.7 | Loopback HTTP, JSON and buffered SSE; off: `http1,json,tokio`; no multipart/ws/form/query forwarding | MIT | 1.78 |
| tower 0.5.2 | Request limits, timeout, load shedding; off: `limit,timeout,load-shed,util`; no retry middleware | MIT | 1.64 |
| reqwest 0.12.24 | Explicit-origin evidence/inference HTTP; off: `rustls-tls-manual-roots,json,stream`; distinct clients; disable redirects/proxies/cookies | MIT/A2 | 1.64 |
| rustls 0.23.35 | TLS configuration/trust; off: `ring,std,tls12`; no dangerous certificate verifier or TLS key logging | Apache-2.0 OR ISC OR MIT | 1.71 |
| serde 1.0.228 | Typed closed configuration/wire records; D + `derive` | MIT/A2 | 1.56 |
| serde_json 1.0.149 | JSON; D; no `unbounded_depth`; duplicate detection and application bounds remain necessary | MIT/A2 | 1.68 |
| jsonschema 0.33.0 | Bounded supported tool-schema validation; off, **no** `resolve-http`, `resolve-file`, `resolve-async`; deny external refs with explicit retriever policy | MIT | 1.71.1 |
| k256 0.13.4 | Legacy secp256k1 point validation/ECDH; off: `std,arithmetic,ecdh`; do not enable Schnorr or use signing as protocol authentication | MIT/A2 | 1.65 |
| aes-gcm 0.10.3 | AES-256-GCM envelopes; off: `aes,alloc`; caller supplies fresh 12-byte nonce from OS RNG | MIT/A2 | 1.56 |
| hkdf 0.12.4 | HKDF-SHA256 legacy key derivation; off; fixed protocol info | MIT/A2 | ? |
| sha2 0.10.9 | SHA-256/384, HKDF and policy/evidence fingerprints; D | MIT/A2 | ? |
| sha3 0.10.8 | **Keccak256** Ethereum-address derivation, not SHA3-256; D | MIT/A2 | ? |
| rand_core 0.6.4 | `OsRng` for challenges, reply/message keys and nonces; D + `getrandom`; propagate OS RNG failure | MIT/A2 | ? |
| zeroize 1.8.2 | Secret/key buffer clearing; D + `derive`; no guarantee of removing all copies | MIT/A2 | 1.60 |
| secrecy 0.10.3 | Explicit credential/private-key exposure; D; no blanket secret `Debug`/serialization | MIT/A2 | 1.60 |
| base64 0.22.1 | Bounded quote/evidence decoding; D | MIT/A2 | 1.48 |
| hex 0.4.3 | Strict bounded legacy/evidence hex; D | MIT/A2 | ? |
| url 2.5.7 | Parse/normalize configured origins; D; not by itself an SSRF filter | MIT/A2 | 1.63 |
| thiserror 2.0.17 | Typed errors mapped to fixed sanitized codes; D | MIT/A2 | 1.61 |
| tracing 0.1.41 | Content-free fixed events/counters; off: `std`; no automatic request/response/secret instrumentation | MIT | 1.63 |
| tracing-subscriber 0.3.20 | Fixed allowlisted event formatting; off: `fmt,std`; no caller-controlled filter or body trace | MIT | 1.65 |
| futures-util 0.3.31 | Bounded stream handling/cancellation; off: `std,async-await` | MIT/A2 | 1.56 |
| dcap-qvl 0.7.1 | Independent Intel quote/collateral verification; off: `std,ring,default-x509`; **no** `report` network client or `danger-allow-tcb-override` | MIT | ? |
| proptest 1.9.0 (dev) | Property tests for frames, policy, parsers/bindings; off: `std`; generated fixtures synthetic only | MIT/A2 | 1.82 |

This is the complete proposed direct Rust set for the first runtime design.
Use `std` for small CLI argument handling, files, time and bounded in-memory
collections; use axum-based test endpoints plus `std` assertions for offline
integration tests. SSE framing is bounded protocol glue over stream bytes, not
a custom cryptographic primitive. No OpenAI SDK, OpenCode plugin, database,
OpenSSL Rust wrapper, native tool executor, telemetry exporter or v2.1 crypto
stack is required by this selection.

The application must disable external schema retrieval explicitly, not assume
feature removal alone forbids every retrieval path. Reject unsupported schema
keywords/regex complexity according to the tool contract. Serde's normal map
parsing is not a duplicate-key rejection guarantee; security-facing deserializers
must enforce the stricter contract.

### Immutable primary archive checksums

```text
tokio 1.48.0 ff360e02eab121e0bc37a2d3b4d4dc622e6eda3a8e5253d5435ecf5bd4c68408
axum 0.8.7 5b098575ebe77cb6d14fc7f32749631a6e44edbef6b796f89b020e99ba20d425
tower 0.5.2 d039ad9159c98b70ecfd540b2573b97f7f52c3e8d9f8ad57a24b916a536975f9
reqwest 0.12.24 9d0946410b9f7b082a427e4ef5c8ff541a88b357bc6c637c40db3a68ac70a36f
rustls 0.23.35 533f54bc6a7d4f647e46ad909549eda97bf5afc1585190ef692b4286b198bd8f
serde 1.0.228 9a8e94ea7f378bd32cbbd37198a4a91436180c5bb472411e48b5ec2e2124ae9e
serde_json 1.0.149 83fc039473c5595ace860d8c4fafa220ff474b3fc6bfdb4293327f1a37e94d86
jsonschema 0.33.0 d46662859bc5f60a145b75f4632fbadc84e829e45df6c5de74cfc8e05acb96b5
k256 0.13.4 f6e3919bbaa2945715f0bb6d3934a173d1e9a59ac23767fbaaef277265a7411b
aes-gcm 0.10.3 831010a0f742e1209b3bcea8fab6a8e149051ba6099432c8cb2cc117dec3ead1
hkdf 0.12.4 7b5f8eb2ad728638ea2c7d47a21db23b7b58a72ed6a38256b8a1849f15fbbdf7
sha2 0.10.9 a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283
sha3 0.10.8 75872d278a8f37ef87fa0ddbda7802605cb18344497949862c0d4dcb291eba60
rand_core 0.6.4 ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c
zeroize 1.8.2 b97154e67e32c85465826e8bcc1c59429aaaf107c1e4a9e53c8d8ccd5eff88d0
secrecy 0.10.3 e891af845473308773346dc847b2c23ee78fe442e0472ac50e22a18a93d3ae5a
base64 0.22.1 72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6
hex 0.4.3 7f24254aa9a54b5c858eaee2f5bccdb46aaf0e486a595ed5fd8f86ba55232a70
url 2.5.7 08bc136a29a3d1758e07a9cca267be308aeebf5cfd5a10f3f67ab2097683ef5b
thiserror 2.0.17 f63587ca0f12b72a0600bcba1d40081f830876000bb46dd2337a3051618f4fc8
tracing 0.1.41 784e0ac535deb450455cbfa28a6f0df145ea1bb7ae51b821cf5e7927fdcfbdd0
tracing-subscriber 0.3.20 2054a14f5307d601f88daf0553e1cbf472acc4f2c51afab632431cdcd72124d5
futures-util 0.3.31 9fa08315bb612088cc391249efdc3bc77536f16c91f6cf495e6fbe85b20a4a81
dcap-qvl 0.7.1 c5f6e38c49510fd608390d02882bb1872d309c31325a120de1eed6c7160ba7e2
proptest 1.9.0 bee689443a2bd0a16ab0348b52ee43e3b2d1b1f931c8aa5c9f8de4c86fbe8c40
```

## Intel verifier review and compatibility gate

Selected Rust candidate: `dcap-qvl = "=0.7.1"` from
[Phala-Network/dcap-qvl](https://github.com/Phala-Network/dcap-qvl).
Inspected versioned sources:

- [Cargo.toml](https://docs.rs/crate/dcap-qvl/0.7.1/source/Cargo.toml)
- [src/verify.rs](https://docs.rs/crate/dcap-qvl/0.7.1/source/src/verify.rs)
- [src/config.rs](https://docs.rs/crate/dcap-qvl/0.7.1/source/src/config.rs)

The verification source separates cryptographic claims from policy validation,
parses root/PCK CRLs, checks root revocation, verifies TCB/QE/PCK chains and
quote signatures, and appraises platform/QE TCB. This is source inspection,
**not** an independent audit guarantee or executed regression result. Use only
in-tree established backends and a reviewed Intel root; no custom certificate/
signature backend. Application policy still checks debug/status, exact legacy
binding, scope and conservative validity boundaries. The source's `>` checks on
some next-update values do not authorize equality at expiry under Teeport's
stricter `[not_before, not_after)` policy.

Disable the `report` feature so evidence/collateral transport uses the relay's
constrained HTTP acquisition layer; do not invoke a library's uncontrolled
default PCCS/URL fetching as an SSRF escape hatch. No `danger-allow-tcb-override`.
The required production tests include invalid-signature CRLs, wrong-issuer CRLs,
revoked roots/intermediates/PCKs, expiry/coverage failures and the historical
invalid-CRL regressions associated with `@phala/dcap-qvl 0.3.9`.
The referenced spike did **not** replay those regressions.

Rust `dcap-qvl 0.7.1` is not npm `@phala/dcap-qvl 0.7.3`. The spike's successful
native quote verification does not qualify this Rust crate. The upstream gateway
source pin uses Rust `dcap-qvl 0.3.12`; that is a reviewed comparison reference,
not this manifest's selected production candidate. Its archive checksum is
`67e7842b81018f3b991dc65ec0a95ff347332de58478c4ac43459095af00cc89`.
No Rust `dcap-qvl 0.7.3` was found at the exact crates.io endpoint inspected.

### Rust 1.88 assessment

No selected direct crate with a declared MSRV exceeds 1.88. Several do not
declare one; the complete resolved graph has not been tested. Do not silently
raise `rust-version`, rewrite dependencies or infer compatibility from edition.
Dependency edition 2024 is not automatically incompatible with an edition 2021
workspace; its required compiler version is what matters.

The inspected 0.7.1 manifest has higher/newer transitive minimums than the older
gateway manifest: `dcap-qvl-webpki = "=0.103.15"`, `der 0.8.1`, `x509-cert 0.3.0`,
`serde_json 1.0.149`, and, if enabled, `p256 0.14`, `sha2 0.11`,
`reqwest 0.13.2` and `tokio 1.52.1`. Selecting ring without rustcrypto/report
avoids those optional p256/sha2/network feature paths, not the rest of the graph.
`der 0.8.1`, `x509-cert 0.3.0` and `p256 0.14.0` metadata each declare MSRV 1.85.
Their exact researched archives are:

```text
der 0.8.1 a69dedd701da44b0536442edf09c81a64b0ab97a7a4a5e3d1971f00027cbc63d
x509-cert 0.3.0 105ef4642d9cb137ef83d623d0e4bf08b8adf69e9918ca904a174adb6d3d038b
p256 0.14.0 d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a
```

These are transitive review observations, not a completed lockfile or permission
to pin an inconsistent graph. `serde_json 1.0.145` was also inspected but is not
selected: 0.7.1 needs at least 1.0.149. Cargo resolution, feature-unification and
Rust 1.88 clean-build verification remain implementation gates. Report any
incompatibility to the design owner; selecting an older unsafe verifier is not
an acceptable automatic resolution.

Measured workload/event-log verification is a separate unresolved selection.
The Rust QVL does not by itself establish dstack OS/compose/KMS/GPU event meaning.
Enroll a pinned established dstack verification implementation or trusted helper
and qualify its replay/measurement semantics before admitting a profile that
depends on them. Do not write an ad hoc event-log verifier merely to fill this gap.

## NVIDIA: selected direction, contingent integration

Prefer the official **NVAT C++ SDK** with its official Rust bindings behind an
isolated verifier helper. A same-process official binding remains an alternative
after FFI/resource review. There is no selected homemade Rust SPDM verifier or
unsigned JWT decoder.

Exact inspected official source:
[`NVIDIA/attestation-sdk@14ac893d93b2a9e233bbade7971d51750ffeadd8`](https://github.com/NVIDIA/attestation-sdk/tree/14ac893d93b2a9e233bbade7971d51750ffeadd8).
This is an immutable candidate source revision, **not** proof its package builds,
passes tests or supports the Venice payload format. Inspected files:

- `README.md`: C++ SDK, CLI `nvattest`, C API, Rust bindings; CoRIM workflow
  explicitly experimental.
- `nv-attestation-sdk-cpp/CMakeLists.txt`: project version **2.1.0**, C++14,
  CMake ≥3.11, native/FetchContent dependencies and regeneration options.
- `nv-attestation-sdk-rust/Cargo.toml`: version **2.1.0**, edition 2021,
  Apache-2.0, no workspace MSRV declared.
- `nv-attestation-sdk-rust/nv-attestation-sdk/Cargo.toml`: official safe bindings,
  `nv-attestation-sdk-sys 2.1.0`, default features empty; optional logging off.
- `nv-attestation-sdk-rust/nv-attestation-sdk-sys/Cargo.toml`: links `nvat`;
  build dependency `bindgen 0.72.1`, no declared MSRV.
- GitHub commit response: includes verified-certificate-path OCSP coverage fixes.
  A commit's hosted verification badge is not Teeport security qualification.

### Native closure inventory, not yet fully locked

The inspected CMake file specifies these candidate upstream dependencies:

| Dependency | Source version/reference in official build | Remaining action |
| --- | --- | --- |
| Corrosion | `corrosion-rs/corrosion`, `v0.6.1` | Resolve tag to commit/hash, review license/MSRV |
| regorus / regorus-ffi | `microsoft/regorus`, `regorus-v0.4.0`, `regorus/semver` | Pin complete Rust closure; assess 1.88 |
| jwt-cpp | `Thalhammer/jwt-cpp`, `v0.7.1` | Resolve immutable archive, review license |
| JSON | `nlohmann/json`, `v3.12.0` | Resolve immutable archive, review license |
| zcbor | `NordicSemiconductor/zcbor`, `bd28ef9fc2abe154cb420c232910a1a9f8258114` | Pin archive hash/license; preserve ABI/canonical flags |
| fmt | `fmtlib/fmt`, `10.2.1` | Resolve immutable archive, review license |
| spdlog | `gabime/spdlog`, `v1.14.1` | Resolve immutable archive, review license |
| OpenSSL | 3.6.4, SHA-256 `9bffaa1ad1e07b354c21bd3324ec02fa15579f45a7d0494b3e74bc449b7333ef` | Qualify supplied source/config and license |
| libxml2 | 2.15.4, SHA-256 `98087fd181d9070724f3fbc65c7377db03038eb92bd882374daff44940138821` | Qualify supplied source/config and license |
| xmlsec | 1.2.39, SHA-256 `15f2f55ea5968e578fcd24b3b427e553876c86c147dc7f03923e98fc2768a1fa` | Qualify supplied source/config and license |
| curl | 8.22.0, SHA-256 `d54dd598bf05927a726deb38df31c6a255ba83ff1de57c5d1464dac3ed8f44a1` | Qualify supplied source/config and license |
| ZLIB, compiler/CMake, bindgen/libclang | System/build requirements; not fixed by the inspected CMake | Pin in Nix closure and review platform support |

The source URLs and hashes for native tarballs are in the exact CMake file.
The table reports official source declarations, not independently downloaded/
verified archives. Upstream tags are **not** immutable pins. No native license/
MSRV claim is made where only a build reference was inspected. The official
repository is Apache-2.0 except otherwise noted; each bundled dependency needs
its own license inventory. Source-level packaging may prefetch dependencies and
set upstream-supported source/system-dependency options without patching SDK
verification logic. Build-time network fetching, floating tags or an unreviewed
system library fallback are not acceptable production pins.

Packaging feasibility on NixOS `x86_64-linux`, remote evidence-only operation
without local GPU/NVML privileges, supported Venice payload encoding, required
claim mapping, network containment, signed result authentication and full
closure/MSRV assessment are **unresolved gates**. Do not claim a Rust-only
deployment or successful native build. The local relay must not gain GPU/device
privileges simply because a verifier library also supports evidence collection.

### Helper/service trust contract

The helper is part of Teeport's trusted verifier boundary, not an independent
oracle whose `true` result can be trusted over arbitrary HTTP. Pin exact SDK
source, transitive native/Rust closure, helper executable digest, claim schema,
trust roots, algorithms and verifier policy. Use owner-restricted inherited
IPC/Unix socket, finite resources and no public listener; fixed executable path,
no shell invocation or evidence-controlled arguments. Strip environment secrets
and proxies. Bind output to challenge, evidence digest, device identities,
request ID, format/profile, helper fingerprint and appraisal/expiry time.
Treat crashes, timeouts, skipped claims and malformed output as failure.

If using NRAS, trust NVIDIA's authenticated signed **inner** appraisal only after
signature, issuer/key/chain, permitted algorithm, claim schema, nonce/device,
time and applicable audience validation. Pin the approved service/JWKS origins
and trust policy; rotating online leaf keys require authenticated chain/key
updates bounded by that policy. No caller Venice key reaches it. A remote custom
helper additionally needs authenticated transport or signed results under
administrator-approved verifier keys. A provider-created JWT or SDK outer
wrapper is not sufficient. Required controls are detailed in
[attestation-policy.md](attestation-policy.md#nvidia-verification-and-relationship-appraisal).

The official SDK is not assumed to enforce every Teeport admission property by
default. Its actual signed claim mapping, revocation coverage and return statuses
must be exercised with negative fixtures before enrollment. Missing or unsupported
required claims block admission, not motivate a handwritten JWT parser.

### Inspected but not selected Python SDK

[`NVIDIA/nvtrust@78e7aa5fd4a3c7453ef09f2e7c1a24f3be7fc40d`](https://github.com/NVIDIA/nvtrust/tree/78e7aa5fd4a3c7453ef09f2e7c1a24f3be7fc40d):
`guest_tools/attestation_sdk/README.md`, `pyproject.toml`, and
`src/nv_attestation_sdk/attestation.py` were inspected.
The manifest specifies **nv-attestation-sdk 2.7.3**, Python ≥3.9,
`nv-local-gpu-verifier 2.7.3`, PyJWT 2.7.0, cryptography 43.0.1,
ecdsa 0.18.0, signxml 3.2.0, xmlschema 2.2.3, pyOpenSSL 24.2.1,
requests ~2.32.3 and urllib3 2.6.3, among other build/test dependencies.
These are reference declarations, not a selected/locked Python closure.

The source warns support ended September 15, 2026 and directs migration to NVAT.
It creates an outer JWT using HS256 with literal `"notasecret"`; that wrapper
must never confer NVIDIA result authenticity. It separately dispatches remote
inner-token validation, which has not been qualified here. Reject selecting this
deprecated package merely because its Python API is convenient. No generalized
claim that every NVIDIA token is unsigned follows from the outer-wrapper finding.

## Contingent Rust dependencies

Not part of the primary set unless the stated integration decision is made:

| Package/version | Role / features | License / declared MSRV | Immutable archive SHA-256 |
| --- | --- | --- | --- |
| ed25519-dalek 2.2.0 | Signed remote policy/helper envelopes if added; D, use strict verification; no `legacy_compatibility` or `hazmat` | BSD-3-Clause / 1.81 | `70e796c081cee67dc755e1a36a0a172b897fab85fc3f6bc48307991f64e4eca9` |
| wiremock 0.6.5 (dev) | Convenient bounded HTTP mocks if axum fixtures become insufficient; D | MIT/Apache-2.0 / undeclared | `08db1edfb05d9b3c1542e521aea074442088292f00b5f28e435c714a98f85031` |

Wiremock's package edition is 2024; no Rust 1.88 qualification was run. The
minimum local policy provenance uses trusted launcher-pinned exact-byte digests,
so a general JWS/JWT Rust crate is not needed for that design. NVIDIA token
authentication belongs in the established official verifier, not a contingent
unsigned payload parser.

## Reference source inventory and evidence limits

The provider checkout is
`/tmp/opencode/venice-v21-feasibility/upstream` at
[`65ee9f24bda3f9ea2b525f3d5081cc780e848d6f`](https://github.com/Dstack-TEE/private-ai-gateway/tree/65ee9f24bda3f9ea2b525f3d5081cc780e848d6f).
Inspected `Cargo.toml`, `src/aggregator/service/e2ee.rs`,
`docs/providers/phala-direct/verification.md`; scoped searches also located
binding and attestation code in `src/dstack.rs`, `src/dstack/attestation.rs`,
`src/aci/keys.rs`, `src/http/app/handlers.rs` and aggregator claims/session code.
Located search hits alone are not a full review of those modules.

Inspected spike `REPORT.md`, `README.md`, `verify.mjs` and
`package-lock.json` are negative v2.1 transport/reference evidence, not the legacy
MVP admission policy. Its npm `@phala/dcap-qvl 0.7.3` tarball is
`https://registry.npmjs.org/@phala/dcap-qvl/-/dcap-qvl-0.7.3.tgz`,
lock integrity
`sha512-dRZh7Diihcwv0xlFbJOg13FZR1IyY/djh64TURBBFiF4wgVqV71dv95Sj3/N65M7HQDdZvTRwxKLPz8lvW3bUg==`.
It is not selected for the Rust daemon. The spike reports successful native
CPU/canonical-keyset verification, legacy Venice address/nonce format, unvalidated
GPU/full serving chain and historical CRL tests not rerun. Public native
`api.redpill.ai` is a TEE-only service; native evidence alone does not establish
Venice E2EE transport or routing. No live model ID is enrolled by this manifest.

The [Venice guide](https://docs.venice.ai/guides/features/tee-e2ee-models)
was inspected for legacy primitives/wire behavior. Live docs URLs are mutable
specification references, not immutable dependencies; qualification should retain
a content-digested copy of the exact protocol reference alongside test vectors.

## Implementation handoff checklist

1. Resolve exact direct requirements with Rust 1.88, retain/check in Cargo.lock
   and review every transitive source/checksum, feature, build script and license.
   Pin Nix inputs and native/helper artifacts. Do not silently upgrade compiler.
2. Run advisory/license review for the **resolved graph** and actual feature set;
   metadata non-yanked status is not security clearance. Document mitigations or
   choose reviewed newer exact versions through an explicit dependency decision.
3. Qualify Intel quote/collateral/CRL/TCB/debug/binding negative tests on the actual
   selected runtime dependency, not the npm spike. Validate effective features;
   dangerous override/custom backend paths must be absent.
4. Settle established measured-boot verification and supported NVIDIA packaging,
   remote signed-claims authentication, required binding scope and NixOS closure.
   No helper/service result may bypass independent policy appraisal.
5. Run independent crypto vectors and parser/schema/SSRF/cross-credential tests;
   document no-credential offline results. Only separately authorized bounded
   synthetic live validation may establish a production route.
