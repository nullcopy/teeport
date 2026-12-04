# Candidate dependency manifest

This manifest specifies candidate dependencies for the Rust runtime, not a
qualified dependency graph. Workspace edition is **2021** and
`rust-version = "1.88"` in `Cargo.toml`. Declared compatibility is distinct
from a verified build. Complete pinning requires a reviewed `Cargo.lock`,
Nix lock and helper dependency closure.

Use established, **unmodified** cryptographic and attestation implementations.
No local cryptographic/X.509/SPDM fork, patch or “temporary permissive verifier”
is selected. Glue code may apply stricter application policy, bound inputs and
translate typed claims; it must not reimplement the verification primitive.

Third-party license identifiers describe the upstream packages and retain their
original meaning. They do not replace Teeport's AGPL-3.0-or-later licensing.
Distribution must retain required notices and satisfy the licenses of the
complete linked and packaged closure.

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
| tokio 1.53.3 | Async runtime; off: `macros,rt-multi-thread,net,signal,sync,time,io-util`; tests add `test-util` | MIT | 1.71 |
| axum 0.8.7 | Loopback HTTP, JSON and buffered SSE; off: `http1,json,tokio`; no multipart/ws/form/query forwarding | MIT | 1.78 |
| tower 0.5.2 | Request limits, timeout, load shedding; off: `limit,timeout,load-shed,util`; no retry middleware | MIT | 1.64 |
| reqwest 0.12.24 | Explicit-origin evidence/inference HTTP; off: `rustls-tls-manual-roots,json,stream`; distinct clients; disable redirects/proxies/cookies | MIT/A2 | 1.64 |
| rustls 0.23.46 | TLS configuration/trust; off: `ring,std,tls12`; no dangerous certificate verifier or TLS key logging | Apache-2.0 OR ISC OR MIT | 1.71 |
| serde 1.0.228 | Typed closed configuration/wire records; D + `derive` | MIT/A2 | 1.56 |
| serde_json 1.0.149 | JSON; D + `float_roundtrip,arbitrary_precision,raw_value`; preserve original numeric tokens for schema validation and enforce literal types at raw-number boundaries; no `unbounded_depth`; duplicate detection remains necessary | MIT/A2 | 1.68 |
| toml 0.9.8 | Strict typed TOML configuration; off: `std,serde,parse`; no `unbounded`, display, environment merge or includes | MIT/A2 | 1.76 |
| serde_json_canonicalizer 0.3.2 | RFC 8785 JCS transcript serialization; no feature switches; bounded validated I-JSON input only, not a replacement for exact-decimal validation | MIT | ? |
| libc 0.2.191 | Raw Linux `SYS_adjtimex` with `modes=0` through `libc::syscall`, plus elapsed-clock queries; D; no setters or capabilities | MIT/A2 | 1.65 |
| jsonschema 0.64.0 | Selected unmodified schema engine; off + `arbitrary-precision`; no resolver/TLS/macros features; bounded supported subset and qualification conditions below | MIT | 1.85 |
| k256 0.14.0 | Legacy secp256k1 point validation/ECDH; off: `std,arithmetic,ecdh`; do not enable Schnorr or use signing as protocol authentication | MIT/A2 | 1.85 |
| aes-gcm 0.10.3 | AES-256-GCM envelopes; off: `aes,alloc,zeroize`; caller supplies fresh 12-byte nonce from OS RNG | MIT/A2 | 1.56 |
| hkdf 0.12.4 | HKDF-SHA256 legacy key derivation; off; fixed protocol info | MIT/A2 | ? |
| sha2 0.10.9 | SHA-256/384, HKDF and policy/evidence fingerprints; D | MIT/A2 | ? |
| sha3 0.10.8 | **Keccak256** Ethereum-address derivation, not SHA3-256; D | MIT/A2 | ? |
| rand_core 0.6.4 | `OsRng` for challenges, reply/message keys and nonces; D + `getrandom`; propagate OS RNG failure | MIT/A2 | ? |
| zeroize 1.8.2 | Secret/key buffer clearing; D + `derive`; no guarantee of removing all copies | MIT/A2 | 1.60 |
| secrecy 0.10.3 | Explicit credential/private-key exposure; D; no blanket secret `Debug`/serialization | MIT/A2 | 1.60 |
| base64 0.22.1 | Bounded quote/evidence decoding; D | MIT/A2 | 1.48 |
| hex 0.4.3 | Strict bounded legacy/evidence hex; D | MIT/A2 | ? |
| url 2.5.9 | Parse/normalize configured origins; D; not by itself an SSRF filter | MIT/A2 | 1.63 |
| thiserror 2.0.17 | Typed errors mapped to fixed sanitized codes; D | MIT/A2 | 1.61 |
| tracing 0.1.41 | Content-free fixed events/counters; off: `std`; no automatic request/response/secret instrumentation | MIT | 1.63 |
| tracing-subscriber 0.3.20 | Fixed allowlisted event formatting; off: `fmt,std`; no caller-controlled filter or body trace | MIT | 1.65 |
| futures-util 0.3.31 | Bounded stream handling/cancellation; off: `std,async-await` | MIT/A2 | 1.56 |
| dcap-qvl 0.7.1 | Independent Intel quote/collateral verification; off: `std,ring,default-x509`; **no** `report` network client or `danger-allow-tcb-override` | MIT | ? |
| jsonwebtoken 10.3.0 | Selected unmodified signed-NRAS verification; off + `use_pem,aws_lc_rs`; application restricts ES384, exact issuer and trusted interval checks | MIT | 1.85.0 |
| simple_asn1 0.6.4 | Locked transitive dependency of `jsonwebtoken`'s PEM support, not a new Teeport signature implementation; no crate feature switches | ISC | ? |
| proptest 1.9.0 (dev) | Property tests for frames, policy, parsers/bindings; off: `std`; generated fixtures synthetic only | MIT/A2 | 1.82 |

This table covers proposed direct runtime/test roles, including configuration,
JCS and kernel clock input. It is **not** a complete qualified implementation
selection: schema work bounds and measured-boot integration have the
specific qualification gates below. Use `std` for small CLI argument handling,
files and bounded in-memory collections; use axum-based test endpoints plus `std` assertions for offline
integration tests. SSE framing is bounded protocol glue over stream bytes, not
a custom cryptographic primitive. No OpenAI SDK, OpenCode plugin, database,
OpenSSL Rust wrapper, native tool executor, telemetry exporter or v2.1 crypto
stack is required by this selection.

The application must disable external schema retrieval explicitly, not assume
feature removal alone forbids every retrieval path. Reject unsupported schema
keywords/regex complexity according to the tool contract. Serde's normal map
parsing is not a duplicate-key rejection guarantee; security-facing deserializers
must enforce the stricter contract.

### TOML configuration and Linux clock input

Select `toml = "=0.9.8"` unmodified. The inspected
[manifest](https://docs.rs/crate/toml/0.9.8/source/Cargo.toml) and
[deserializer](https://docs.rs/crate/toml/0.9.8/source/src/de/mod.rs)
provide `toml::from_str::<Config>` / `from_slice::<Config>` with serde support.
All configuration records use typed fields and `deny_unknown_fields`; apply
semantic limit/path/origin validation after parsing. Bound file bytes and nesting
before accepting a configuration; preserve parser recursion bounds and do not
enable `unbounded`. Reject duplicate/redefined keys/tables, unknown nested keys,
wrong types, invalid UTF-8, NaN/infinity where numeric configuration is allowed,
overflow and values outside the documented range. TOML parsing is not environment
variable expansion, file inclusion or a permissive map-to-typed-value coercion.
Sanitize parse errors rather than printing source excerpts.

The manifest requires `serde_core >=1.0.225`, `serde_spanned >=1.0.3`,
`toml_datetime >=0.7.3`, `toml_parser >=1.0.4` and `winnow >=0.7.13` on the
selected feature path. These are inspected constraints, not a resolved graph.
DEPS-LOCK must freeze compatible exact transitives with Rust 1.88; do not enable
optional newer dependencies through an unrelated convenience feature.

Select `libc = "=0.2.191"` for the `x86_64-linux` clock-health wrapper.
Invoke the raw Linux `SYS_adjtimex` through
[`libc::syscall`](https://docs.rs/libc/0.2.191/libc/fn.syscall.html), passing a
pointer to an initialized `libc::timex` with `modes=0`. Check the `c_long` return
for `-1`/errno and reject `TIME_ERROR`, `STA_UNSYNC` and `STA_CLOCKERR`.
This is OS-interface glue, not new cryptography. Do not call the
`libc::adjtimex` function: glibc's
[`adjtimex` implementation](https://github.com/bminor/glibc/blob/glibc-2.40/sysdeps/unix/sysv/linux/adjtimex.c)
routes through `clock_adjtime`, which the service sandbox denies.
It supplies kernel `maxerror` plus local sampling age to the policy's
conservative uncertainty calculation. Handle the documented units and
overflow explicitly; query errors or stale samples mean untrusted time.
`clock_gettime`/`CLOCK_MONOTONIC` and `CLOCK_BOOTTIME` from the same crate supply
the suspend/divergence inputs; `SystemTime::now()` alone is not health evidence.

No external clock command/helper or `CAP_SYS_TIME` is selected. Deployment must
allow the actual read-query syscall used on qualified `x86_64-linux` libc while
denying setters and RTC devices. The broad systemd `ProtectClock`/`@clock`
shortcut cannot simply block the query and still meet the contract. Test the
effective seccomp/kernel/libc path with empty capabilities; any required
query being blocked is a fail-closed deployment failure, not permission to
fall back to unchecked wall time.

### RFC 8785 JCS selection and independent vectors

Select `serde_json_canonicalizer = "=0.3.2"` using its public `to_vec` or
`to_writer` on the codec's validated transcript. Inspected immutable release
sources: [manifest](https://docs.rs/crate/serde_json_canonicalizer/0.3.2/source/Cargo.toml),
[src/jcs.rs](https://docs.rs/crate/serde_json_canonicalizer/0.3.2/source/src/jcs.rs),
[src/util.rs](https://docs.rs/crate/serde_json_canonicalizer/0.3.2/source/src/util.rs).
The implementation sorts **decoded UTF-16 code units**, formats all numeric
types as IEEE-754 doubles through `ryu-js`, uses ECMAScript escapes and rejects
non-finite float serialization. It buffers object properties internally;
bounded output writers alone do not bound intermediate allocations. Bound the
input AST's bytes, depth, members and string lengths before serialization.

Its `pipe` utility parses with ordinary `serde_json::from_str`: it is not an
I-JSON duplicate-member detector and must not be the security input boundary.
The serializer stores properties in a set keyed by the decoded name; duplicate
serialization keys can collapse instead of erroring. Pass only closed typed
records and already duplicate-checked maps, never arbitrary custom serializers
or raw fragments. No Unicode normalization is allowed. Generic `serde_json`
sorting/`preserve_order` does not implement JCS and is not a substitute.

The inspected JCS manifest enables serde_json's `float_roundtrip` and depends on
`ryu-js >=1.0.1`. Select exact transitive candidate **ryu-js 1.0.2** in the
reviewed lock: Apache-2.0 OR BSL-1.0, declared MSRV 1.64, checksum below.
JCS 0.3.2 declares no MSRV; its complete Rust 1.88 build remains DEPS-LOCK.
`serde_jcs 0.1.0` was metadata-inspected but is not selected (undeclared MSRV,
MIT OR Apache-2.0); there is no need to add a second canonicalizer to production.

JCS is **not** arbitrary-precision decimal serialization. Preserve original
numeric tokens for exact-decimal tool validation; never infer their original
mathematical value from an already rounded `f64`. Before putting schemas or
arguments into numeric positions in a JCS AST, establish that canonical output
does not change any value relevant to the codec's exact-decimal contract.
For example, `9007199254740993` can round to `9007199254740992`, and
`0.100000000000000005` can serialize as `0.1`. The
[codec's numeric domain](conversation-codec.md#deterministic-representation)
rejects both: its bounded decimal-tuple comparison requires mathematical
equality between the original token and JCS spelling. This keeps the existing
numeric positions in the transcript without silently changing constraints or
arguments. The actual canonicalizer/token-preservation path must pass DEPS-JCS.

Independent acceptance fixtures come from the published
[RFC 8785](https://www.rfc-editor.org/rfc/rfc8785.txt), not outputs generated by
this serializer or generic serde_json sorting:

| Vector | Frozen expected result / check |
| --- | --- |
| JCS-01, RFC §3.2.2/3.2.4 | Import the RFC's complete sample input and expected hexadecimal UTF-8 output verbatim, including `333333333.3333333`, `1e+30`, `4.5`, `0.002`, `1e-27` and control escapes |
| JCS-02, RFC §3.2.3 | Import its Unicode-key object; expected decoded key order: CR, `1`, U+0080, U+00F6, U+20AC, U+1F600, U+FB33. This catches UTF-8/scalar-order substitution |
| JCS-03, RFC Appendix B | Construct floats from the supplied **IEEE-754 bits**, not rounded decimal literals. All rows must match, including `8000000000000000 → 0`, `0000000000000001 → 5e-324`, `44b52d02c7e14af6 → 1e+23`, `444b1ae4d6e2ef50 → 1e+21`, `3eb0c6f7a0b5ed8d → 0.000001`; NaN/infinity reject |
| JCS-04, independently specified | `{"b":[{"z":0,"a":1}],"a":"é"}` becomes `{"a":"é","b":[{"a":1,"z":0}]}` with the input's decomposed U+0065/U+0301 unchanged; never reorder arrays |
| JCS-05, rejection/domain | Duplicate decoded keys including `"a"`/`"\u0061"`, lone surrogates, non-finite numbers, oversized/deep objects and lossy numeric transcript cases must reject before sealing rather than collapse/round silently |

Retain the RFC fixture bytes/provenance with the tests. Library-internal tests
and round trips supplement these vectors; they are not independent evidence.

### Tool-schema engine and bounded-subset decision

**Select `jsonschema = "=0.64.0"`, off + `arbitrary-precision`. Do not select
0.33.0.** The latter has a concrete correctness defect: its floating multiple
path rejects `value < multiple`, so `-0.2` incorrectly fails `multipleOf: 0.1`.
It also converts decimal constraints/instances through `f64`. Reference sources:
[options.rs](https://docs.rs/crate/jsonschema/0.33.0/source/src/options.rs),
[multiple_of.rs](https://docs.rs/crate/jsonschema/0.33.0/source/src/keywords/multiple_of.rs),
[minmax.rs](https://docs.rs/crate/jsonschema/0.33.0/source/src/keywords/minmax.rs),
[ext/numeric.rs](https://docs.rs/crate/jsonschema/0.33.0/source/src/ext/numeric.rs).

The selected 0.64.0 source is inspected at
[Cargo.toml](https://docs.rs/crate/jsonschema/0.64.0/source/Cargo.toml),
[multiple_of.rs](https://docs.rs/crate/jsonschema/0.64.0/source/src/keywords/multiple_of.rs),
[minmax.rs](https://docs.rs/crate/jsonschema/0.64.0/source/src/keywords/minmax.rs),
[options.rs](https://docs.rs/crate/jsonschema/0.64.0/source/src/options.rs) and
[jsonschema-value numeric.rs](https://docs.rs/crate/jsonschema-value/0.64.0/source/src/numeric.rs).
It uses the absolute magnitude check for negative floating multiples and,
with `arbitrary-precision`, compiles decimal multiples to exact fraction
validators from original number tokens. Its shared numeric implementation adds
exact comparisons where rounding lands on an integer bound. Required regression:
parse both schema and instance **from JSON text**, then `-0.2` and `-0.3` must
pass `multipleOf: 0.1`; `-0.25` must fail. A `json!` macro fed an already rounded
float is not an exact-token test.

The inspected 0.64.0 manifests require sibling `jsonschema-value`,
`jsonschema-regex` and `referencing` 0.64.0 (each MIT, declared MSRV 1.85);
candidate exact transitive archives are recorded below. Also researched:
`regex 1.13.2` (MIT/A2, MSRV 1.65) and `zmij 1.0.23` (MIT, MSRV 1.71).
These declarations fit Rust 1.88; no complete graph build is claimed. The
engine still compiles regex support as a dependency even though the supported
Teeport schema subset rejects regex keywords. Disabling a keyword is not a
claim that its implementation disappears from the binary.

0.46.0 was source-inspected but is not selected: it corrects the sign check and
adds exact fraction paths, yet its primitive-bound path can compare an instance
through `as_f64` before exact conversion (for example a decimal just below an
integer minimum). Selecting only the sign fix would not settle this contract.

Actual usable 0.64.0 controls include `with_draft`, `with_retriever`, and
`with_pattern_options(PatternOptions::regex().size_limit(...).dfa_size_limit(...))`;
fancy-regex instead offers `backtrack_limit`. These control retrieval and regex
resources, **not** total schema visits/validation work. The inspected options
have no global steps/fuel/visits API, no application-supplied per-node callback,
and no guarantee that dropping an async timeout interrupts synchronous
compilation/validation. `spawn_blocking` plus timeout is not cancellation.

Numeric decision: use the engine's exact-number feature and text-originated
serde_json numbers, **not** custom numeric keywords or a hand-written schema
engine. Preflight every schema/instance number before library evaluation:
the numeric limits in the [API table](local-api.md#finite-limits), including
numbers inside enum/const and schema annotations. This bounds
each parsed numerator/denominator to fewer than 256 decimal digits, with
separately bounded multiplication/division temporaries, far below the engine's
10,000-digit fallback.
Reject out-of-domain numbers as unsupported/resource-limited, never infinity,
rounded zero or an ignored constraint. Test exact integer/equality/bounds/
multiple semantics on this entire permitted representation domain, including
`1`, `1.0`, `1e0`, signed zero, fractions near integers and negative values.
This is a bounded precision **input domain**, not tolerance-based comparison.

The selected engine is not generally exact for every arbitrary-precision input.
An executed Rust 1.88 regression shows `{"multipleOf":1}` accepts
`1.00000000000000000001` through its rounded integer-multiple path. This token
is outside the codec's JCS-preserving domain and must reject before compilation
or validation. Qualification must prove that rejection with an engine-call
counter, retain the standalone limitation, and test accepted-domain boundaries
against independent exact rational oracles. It must not describe the standalone
engine as generally exact or patch its numeric implementation.

The [codec](conversation-codec.md#preflight-work-bound) and
[decision 0005](decisions/0005-bounded-schema-evaluation.md) select conservative
preflight charges over the complete supported dialect, including acyclic local
references, all combiner branches, tuple prefixes and uniqueness. Schema graph
expansion is counted without materializing it. Shared paths count repeatedly;
uniqueness charges worst-case pairwise deep comparisons over the actual bounded
instance. This is a semantic upper-bound strategy, not a nonexistent engine
fuel API. Library error-tree materialization is not selected.

The API table owns all byte/depth/count/numeric bounds. Apply those limits before
compilation and validation, set the draft explicitly, and install a deny-all
retriever even with resolver features off. Unknown assertions and unsupported
keywords reject; they are never ignored. Source qualification must account for
the fixed selected built-in meta-schema and all compiler/validator paths.
Keep the real OpenCode workflow qualification unchanged: incompatible client
schemas fail the useful-MVP gate rather than being silently stripped.
DEPS-SCHEMA qualification requires:

1. Freeze the codec's exact allowed keyword/type/reference subset and definition
   of a visit, preserving its required exact-decimal semantics. Document all
   compilation and instance-validation entry points.
2. Validate the pre-admission bound above against actual selected engine paths
   and the approved subset before invoking it. Any extension of that subset must
   bound schema construction/meta-validation as well as every validation path,
   include expanded reference fan-out/combinator branches and repeated array/
   object traversal, and charge worst-case enum/const deep comparisons and
   string/regex work. Bound arithmetic saturates to rejection on overflow.
   Byte/depth bounds, an average benchmark or a wall-clock timeout alone do not
   prove the codec's visit budget. Rejecting cycles alone is insufficient for a
   DAG with exponential path expansion. Changing the dialect requires a
   specification decision and updated independent acceptance procedures.
3. Qualify the selected exact-number feature using preserved decimal tokens for
   equality/integer/bounds/multiple semantics; otherwise report **unsupported**,
   not approximate pass. No custom engine, numeric override or dependency
   patch is selected.
4. Test just-below/at/above the visit budget; cyclic and exponentially shared
   references; nested combinators over maximal instances; duplicate members;
   external `$ref`/`$schema` fetching; giant exponents/significands and regex
   attacks. Every unsupported/exhausted case rejects before inference or tool
   release. Numeric oracle fixtures include mathematical equality of
   `1`, `1.0`, `1e0`; nonintegral `1.00000000000000000001`; distinct values
    `9007199254740992`/`9007199254740993`; decimal-bound distinctions around
    `0.100000000000000005`; `0.99999999999999999999` below `minimum:1`;
    and `-0.2`/`±0.3` as exact multiples of `0.1`. Separate engine regressions
    from codec input-domain tests: out-of-domain numbers must reject at preflight
    even if the standalone engine can represent them.
5. Resolve the selected engine/extension closure on Rust 1.88 and record exact
   features, checksums, licenses, negative results and actual API usage.

This is a specific feasibility gate, not a claim that no suitable validator can
exist. Until closed, structural-validator availability cannot count as TOOL-02,
TOOL-03 or API-03 acceptance.

### Immutable primary archive checksums

```text
tokio 1.53.3 ce3335fa71841cda333a58d7615b03901380ecf09d59b3296d21f8bbac0dde4e
axum 0.8.7 5b098575ebe77cb6d14fc7f32749631a6e44edbef6b796f89b020e99ba20d425
tower 0.5.2 d039ad9159c98b70ecfd540b2573b97f7f52c3e8d9f8ad57a24b916a536975f9
reqwest 0.12.24 9d0946410b9f7b082a427e4ef5c8ff541a88b357bc6c637c40db3a68ac70a36f
rustls 0.23.46 48e13bd8c0e9365c43cfa5c9e8f9ad49d3c8444926c9aac819e0e4dc503c8fdf
serde 1.0.228 9a8e94ea7f378bd32cbbd37198a4a91436180c5bb472411e48b5ec2e2124ae9e
serde_json 1.0.149 83fc039473c5595ace860d8c4fafa220ff474b3fc6bfdb4293327f1a37e94d86
toml 0.9.8 f0dc8b1fb61449e27716ec0e1bdf0f6b8f3e8f6b05391e8497b8b6d7804ea6d8
serde_json_canonicalizer 0.3.2 fe52319a927259afbfa5180c5157cd8167edfd3e8c254f9558c7fef44c5649f2
ryu-js 1.0.2 dd29631678d6fb0903b69223673e122c32e9ae559d0960a38d574695ebc0ea15
libc 0.2.191 65cd87c9a6d60536580b316ad985726104730a5151c99845f2490428ef91240a
jsonschema 0.64.0 0fc405718cd607fb9cbcc5aad5d08f02633b3b8151a299e26d18dfc4102dd39a
jsonschema-value 0.64.0 5a77769282904d719e783063e972271ee6a6165405d1426ba1883f3c3aa440eb
jsonschema-regex 0.64.0 124760dd86ebf5d6d51b55c7011ac870a7071037414b2000320d4c1b0a802a0e
referencing 0.64.0 4df1fff99ff80158eea407a1009049b4e5decd3d6cef798104251148d65c45fb
regex 1.13.2 9807af0e638c12e753aa1b4e601791bf2a8f71274023c8bbeec12fc149950857
zmij 1.0.23 29666d0abbfad1e3dc4dcf6144730dd3a3ab225bbbdac83319345b1b44ccfc1b
k256 0.14.0 93f50113171a713f4a4231ef82eb26703607139b35dcb56241f0ceab2ae1f7d8
aes-gcm 0.10.3 831010a0f742e1209b3bcea8fab6a8e149051ba6099432c8cb2cc117dec3ead1
hkdf 0.12.4 7b5f8eb2ad728638ea2c7d47a21db23b7b58a72ed6a38256b8a1849f15fbbdf7
sha2 0.10.9 a7507d819769d01a365ab707794a4084392c824f54a7a6a7862f8c3d0892b283
sha3 0.10.8 75872d278a8f37ef87fa0ddbda7802605cb18344497949862c0d4dcb291eba60
rand_core 0.6.4 ec0be4795e2f6a28069bec0b5ff3e2ac9bafc99e6a9a7dc3547996c5c816922c
zeroize 1.8.2 b97154e67e32c85465826e8bcc1c59429aaaf107c1e4a9e53c8d8ccd5eff88d0
secrecy 0.10.3 e891af845473308773346dc847b2c23ee78fe442e0472ac50e22a18a93d3ae5a
base64 0.22.1 72b3254f16251a8381aa12e40e3c4d2f0199f8c6508fbecb9d91f575e0fbb8c6
hex 0.4.3 7f24254aa9a54b5c858eaee2f5bccdb46aaf0e486a595ed5fd8f86ba55232a70
url 2.5.9 f00cd2407bb42c0ef17be88d4cf020f5cceffd121665bac9b8b9493a369b3b1a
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

The CPU-only profile disables `report` and `rustcrypto`. The measured-boot
closure's upstream defaults unify those features back into QVL. That closure
therefore does not qualify as network-free by feature selection. Its adapter
explicitly selects the ring backend and supplies checked collateral; OS network
denial is mandatory. Do not invoke uncontrolled default PCCS/URL fetching.
`danger-allow-tcb-override` remains forbidden.
The required production tests include invalid-signature CRLs, wrong-issuer CRLs,
revoked roots/intermediates/PCKs, expiry/coverage failures and invalid-CRL
regression cases. No production regression qualification is recorded here.

Rust `dcap-qvl 0.7.1` is not npm `@phala/dcap-qvl 0.7.3`; qualification of one
does not qualify the other. The upstream gateway source pin uses Rust
`dcap-qvl 0.3.12`; that is a reviewed comparison reference,
not this manifest's selected production candidate. Its archive checksum is
`67e7842b81018f3b991dc65ec0a95ff347332de58478c4ac43459095af00cc89`.

### Rust 1.88 assessment

No selected direct crate with a declared MSRV exceeds 1.88. The integrated
all-feature workspace builds and tests with Rust 1.88; see
[qualification](../qualification/phase2.md) for exact tested scope.
Do not silently raise `rust-version`, rewrite dependencies or infer
compatibility from edition.
Dependency edition 2024 is not automatically incompatible with an edition 2021
workspace; its required compiler version is what matters.

The inspected 0.7.1 manifest has higher/newer transitive minimums than the older
gateway manifest: `dcap-qvl-webpki = "=0.103.15"`, `der 0.8.1`, `x509-cert 0.3.0`,
`serde_json 1.0.149`, and, if enabled, `p256 0.14`, `sha2 0.11`,
`reqwest 0.13.2` and `tokio 1.52.1`. Selecting ring without rustcrypto/report
avoids those optional p256/sha2/network feature paths, not the rest of the graph.
`der 0.8.1`, `x509-cert 0.3.0` and `p256 0.14.0` metadata each declare MSRV 1.85.
The measured-boot graph includes these optional paths through feature unification;
the CPU-only graph does not. Their exact researched archives are:

```text
der 0.8.1 a69dedd701da44b0536442edf09c81a64b0ab97a7a4a5e3d1971f00027cbc63d
x509-cert 0.3.0 105ef4642d9cb137ef83d623d0e4bf08b8adf69e9918ca904a174adb6d3d038b
p256 0.14.0 d2c9239b2dbc807adbbe147e8cf72ea7450c3a0aabe62cb8e75ff4ec22e1f72a
```

The root lockfile records the integrated graph. Its `reqwest 0.13.5` comes from
the upstream verifier; Teeport acquisition uses `reqwest 0.12.24` request
construction and bounded Hyper HTTP/1 transport instead. Effective features,
source identities and advisory applicability require exact-lock qualification.
Selecting an older unsafe verifier is not an acceptable automatic resolution.

## Measured-boot component selection: DEPS-BOOT

The Rust QVL does not establish dstack OS/compose/KMS/GPU event meaning.
Select the official **`dstack-verifier` library 0.6.3** from
[`Dstack-TEE/dstack@dad8326f89a76e60e5d4b61c424a3329c92f60e9`](https://github.com/Dstack-TEE/dstack/tree/dad8326f89a76e60e5d4b61c424a3329c92f60e9)
as the measured-boot integration component, behind bounded authenticated local
verifier IPC if process isolation is needed. Keep the library's verification
code unmodified. The reference tag `verifier-v0.6.3` resolves through annotated
tag object `bef3427e84b14de08478104f230c2b458f014b24` to that commit; use the
commit, not the movable/unsigned tag, as the dependency source.

Inspected source files at this exact commit:
`dstack/Cargo.toml`, `rust-toolchain.toml`,
`dstack/verifier/{Cargo.toml,src/lib.rs,src/types.rs,src/main.rs,src/verification.rs}`,
`dstack/cc-eventlog/{Cargo.toml,src/lib.rs,src/tdx.rs,src/runtime_events.rs}`,
`dstack/dstack-types/Cargo.toml`, and `dstack/dstack-mr/Cargo.toml`.
Cargo package metadata inherits **version 0.6.3, edition 2021, MIT**; the
inspected Rust files and workspace manifest carry **Apache-2.0 SPDX headers**.
Retain both notices and resolve this metadata/header discrepancy explicitly in
the license inventory; do not silently claim all source is solely MIT.

### Concrete interfaces and scope

- `dstack_verifier::CvmVerifier::new(image_cache_dir, download_url,
  download_timeout, Arc<AttestationVerifier>)` then async
  `verify(VerificationRequest) -> Result<VerificationResponse>`.
  Use the library with defaults off (no `binary`/Rocket server). The raw legacy
  TDX request contains `quote: Some(bytes)`, `event_log: Some(string)`,
  `vm_config: Some(string)`, `attestation: None`. Versioned attestation is a
  distinct input mode; Teeport must reject mixed inputs rather than allow the
  helper to ignore conflicting top-level values.
- Require `is_valid` **and** typed detail claims: `quote_verified`,
  `event_log_verified`, `os_image_hash_verified`, expected TDX variant,
  production OS identity/configuration and, on the legacy TDX path,
  `acpi_tables_verified`. Inspect and appraise `app_info`, `key_provider`,
  report-data and TCB claims; the aggregate boolean does not approve a route.
  The signed quote identity must be the same one Teeport's pinned QVL verified.
- The legacy TDX path binds `os_image_hash` to `SHA256(sha256sum.txt)`,
  verifies listed image files, and recomputes quoted MRTD/RTMR0–2 with
  `dstack_mr::Machine::builder(...).build().measure()`. VM-shape inputs include
  GPU count. It is not equivalent to replaying arbitrary host-supplied RTMR0–2
  log entries. `event_log_verified` concerns quote-bound runtime identity,
  not semantic verification of every boot payload.
- The official **`cc-eventlog 0.6.3`** component at the same commit supplies
  `TdxEvent`, `RuntimeEvent`, `tdx::validate_v2_preimages` and
  `replay_events::<Sha384>(events, to_event)`. V1 hashes the typed binary
  runtime-event preimage; V2 hashes canonical JSON and must validate the
  supplied preimage. For full quote replay, do not stop at `system-ready`:
  replay the complete relevant log to compare with the verified quoted RTMR,
  then restrict approval claims to events before the authenticated boot
  boundary. These primitives alone are **not** a full OS/workload verifier.
- NVIDIA verification and CPU/GPU-device identity binding remain separate
  components. Neither `event_log_verified` nor a measured GPU count verifies
  a NVIDIA signature or establishes per-request execution.

### Exact disqualifiers and packaging requirements

The inspected provider source
[`private-ai-gateway@65ee9f24bda3f9ea2b525f3d5081cc780e848d6f`](https://github.com/Dstack-TEE/private-ai-gateway/tree/65ee9f24bda3f9ea2b525f3d5081cc780e848d6f)
has `aci-verify 0.1.0` and concrete
`verify_dstack_event_log(evidence, quoted_rtmr3)` /
`verify_dstack_compose_measurement(evidence, verified_events)` functions in
`crates/aci-verify/src/dstack.rs`. Its Cargo manifest explicitly requires
**Rust 1.89**, so it is **not selected for the Rust 1.88 workspace**.
It also establishes RTMR3/compose/custody mechanisms, not all required OS/GPU/
serving claims. Copying its source, deleting `rust-version`, or pretending this
is a 1.88 dependency is not an approved solution.

The official dstack components above declare no MSRV in their inspected
manifests; the repository toolchain selects **1.92**. That is an upstream build
toolchain, not proof every component requires 1.92. Teeport's locked selected
library closure builds and tests with 1.88. This does not qualify all upstream
binaries or platforms. The upstream workspace has floating
transitive ranges and network components; a git revision alone is not a locked
closure. Pin all used workspace crates, registry/git sources, OS measurement
artifacts and helper output schema. If any selected component actually requires
>1.88, obtain an explicit compiler/dependency decision before integration.

The stock CLI/HTTP deployment is **not approved as-is**:

1. Its HTTP `/verify` response is unsigned and not bound to Teeport's request
   context. The provider's Python `DstackVerifier` is only an HTTP client; it
   does not add evidence authenticity. Use a private fixed helper/library
   invocation, not a general localhost or public verification oracle.
2. Its oneshot CLI writes a `.verification.json` beside the evidence file,
   and environment/config merging plus raw diagnostic errors are not Teeport's
   credential/content-free IPC contract. Use a small bounded wrapper over the
   unmodified library with fixed config and sanitized result translation, not
   shelling out to the convenience CLI with untrusted arguments.
3. The library's image path can fetch with `reqwest::Client::new()`, allows
   archives up to **100 MiB**, and has its own retries/cache. This does not
   inherit Teeport's redirect/SSRF/8-MiB per-object/16-MiB appraisal limits.
   Provision reviewed image/measurement artifacts in the immutable closure
   **before** runtime, use private disposable helper scratch for expected
   cache writes, strip environment proxies and deny runtime image fetching.
   Seed scratch only from those digest-verified artifacts at startup; never
   trust a prior writable cache merely because its filenames name a digest.
   A missing/unrecognized artifact must fail without that fetch. If the API
   cannot meet this through supported configuration/packaging and containment,
   integration is blocked; do not patch away verification or broaden network
   access. Artifact preparation is an offline packaging operation, not a
   per-request collateral download.
4. `is_valid:true` does not imply debug/TCB/workload/KMS/GPU policy acceptance.
   Reject missing required detail claims, development/unknown images,
   unsupported event versions, mismatched/reordered/malformed logs or VM shape,
   unverified required ACPI/OS identity, unapproved KMS roots and absent
   CPU/GPU linkage where required by the strict profile. The limited profile
   marks attachment/complete routing unknown under operator trust; it still
   requires every independent OS/workload/KMS and GPU authenticity/state check.
   Treat known dstack deployment version differences as
   evidence-format compatibility tests, never automatic enrollment.

DEPS-BOOT acceptance includes stored legacy-format fixtures (including dstack
0.5.15 where applicable), V1/V2 digest/preimage mutation, complete-log replay,
compose/KMS binding, immutable image-manifest and VM-shape changes, missing
`system-ready`, post-boot fake GPU events, no-network cache miss, bounded IPC,
and Rust 1.88 closure verification. These are focused integration tests, not
a requirement to implement a new measured-boot verifier. No route is approved
by component selection alone.

## NVIDIA: selected direction, contingent integration

Prefer the official **NVAT C++ SDK** with its official Rust bindings behind an
isolated verifier helper. A same-process official binding remains an alternative
after FFI/resource review. There is no selected homemade Rust SPDM verifier or
unsigned JWT decoder.
The canonical daemon's separate remote signed-NRAS adapter selects the
unmodified Rust `jsonwebtoken` dependency below. It requires actual signed inner
appraisals and does not turn raw NVIDIA reports or an SDK outer wrapper into
authenticated GPU state. Local NVAT/report appraisal and signed-result
verification are distinct interfaces with separate qualification evidence.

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

### Signed NRAS Rust source review

The service at
[`57005cf206f9c1d441f8d650c17e7fcb66afa3e4`](https://github.com/nullcopy/teeport/commit/57005cf206f9c1d441f8d650c17e7fcb66afa3e4)
selects `jsonwebtoken = "=10.3.0"` with default features disabled and explicit
`use_pem,aws_lc_rs`. Its stored archive SHA-256 is
`0529410abe238729a60b108898784df8984c87f6054c9c4fcacc47e4803c1ce1`,
matching that committed lock; all 66 archive files match the extracted bytes.
The normalized manifest declares MIT, Rust 1.85.0, edition 2024 and no build
script. `simple_asn1 0.6.4` retains the hash below and all twelve files match.
This source-integrity pass does not qualify the new backend/whole closure,
notice artifacts or deployment; the historical ring call-path review below
does not automatically transfer to the explicit AWS-LC backend.

The historical service snapshot at
[`8b3cce9ab084a5992bad9aa93612ac4000441e0d`](https://github.com/nullcopy/teeport/commit/8b3cce9ab084a5992bad9aa93612ac4000441e0d)
pins `jsonwebtoken = "=9.3.1"` in `teeport-attestation`. Its default `use_pem`
feature selects `pem` and `simple_asn1`; the latter is a locked transitive
dependency, not a direct Teeport manifest dependency. Both sources are
`registry+https://github.com/rust-lang/crates.io-index`:

| Archive | Exact Cargo.lock / stored archive SHA-256 | Extracted source integrity |
| --- | --- | --- |
| `jsonwebtoken-9.3.1.crate` | `5a87cc7a48537badeae96744432de36f4be2b4a34a05a5ef32e9dd8a1c169dde` | All 57 archive files match the extracted source bytes |
| `simple_asn1-0.6.4.crate` | `0d585997b0ac10be3c5ee635f1bab02d512760d14b7c468801ac8a01d9ae5f1d` | All 12 archive files match the extracted source bytes |

This scoped review hashes the original stored archives against that committed
lock, compares every regular archive member with its extracted bytes, and
inspects both normalized manifests. Neither has a build script. `jsonwebtoken`
declares MIT and Rust 1.73.0; `simple_asn1` declares ISC and no MSRV. The latter
selects `num-bigint`/`num-traits` without default features, `thiserror 2`, and
`time ^0.3.47` with `formatting,macros,parsing` and no default features.
These are metadata findings, not an independent compiler or legal verdict.

Reviewed library paths are `jsonwebtoken/src/decoding.rs`,
`src/crypto/mod.rs` and `src/crypto/ecdsa.rs`. The ES384 branch delegates to
ring's `ECDSA_P384_SHA384_FIXED`; verified decoding checks the allowed algorithm
and key family before signature verification. The broader library still
contains signing and other algorithms; application restriction is not feature
absence. The canonical `teeport-attestation/src/gpu.rs` uses `from_ec_pem`,
`Validation::new(ES384)` and verified `decode`, with pinned issuer/key selection,
bounded inputs and duplicate-member checks. Trusted-time/nonce/device/state
policy is application-owned, not established by parsing a JWT or by default
library expiry checks.

This establishes exact source integrity and a limited verification-call-path
inspection. It does not authenticate any NVIDIA key, approve CC/DevTools claim
semantics, prove actual provider-token compatibility, qualify containment,
clear advisories/licenses or extend an earlier candidate's full-closure result.
The updated Nix dependency inventory, notice artifacts and candidate regression
checks require their own exact-version evidence.

`jsonwebtoken 9.3.1` is affected by
[CVE-2026-25537 / GHSA-h395-gr6q-cpjc](https://github.com/Keats/jsonwebtoken/security/advisories/GHSA-h395-gr6q-cpjc):
malformed standard time claims can be treated as absent by the library's
validation logic. Upstream identifies versions below 10.3.0 as affected and
10.3.0 as the first fixed release. The canonical snapshot independently
requires unsigned integer `iat`, `nbf` and `exp` through explicit `as_u64`
checks and trusted-interval comparisons; that is scoped call-path mitigation,
not advisory clearance or a reason to keep a vulnerable dependency indefinitely.
The 10.3.0 selection replaces that affected snapshot using an unmodified fixed
release. Candidate qualification still needs the updated exact source/feature/
notice inventory and malformed-time regressions, including exact issuer-string
and worst-case upper-bound `iat` checks. Do not patch
cryptographic dependencies locally or treat the earlier archive-integrity pass
as a passing candidate security grade.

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
minimum local policy provenance uses trusted exact-byte digests and does not
require a JWS/JWT parser. The separate remote signed-NRAS adapter does select
`jsonwebtoken` for actual signature verification as scoped above; an unsigned
payload parser remains insufficient. Local official GPU-report appraisal is
not replaced by a token decoder or inferred from the remote adapter's presence.

## Reference source inventory and evidence limits

The immutable provider reference is
[`65ee9f24bda3f9ea2b525f3d5081cc780e848d6f`](https://github.com/Dstack-TEE/private-ai-gateway/tree/65ee9f24bda3f9ea2b525f3d5081cc780e848d6f).
Inspected `Cargo.toml`, `src/aggregator/service/e2ee.rs`,
`docs/providers/phala-direct/verification.md`,
`crates/aci-verify/Cargo.toml`, `crates/aci-verify/src/dstack.rs`, and
`scripts/confidential_verifier/verifiers/dstack.py`; scoped searches also located
binding and attestation code in `src/dstack.rs`, `src/dstack/attestation.rs`,
`src/aci/keys.rs`, `src/http/app/handlers.rs` and aggregator claims/session code.
Located search hits alone are not a full review of those modules.

Native/canonical ACI evidence is a distinct format from Venice legacy key/
nonce binding. Neither source inspection nor a valid native CPU report
establishes Venice E2EE transport, a complete CPU/GPU serving path or workload
approval. No live model ID is enrolled by this manifest.

The [Venice guide](https://docs.venice.ai/guides/features/tee-e2ee-models)
was inspected for legacy primitives/wire behavior. Live docs URLs are mutable
specification references, not immutable dependencies; qualification should retain
a content-digested copy of the exact protocol reference alongside test vectors.

## Dependency qualification gates

Component selection is a G1 design decision, not evidence of runtime/live
qualification. TOML/JCS/kernel-clock and the schema engine/measured-boot
components are concretely selected above. The supported numeric domain and
schema-budget strategy are specified in decision 0005. Their actual engine
integration, compatibility and resource behavior remain qualification gates.

| Gate | Exact output required before claiming the corresponding capability |
| --- | --- |
| DEPS-LOCK | Rust 1.88 clean resolution/build, committed Cargo.lock/Nix lock, exact features/checksums, licenses/advisories and build-script review; no inferred compiler compatibility |
| DEPS-CONFIG-CLOCK | Typed TOML negative fixtures and raw SYS_adjtimex/elapsed-clock queries under the real empty-capability syscall sandbox; verify the emitted syscall, setter denial, and query-denied/time-unhealthy fail-closed cases |
| DEPS-JCS | RFC byte/bit vectors above; duplicate/lone-surrogate/domain/bounds rejection; approved treatment of loss-sensitive schema/argument numbers in the actual transcript |
| DEPS-SCHEMA | Approved dialect and structural/name-merge preflight charges; exact-token negative-fraction/rounding/equality/integer tests on unmodified 0.64.0; cold meta-schema/compiler/evaluator within enforced allocation/address-space/CPU reservations, supervised deadlines, strict IPC and one reserved worker slot |
| DEPS-BOOT | Selected dstack 0.6.3 library closure and notices/MSRV decision, no-runtime-image-fetch packaging/IPC, and quoted measurements/event-log/VM-shape/OS/custody negative fixtures |
| DEPS-NVIDIA | Official NVAT pin plus full native/Rust closure, supported remote evidence format and signed-claim mapping, revocation coverage, network/IPC/resource containment and GPU relationship tests |

Dependency qualification must record pass/fail/blocked with
sanitized evidence and exact revisions. A blocker does not authorize a dependency
patch, numeric approximation, missing boot check, weaker route or reduced real
OpenCode workflow qualification.

1. Resolve exact direct requirements with Rust 1.88, retain/check in Cargo.lock
   and review every transitive source/checksum, feature, build script and license.
   Pin Nix inputs and native/helper artifacts. Do not silently upgrade compiler.
2. Run advisory/license review for the **resolved graph** and actual feature set;
   metadata non-yanked status is not security clearance. Document mitigations or
   choose reviewed newer exact versions through an explicit dependency decision.
3. Qualify Intel quote/collateral/CRL/TCB/debug/binding negative tests on the actual
   selected runtime dependency. Validate effective features;
   dangerous override/custom backend paths must be absent.
4. Settle established measured-boot verification and supported NVIDIA packaging,
   remote signed-claims authentication, required binding scope and NixOS closure.
   No helper/service result may bypass independent policy appraisal.
5. Run independent crypto vectors and parser/schema/SSRF/cross-credential tests;
   document no-credential offline results. Only separately authorized bounded
   synthetic live validation may establish a production route.
