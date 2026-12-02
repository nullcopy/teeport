# Offline qualification scope

This crate is qualification code, not production admission approval. It uses the
workspace's unmodified jsonschema 0.64.0 (`arbitrary-precision`, defaults off),
serde_json 1.0.149 (`arbitrary_precision`, `float_roundtrip`), and
serde_json_canonicalizer 0.3.2. Tests use synthetic inputs only. Rust 1.88.0
builds and runs the tests.

## Numeric scope

`json.rs` retains lexical tokens, bounds them before numeric parsing, and compares
normalized decimal identity with the selected JCS serializer's spelling. Unsafe
integers and lossy spellings reject. Objects, including the serde arbitrary-
precision marker, are constructed explicitly; only scanned number literals enter
`serde_json::Number::from_str`. No numeric custom keyword or replacement schema
evaluator is used.

The raw-engine regression records an actual limitation:
`{"multipleOf":1}` accepts `1.00000000000000000001` and
`0.99999999999999999999`. These values are outside the codec domain. The unit
test instruments compiler/evaluator call sites and verifies that original
out-of-domain tokens reject with zero calls. This is not general arbitrary-
precision correctness qualification.

`numeric_oracle.rs` checks a deterministic admitted-domain boundary matrix against
independent `BigRational` arithmetic: numeric bounds, const/enum equality,
integer type, and integer/fractional multiples, including negative fractions,
safe-integer endpoints, neighboring decimal values, exponent spellings and
1e-64. This finite search is evidence, not a proof for every permitted token.
The JCS fixtures freeze RFC 8785 sample hex, UTF-16 ordering, and every Appendix B
bit vector independently of serializer output.

## Compiler/evaluator source map

Paths refer to the immutable crates.io 0.64.0 archives identified in
`docs/design/dependencies.md`; the downloaded archive checksums match that table.

| Selected source path | Preflight treatment |
| --- | --- |
| `jsonschema/src/options.rs::build`, `compiler.rs::build_validator` | The sole wrapper compiler call follows byte/value/dialect/graph/C checks; explicit Draft202012 and deny-all retriever; built-in meta-validation remains enabled. |
| `compiler.rs::validate_schema`, `lib.rs::meta::validators` | Fixed Draft202012 runtime meta-validator is lazy-initialized when macros are off. The upstream static builder disables meta-validation of the fixed meta-schema itself. This crate does not disable caller-schema validation. |
| `compiler.rs::compile_with_internal`, `compile_without_cache`, `keywords/ref_.rs` | Combined application/reference DAG counts each incoming expansion path and checks all definition roots; no expanded schema allocation. Physical node identities index the graph; the established JSON Pointer implementation resolves references, avoiding duplicated long path prefixes in the parent. S counts boolean/empty schemas. `$ref` siblings remain conjunctive. Deferred targets and context/cache allocation run inside the worker reservation. |
| `keywords/{all_of,any_of,one_of,not}.rs` | Charge every branch, not an observed short-circuit path. For each multi-branch allOf node, M adds the square of its expanded property/required name count. This covers `ObjectBranches::new` collection and linear `entry` insertion, including the >64-required-name fallback. |
| `keywords/{properties,additional_properties,required,items,prefix_items}.rs` | Charge both object/array application paths and property/required names against every instance node. |
| `keywords/{enum_,const_}.rs` | Expanded operand value nodes are E; annotations are data and still count against physical JSON limits. |
| `keywords/unique_items.rs`, `jsonschema-value/src/serde_json.rs` | U multiplies Q over every instance array, including nested subtree nodes and worst-case pairs. |
| `keywords/multiple_of.rs`, `jsonschema-value/src/numeric.rs` | Text-originated operands; exact-number feature plus bounded numeric preflight, with the out-of-domain limitation recorded above. |
| `Validator::is_valid` | V is checked before the sole boolean evaluator call. No full error/evaluation tree is requested. |

## Resource boundary

The semantic charges are `C=1+S+K+R+E` and
`V=C*(1+N)+M+U*Q`. They count bounded schema/instance work, not CPU instructions,
allocator bytes or engine-internal fuel. Compiler property/required cross-scans,
registry preparation, physical annotation/value traversals, context caches,
numeric conversion and fixed meta-schema work are not inferred to be one
instruction per charge.

`teeport-schema-worker` encloses **all** of those paths, including cold built-in
meta-schema initialization, in one Linux x86_64 process:

| Reservation | Enforcement |
| --- | --- |
| 64 MiB cumulative Rust allocation requests | Global allocator charges every allocation and full reallocation size, including startup, inputs and fixed lazy statics; allocate/free churn cannot reset it; exhaustion exits without a reply. |
| 256 MiB address space | Hard `RLIMIT_AS`, including native allocations and mappings outside the Rust allocator. |
| 2 CPU seconds | Hard `RLIMIT_CPU`; exhaustion terminates the process, not merely its waiting caller. |
| 8 MiB stack; no core dumps or regular-file output | Hard rlimits. |
| No file opens, network, exec, process/thread creation or time setters | `no_new_privs` plus a syscall allowlist installed before reading the request. Unsupported platforms and failed confinement reject. |
| At most 131081 input payload bytes; fixed 18-byte reply | Versioned one-shot length framing; short/trailing/oversized requests fail. No schema, argument or library-error text is returned. |

Each request starts a new process; no warmed meta-validator hides initialization
cost. Caller-schema meta-validation remains enabled. `SchemaWorker` uses the
private one-shot supervisor with a three-second wall deadline, successful-exit
and EOF checks, and a fixed 18-byte strict reply. A process-wide atomic slot
reserves one worker before each exchange and releases it after child cleanup;
concurrent acquisition fails closed. Original schema/argument bytes cross the
private pipe without numeric round-tripping. Parent-side numeric/work rejection
makes zero helper calls. The in-process `PreparedSchema::compile`
API is a qualification primitive, not an alternative runtime resource boundary.

`worker_resources.rs` covers cold compile-only and compile/first-validation
paths: 128 boolean/empty branches, 500 definitions, shared reference DAGs,
nested applicators, long overlapping names, more than 64 required names, nested
same-draft declarations, enum operands, annotation data, long common pointer
prefixes with 500 descendants, and exact-number inputs. The debug corpus maximum
observed was 1837435 cumulative allocation bytes and 24841 CPU microseconds.
These measurements are finite-corpus evidence, not a
claim that every accepted input completes below those measured maxima.
Any admitted-domain input that exhausts the hard reservation fails closed.

The Nix `schema-resources` check executes the release worker and the exact
confinement/allocator code with synthetic allocation churn, a CPU loop, an
oversized mapping, file/network/exec attempts and cold meta-schema compilation.
It confirms allocation exit 70, CPU SIGKILL, mapping ENOMEM, and denied external
access. The release cold sample used 297222 cumulative allocation bytes and
3031 CPU microseconds; timings are not acceptance thresholds.

Source inspection matched all 98 jsonschema, 27 referencing and 14
jsonschema-value source files against their checksum-verified 0.64.0 archives.
The integrated lock selects ryu-js 1.0.2. No dependency source is modified.

## Remaining qualification

Independent scoped review of the resource worker at `0b92a3b` passed, including
independent schema/foundation tests and the Nix resource check. Follow-up source
review passed for supervisor/client integration, cancellation and physical-node
graph indexing at `e318bed`. The packaged supervisor/client runs successfully
in the networkless, read-only helper VM with strict root-owned artifact checks.
Full transitive license/advisory review and actual OpenCode schema/workflow
qualification remain required. No dependency patch, removed constraint, ignored
resource exhaustion or reduced live acceptance gate is permitted.
