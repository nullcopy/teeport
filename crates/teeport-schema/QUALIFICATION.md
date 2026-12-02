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
| `compiler.rs::compile_with_internal`, `keywords/ref_.rs` | Combined application/reference DAG counts each incoming expansion path and checks all definition roots; no expanded schema allocation. `$ref` siblings remain conjunctive. |
| `keywords/{all_of,any_of,one_of,not}.rs` | Charge every branch, not an observed short-circuit path. |
| `keywords/{properties,additional_properties,required,items,prefix_items}.rs` | Charge both object/array application paths and property/required names against every instance node. |
| `keywords/{enum_,const_}.rs` | Expanded operand value nodes are E; annotations are data and still count against physical JSON limits. |
| `keywords/unique_items.rs`, `jsonschema-value/src/serde_json.rs` | U multiplies Q over every instance array, including nested subtree nodes and worst-case pairs. |
| `keywords/multiple_of.rs`, `jsonschema-value/src/numeric.rs` | Text-originated operands; exact-number feature plus bounded numeric preflight, with the out-of-domain limitation recorded above. |
| `Validator::is_valid` | V is checked before the sole boolean evaluator call. No full error/evaluation tree is requested. |

## Open gates

DEPS-SCHEMA is **incomplete**. C/V implement the specified semantic charges, not
interruptible engine fuel, wall-clock guarantees, or a demonstrated CPU/allocation
bound. Independent source review must close every compiler/validator path.
In particular, boolean/empty combiner branches have structural work even with no
child keywords; `all_of.rs::ObjectBranches::new` performs lazy collection and
linear searches while merging names on first validation. These paths require
explicit accounting, not an assumed one-visit-per-keyword argument.

The fixed meta-schema initialization/validation overhead and worst-case compiler
resource reservation are not measured or qualified here. The complete transitive
lock, source/feature/license/advisory review, and real OpenCode schema/workflow
inventory remain open. No timeout, dependency patch, removed constraint, or
reduced workflow acceptance gate substitutes for this evidence.

The scratch Cargo resolution uses ryu-js 1.0.4; the dependency manifest's candidate
ryu-js 1.0.2 lock selection is not qualified by this run. The generated workspace
lock is not part of this crate's commit.
