//! Standalone engine regressions include values outside the codec's numeric domain.
//! Every operand comes from JSON text, not an already rounded Rust float.

use jsonschema::{Draft, Retrieve, Uri};
use serde_json::Value;

struct DenyRetrieval;

impl Retrieve for DenyRetrieval {
    fn retrieve(&self, _: &Uri<String>) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err("external schema retrieval denied".into())
    }
}

fn check(schema: &str, cases: &[(&str, bool)]) {
    let schema: Value = serde_json::from_str(schema).unwrap();
    let validator = jsonschema::options()
        .with_draft(Draft::Draft202012)
        .with_retriever(DenyRetrieval)
        .build(&schema)
        .unwrap();
    for (text, expected) in cases {
        let instance: Value = serde_json::from_str(text).unwrap();
        assert_eq!(validator.is_valid(&instance), *expected, "{schema}: {text}");
    }
}

#[test]
fn exact_fractional_multiples() {
    check(
        r#"{"multipleOf":0.1}"#,
        &[
            ("-0.2", true),
            ("-0.3", true),
            ("0.3", true),
            ("-0.25", false),
        ],
    );
}

#[test]
fn just_below_integer_bounds() {
    check(
        r#"{"minimum":1}"#,
        &[("0.99999999999999999999", false), ("1", true)],
    );
    check(
        r#"{"maximum":-1}"#,
        &[("-0.99999999999999999999", false), ("-1", true)],
    );
    check(
        r#"{"exclusiveMinimum":1}"#,
        &[("1.00000000000000000001", true), ("1", false)],
    );
    check(
        r#"{"exclusiveMaximum":1}"#,
        &[("0.99999999999999999999", true), ("1", false)],
    );
}

#[test]
fn decimal_equality_and_integer_type() {
    for schema in [r#"{"const":1}"#, r#"{"enum":[1]}"#] {
        check(
            schema,
            &[
                ("1", true),
                ("1.0", true),
                ("1e0", true),
                ("1.00000000000000000001", false),
            ],
        );
    }
    check(
        r#"{"type":"integer"}"#,
        &[
            ("1", true),
            ("1.0", true),
            ("1e0", true),
            ("1.00000000000000000001", false),
        ],
    );
}

#[test]
fn arbitrary_precision_distinguishes_raw_operands() {
    check(
        r#"{"const":9007199254740993}"#,
        &[("9007199254740993", true), ("9007199254740992", false)],
    );
    check(
        r#"{"maximum":0.1}"#,
        &[("0.1", true), ("0.100000000000000005", false)],
    );
    check(
        r#"{"multipleOf":0.1}"#,
        &[
            ("0.100000000000000005", false),
            ("0.300000000000000005", false),
        ],
    );
}

#[test]
fn known_out_of_domain_integer_divisor_rounding_limitation() {
    // These values fail the codec's JCS tuple identity check before evaluation.
    // This records the selected engine's limitation, not mathematical validity.
    // schema.rs also instruments the production parse-to-engine boundary.
    check(
        r#"{"multipleOf":1}"#,
        &[
            ("1", true),
            ("1.0", true),
            ("1e0", true),
            ("1.00000000000000000001", true),
            ("0.99999999999999999999", true),
        ],
    );
}
