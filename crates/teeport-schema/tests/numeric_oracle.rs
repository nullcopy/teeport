//! An independent exact-rational test oracle. No oracle result participates in
//! production admission, and no float or canonicalizer computes expected verdicts.
use num_bigint::BigInt;
use num_rational::BigRational;
use std::collections::BTreeSet;
use teeport_schema::{parse, preflight, JsonLimits, SchemaLimits};

fn rational(text: &str) -> BigRational {
    let (mantissa, exponent) = text.split_once(['e', 'E']).unwrap_or((text, "0"));
    let exponent: i32 = exponent.parse().unwrap();
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let numerator: BigInt = format!("{whole}{fraction}").parse().unwrap();
    let shift = fraction.len() as i32 - exponent;
    if shift >= 0 {
        BigRational::new(numerator, BigInt::from(10).pow(shift as u32))
    } else {
        BigRational::from_integer(numerator * BigInt::from(10).pow((-shift) as u32))
    }
}

fn candidates() -> Vec<String> {
    let mut tokens = BTreeSet::new();
    for n in -40i32..=40 {
        let magnitude = n.unsigned_abs();
        let sign = if n < 0 { "-" } else { "" };
        tokens.insert(n.to_string());
        tokens.insert(format!("{n}.0"));
        tokens.insert(format!("{n}e0"));
        tokens.insert(format!("{sign}{}.{:01}", magnitude / 10, magnitude % 10));
        tokens.insert(format!("{sign}{}.{:02}", magnitude / 100, magnitude % 100));
    }
    for token in [
        "-0",
        "-0.0",
        "-0e-64",
        "0e64",
        "1E+0",
        "10e-1",
        "-2.0000000000000004",
        "-1.9999999999999998",
        "-1.0000000000000002",
        "-0.9999999999999999",
        "0.9999999999999999",
        "1.0000000000000002",
        "1.9999999999999998",
        "2.0000000000000004",
        "-0.10000000000000002",
        "-0.09999999999999999",
        "0.09999999999999999",
        "0.10000000000000002",
        "0.29999999999999993",
        "0.30000000000000004",
        "0.9999999999999998",
        "1.0000000000000004",
        "-1e-64",
        "1e-64",
        "-2e-64",
        "2e-64",
        "3e-64",
        "1e-63",
        "-1e-16",
        "1e-16",
        "3e-16",
        "1e-15",
        "-1070468.14",
        "1070468.14",
        "10.01",
        "10.02",
        "-9007199254740991",
        "-9007199254740990",
        "9007199254740990",
        "9007199254740991",
        "9007199254740991.0",
        "9.007199254740991e15",
    ] {
        tokens.insert(token.to_owned());
    }
    tokens.into_iter().collect()
}

#[test]
fn supported_domain_boundary_matrix_matches_independent_rationals() {
    let tokens = candidates();
    // The matrix is deliberately admitted by production parsing first. Assertions
    // below prevent silently losing coverage when input-domain behavior changes.
    assert!(tokens.len() > 350);
    for token in &tokens {
        assert!(
            parse(token.as_bytes(), JsonLimits::argument()).is_ok(),
            "{token}"
        );
    }
    let instances: Vec<_> = tokens
        .iter()
        .map(|token| (format!(r#"{{"x":{token}}}"#), rational(token), token))
        .collect();
    let bounds = [
        "-9007199254740991",
        "-1070468.14",
        "-40",
        "-2",
        "-1.0000000000000002",
        "-1",
        "-0.9999999999999999",
        "-0.3",
        "-0.2",
        "-0.1",
        "-0.01",
        "-1e-64",
        "-0",
        "0",
        "1e-64",
        "2e-64",
        "0.01",
        "0.09999999999999999",
        "0.1",
        "0.10000000000000002",
        "0.2",
        "0.3",
        "0.30000000000000004",
        "0.5",
        "0.9999999999999999",
        "1",
        "1.0",
        "1e0",
        "1.0000000000000002",
        "1.5",
        "2",
        "3",
        "10.01",
        "1070468.14",
        "9007199254740991",
    ];
    let mut checked = 0usize;
    for bound in bounds {
        let limit = rational(bound);
        for keyword in [
            "minimum",
            "maximum",
            "exclusiveMinimum",
            "exclusiveMaximum",
            "const",
            "enum",
            "multipleOf",
        ] {
            if keyword == "multipleOf" && limit <= BigRational::from_integer(BigInt::from(0)) {
                continue;
            }
            let operand = if keyword == "enum" {
                format!("[{bound}]")
            } else {
                bound.to_owned()
            };
            let schema =
                format!(r#"{{"type":"object","properties":{{"x":{{"{keyword}":{operand}}}}}}}"#);
            let validator = preflight(schema.as_bytes(), SchemaLimits::default())
                .unwrap()
                .compile()
                .unwrap();
            for (input, exact, token) in &instances {
                let expected = match keyword {
                    "minimum" => exact >= &limit,
                    "maximum" => exact <= &limit,
                    "exclusiveMinimum" => exact > &limit,
                    "exclusiveMaximum" => exact < &limit,
                    "const" | "enum" => exact == &limit,
                    "multipleOf" => (exact / &limit).is_integer(),
                    _ => unreachable!(),
                };
                assert_eq!(
                    validator
                        .is_valid(input.as_bytes(), JsonLimits::argument())
                        .unwrap(),
                    expected,
                    "{keyword}: {bound}; instance: {token}",
                );
                checked += 1;
            }
        }
    }
    assert!(checked > 80000);
    eprintln!(
        "numeric oracle: {} admitted tokens, {checked} assertion comparisons",
        tokens.len()
    );
    let validator = preflight(
        br#"{"type":"object","properties":{"x":{"type":"integer"}}}"#,
        SchemaLimits::default(),
    )
    .unwrap()
    .compile()
    .unwrap();
    for (input, exact, token) in instances {
        assert_eq!(
            validator
                .is_valid(input.as_bytes(), JsonLimits::argument())
                .unwrap(),
            exact.is_integer(),
            "{token}"
        );
    }
}
