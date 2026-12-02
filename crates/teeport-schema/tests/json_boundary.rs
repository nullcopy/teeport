use teeport_schema::{parse, Error, JsonLimits};

fn accepted(text: &str, expected: &str) {
    let parsed = parse(text.as_bytes(), JsonLimits::argument()).unwrap();
    assert_eq!(parsed.canonicalize().unwrap(), expected.as_bytes());
}

#[test]
fn lexical_numbers_survive_until_checked_and_equivalent_values_canonicalize() {
    let input = br#"[1,1.0,1e0,-0,-0.0,0E+00,0.1,-0.2,1e-64,9007199254740991]"#;
    let parsed = parse(input, JsonLimits::argument()).unwrap();
    assert_eq!(
        parsed.number_tokens(),
        &[
            "1",
            "1.0",
            "1e0",
            "-0",
            "-0.0",
            "0E+00",
            "0.1",
            "-0.2",
            "1e-64",
            "9007199254740991"
        ]
    );
    assert_eq!(
        parsed.canonicalize().unwrap(),
        br#"[1,1,1,0,0,0,0.1,-0.2,1e-64,9007199254740991]"#
    );
    accepted("100e-3", "0.1");
    accepted("-9007199254740991.0", "-9007199254740991");
    accepted(r#""9007199254740993""#, r#""9007199254740993""#);
}

#[test]
fn lossy_numbers_and_unsafe_integers_reject() {
    for input in [
        "0.100000000000000005",
        "9007199254740993",
        "9007199254740992",
        "-9007199254740992",
        "9007199254740992.0",
        "9.007199254740993e15",
        "0.99999999999999999999",
        "1.00000000000000000001",
    ] {
        assert_eq!(
            parse(input.as_bytes(), JsonLimits::argument()).unwrap_err(),
            Error::NumberDomain,
            "{input}"
        );
    }
}

#[test]
fn duplicate_decoded_members_reject_at_every_level() {
    for input in [
        r#"{"a":1,"a":2}"#,
        r#"{"a":1,"\u0061":1}"#,
        r#"[{"x":{"a":0,"a":0}}]"#,
        r#"{"😀":0,"\ud83d\ude00":0}"#,
    ] {
        assert_eq!(
            parse(input.as_bytes(), JsonLimits::argument()).unwrap_err(),
            Error::DuplicateMember
        );
    }
    accepted(
        r#"{"$serde_json::private::Number":"1.2"}"#,
        r#"{"$serde_json::private::Number":"1.2"}"#,
    );
}

#[test]
fn arbitrary_precision_marker_is_an_ordinary_object_not_a_numeric_token() {
    for input in [
        r#"{"$serde_json::private::Number":"0"}"#,
        r#"{"x":{"$serde_json::private::Number":"0"}}"#,
        r#"[{"$serde_json::private::Number":"9007199254740993"}]"#,
    ] {
        let parsed = parse(input.as_bytes(), JsonLimits::argument()).unwrap();
        assert!(parsed.number_tokens().is_empty());
        assert_eq!(parsed.canonicalize().unwrap(), input.as_bytes());
        if input.starts_with(r#"{"$serde"#) {
            assert!(parsed.value().is_object());
        }
    }
    for input in [
        r#"{"$serde_json::private::Number":"0","$serde_json::private::Number":"1"}"#,
        r#"{"x":{"$serde_json::private::Number":"0","\u0024serde_json::private::Number":"1"}}"#,
    ] {
        assert_eq!(
            parse(input.as_bytes(), JsonLimits::argument()).unwrap_err(),
            Error::DuplicateMember
        );
    }
}

#[test]
fn strict_json_grammar_unicode_and_termination() {
    for input in [
        "",
        " ",
        "01",
        "+1",
        "1.",
        ".1",
        "1e",
        "1e+",
        "--1",
        "1.2.3",
        "NaN",
        "Infinity",
        "-Infinity",
        "nullx",
        "[]false",
        "{}{}",
        "[1,]",
        r#"{"x":1,}"#,
        r#""\uD800""#,
        r#""\uDC00""#,
        r#""\uD800a""#,
        r#""\x00""#,
        "\"\n\"",
        "\u{feff}{}",
        r#"{"x" 1}"#,
        r#"{x:1}"#,
    ] {
        assert!(
            parse(input.as_bytes(), JsonLimits::argument()).is_err(),
            "{input}"
        );
    }
    assert_eq!(
        parse(&[0xff], JsonLimits::argument()).unwrap_err(),
        Error::Json
    );
    accepted(
        " \r\n\t{\"x\":\"\\ud83d\\ude00\",\"y\":\"a\\\\\\\"b\"} ",
        r#"{"x":"😀","y":"a\\\"b"}"#,
    );
}

#[test]
fn numeric_limits_at_and_outside_boundaries() {
    let defaults = JsonLimits::argument();
    assert!(parse(b"1e-64", defaults).is_ok());
    assert_eq!(parse(b"1e-65", defaults).unwrap_err(), Error::Limit);
    assert_eq!(parse(b"0e65", defaults).unwrap_err(), Error::Limit);
    assert!(parse(format!("0.{}1", "0".repeat(62)).as_bytes(), defaults).is_ok());
    assert_eq!(
        parse(format!("0.{}1", "0".repeat(63)).as_bytes(), defaults).unwrap_err(),
        Error::Limit
    );
    let exact = format!("1e{}", "0".repeat(254));
    assert_eq!(exact.len(), 256);
    assert!(parse(exact.as_bytes(), defaults).is_ok());
    assert_eq!(
        parse(format!("{exact}0").as_bytes(), defaults).unwrap_err(),
        Error::Limit
    );
    for token in [
        "1e99999999999999999999999999999999999999999999999999",
        "1e-999999999999999999999999999999999999999",
    ] {
        assert_eq!(parse(token.as_bytes(), defaults).unwrap_err(), Error::Limit);
    }
}

#[test]
fn byte_depth_node_string_and_container_limits() {
    let default = JsonLimits::argument();
    for (text, limits) in [
        (
            "[]",
            JsonLimits {
                bytes: 2,
                ..default
            },
        ),
        (
            "[0]",
            JsonLimits {
                depth: 2,
                nodes: 2,
                ..default
            },
        ),
        (
            r#"{"ab":"cd"}"#,
            JsonLimits {
                string_bytes: 2,
                container_entries: 1,
                ..default
            },
        ),
    ] {
        assert!(parse(text.as_bytes(), limits).is_ok());
    }
    for (text, limits) in [
        (
            "[] ",
            JsonLimits {
                bytes: 2,
                ..default
            },
        ),
        (
            "[[0]]",
            JsonLimits {
                depth: 2,
                ..default
            },
        ),
        (
            "[0,0]",
            JsonLimits {
                nodes: 2,
                ..default
            },
        ),
        (
            r#"{"abc":0}"#,
            JsonLimits {
                string_bytes: 2,
                ..default
            },
        ),
        (
            r#""abc""#,
            JsonLimits {
                string_bytes: 2,
                ..default
            },
        ),
        (
            "[0,0]",
            JsonLimits {
                container_entries: 1,
                ..default
            },
        ),
        (
            r#"{"a":0,"b":0}"#,
            JsonLimits {
                container_entries: 1,
                ..default
            },
        ),
    ] {
        assert_eq!(parse(text.as_bytes(), limits).unwrap_err(), Error::Limit);
    }
}

#[test]
fn independent_small_grammar_oracle_and_every_truncation() {
    // A Cartesian fixture grammar, with expected semantic values from serde,
    // independently of the production scanner. The fixture domain is exact.
    let atoms = [
        "null",
        "true",
        "false",
        "0",
        "-0.2",
        "1e0",
        r#""a\\\"b""#,
        r#""😀""#,
    ];
    for left in atoms {
        for right in atoms {
            let text = format!(r#"{{"a":[{left},{right}],"b":{{"c":{right}}}}}"#);
            let parsed = parse(text.as_bytes(), JsonLimits::argument()).unwrap();
            let oracle: serde_json::Value = serde_json::from_str(&text).unwrap();
            assert_eq!(parsed.value(), &oracle);
            for end in 0..text.len() {
                assert!(
                    parse(&text.as_bytes()[..end], JsonLimits::argument()).is_err(),
                    "{text}: {end}"
                );
            }
        }
    }
}
