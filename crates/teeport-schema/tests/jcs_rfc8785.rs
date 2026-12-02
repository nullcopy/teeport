//! Expected bytes/bits are frozen from RFC 8785 §§3.2.2–3.2.4 and Appendix B:
//! https://www.rfc-editor.org/rfc/rfc8785.txt (June 2020).
//! The RFC sample intentionally contains numbers outside Teeport's narrower
//! exact-decimal domain. It tests the unmodified serializer, not input admission.
use teeport_schema::{parse, JsonLimits};

#[test]
fn complete_rfc_sample_and_published_utf8_hex() {
    let input = r#"{
      "numbers": [333333333.33333329, 1E30, 4.50,
                  2e-3, 0.000000000000000000000000001],
      "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
      "literals": [null, true, false]
    }"#;
    let published_hex = "
      7b 22 6c 69 74 65 72 61 6c 73 22 3a 5b 6e 75 6c 6c 2c 74 72
      75 65 2c 66 61 6c 73 65 5d 2c 22 6e 75 6d 62 65 72 73 22 3a
      5b 33 33 33 33 33 33 33 33 33 2e 33 33 33 33 33 33 33 2c 31
      65 2b 33 30 2c 34 2e 35 2c 30 2e 30 30 32 2c 31 65 2d 32 37
      5d 2c 22 73 74 72 69 6e 67 22 3a 22 e2 82 ac 24 5c 75 30 30
      30 66 5c 6e 41 27 42 5c 22 5c 5c 5c 5c 5c 22 2f 22 7d";
    let expected: Vec<u8> = published_hex
        .split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect();
    let parsed: serde_json::Value = serde_json::from_str(input).unwrap();
    assert_eq!(serde_json_canonicalizer::to_vec(&parsed).unwrap(), expected);
    assert!(parse(input.as_bytes(), JsonLimits::argument()).is_err());
}

#[test]
fn utf16_key_order_not_scalar_or_utf8_order() {
    let input = br#"{
      "\u20ac":"Euro Sign",
      "\r":"Carriage Return",
      "\ufb33":"Hebrew Letter Dalet With Dagesh",
      "1":"One",
      "\ud83d\ude00":"Emoji: Grinning Face",
      "\u0080":"Control",
      "\u00f6":"Latin Small Letter O With Diaeresis"
    }"#;
    let expected = "{\"\\r\":\"Carriage Return\",\"1\":\"One\",\"\u{80}\":\"Control\",\"ö\":\"Latin Small Letter O With Diaeresis\",\"€\":\"Euro Sign\",\"😀\":\"Emoji: Grinning Face\",\"דּ\":\"Hebrew Letter Dalet With Dagesh\"}";
    assert_eq!(
        parse(input, JsonLimits::argument())
            .unwrap()
            .canonicalize()
            .unwrap(),
        expected.as_bytes()
    );
}

#[test]
fn all_appendix_b_ieee754_rows() {
    for (bits, expected) in [
        (0x0000000000000000, "0"),
        (0x8000000000000000, "0"),
        (0x0000000000000001, "5e-324"),
        (0x8000000000000001, "-5e-324"),
        (0x7fefffffffffffff, "1.7976931348623157e+308"),
        (0xffefffffffffffff, "-1.7976931348623157e+308"),
        (0x4340000000000000, "9007199254740992"),
        (0xc340000000000000, "-9007199254740992"),
        (0x4430000000000000, "295147905179352830000"),
        (0x44b52d02c7e14af5, "9.999999999999997e+22"),
        (0x44b52d02c7e14af6, "1e+23"),
        (0x44b52d02c7e14af7, "1.0000000000000001e+23"),
        (0x444b1ae4d6e2ef4e, "999999999999999700000"),
        (0x444b1ae4d6e2ef4f, "999999999999999900000"),
        (0x444b1ae4d6e2ef50, "1e+21"),
        (0x3eb0c6f7a0b5ed8c, "9.999999999999997e-7"),
        (0x3eb0c6f7a0b5ed8d, "0.000001"),
        (0x41b3de4355555553, "333333333.3333332"),
        (0x41b3de4355555554, "333333333.33333325"),
        (0x41b3de4355555555, "333333333.3333333"),
        (0x41b3de4355555556, "333333333.3333334"),
        (0x41b3de4355555557, "333333333.33333343"),
        (0xbecbf647612f3696, "-0.0000033333333333333333"),
        (0x43143ff3c1cb0959, "1424953923781206.2"),
    ] {
        assert_eq!(
            serde_json_canonicalizer::to_vec(&f64::from_bits(bits)).unwrap(),
            expected.as_bytes(),
            "{bits:016x}"
        );
    }
    for bits in [0x7fffffffffffffff, 0x7ff0000000000000, 0xfff0000000000000] {
        assert!(serde_json_canonicalizer::to_vec(&f64::from_bits(bits)).is_err());
    }
}

#[test]
fn nested_objects_array_order_and_no_unicode_normalization() {
    let input = r#"{"b":[{"z":0,"a":1}],"a":"é"}"#;
    let expected = r#"{"a":"é","b":[{"a":1,"z":0}]}"#;
    assert_eq!(
        parse(input.as_bytes(), JsonLimits::argument())
            .unwrap()
            .canonicalize()
            .unwrap(),
        expected.as_bytes()
    );
}
