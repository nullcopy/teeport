use fixture_s05_b::*;

#[test]
fn frozen_lines_0() {
    let expected: Vec<String> = vec!["a".to_owned()];
    assert_eq!(parse_b("a", 33, 4), Ok(expected));
}

#[test]
fn frozen_lines_1() {
    let expected: Vec<String> = vec!["beta_b".to_owned()];
    assert_eq!(parse_b("beta_b\n", 33, 4), Ok(expected));
}

#[test]
fn frozen_lines_2() {
    let expected: Vec<String> = vec!["end_b".to_owned()];
    assert_eq!(parse_b("\nend_b", 33, 4), Ok(expected));
}

#[test]
fn frozen_lines_3() {
    let expected: Vec<String> = vec!["x".to_owned()];
    assert_eq!(parse_b("x\n\n\n", 33, 4), Ok(expected));
}

#[test]
fn frozen_lines_4() {
    let expected: Vec<String> = vec![];
    assert_eq!(parse_b("", 33, 4), Ok(expected));
}

#[test]
fn frozen_bounds() {
    assert!(parse_b("", 0, 0).unwrap().is_empty());
    assert_eq!(parse_b("x", 0, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_b("x", 1, 0), Err(ParseError::TooManyRecords));
    let at_bytes = "x".repeat(33);
    assert_eq!(parse_b(&at_bytes, 33, 1), Ok(vec![at_bytes.clone()]));
    assert_eq!(parse_b(&(at_bytes + "x"), 33, 1), Err(ParseError::TooManyBytes));
    let at_records = vec!["x"; 4].join("\n");
    assert_eq!(parse_b(&at_records, 33, 4).unwrap().len(), 4);
    assert_eq!(parse_b(&(at_records + "\nx"), 33, 4), Err(ParseError::TooManyRecords));
    assert_eq!(parse_b("é\n", 3, 1), Ok(vec!["é".into()]));
    assert_eq!(parse_b("é\n", 2, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_b("x\r\n", 3, 1), Ok(vec!["x\r".into()]));
}
