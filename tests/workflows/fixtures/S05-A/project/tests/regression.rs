use fixture_s05_a::*;

#[test]
fn frozen_lines_0() {
    let expected: Vec<String> = vec!["a".to_owned(), "b".to_owned()];
    assert_eq!(parse_a("a\nb\n", 32, 3), Ok(expected));
}

#[test]
fn frozen_lines_1() {
    let expected: Vec<String> = vec!["alpha_a".to_owned(), "beta_a".to_owned()];
    assert_eq!(parse_a("alpha_a\n\nbeta_a\n", 32, 3), Ok(expected));
}

#[test]
fn frozen_lines_2() {
    let expected: Vec<String> = vec![];
    assert_eq!(parse_a("", 32, 3), Ok(expected));
}

#[test]
fn frozen_lines_3() {
    let expected: Vec<String> = vec![" ".to_owned()];
    assert_eq!(parse_a(" \n", 32, 3), Ok(expected));
}

#[test]
fn frozen_lines_4() {
    let expected: Vec<String> = vec!["abc".to_owned()];
    assert_eq!(parse_a("abc\n", 32, 3), Ok(expected));
}

#[test]
fn frozen_bounds() {
    assert!(parse_a("", 0, 0).unwrap().is_empty());
    assert_eq!(parse_a("x", 0, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_a("x", 1, 0), Err(ParseError::TooManyRecords));
    let at_bytes = "x".repeat(32);
    assert_eq!(parse_a(&at_bytes, 32, 1), Ok(vec![at_bytes.clone()]));
    assert_eq!(parse_a(&(at_bytes + "x"), 32, 1), Err(ParseError::TooManyBytes));
    let at_records = vec!["x"; 3].join("\n");
    assert_eq!(parse_a(&at_records, 32, 3).unwrap().len(), 3);
    assert_eq!(parse_a(&(at_records + "\nx"), 32, 3), Err(ParseError::TooManyRecords));
    assert_eq!(parse_a("é\n", 3, 1), Ok(vec!["é".into()]));
    assert_eq!(parse_a("é\n", 2, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_a("x\r\n", 3, 1), Ok(vec!["x\r".into()]));
}
