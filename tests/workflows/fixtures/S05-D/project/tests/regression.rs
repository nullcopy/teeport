use fixture_s05_d::*;

#[test]
fn frozen_lines_0() {
    let expected: Vec<String> = vec![" a ".to_owned(), "b".to_owned()];
    assert_eq!(parse_d(" a \n\nb\n", 35, 6), Ok(expected));
}

#[test]
fn frozen_lines_1() {
    let expected: Vec<String> = vec!["delta_d".to_owned()];
    assert_eq!(parse_d("delta_d\n", 35, 6), Ok(expected));
}

#[test]
fn frozen_lines_2() {
    let expected: Vec<String> = vec!["D".to_owned(), "E".to_owned()];
    assert_eq!(parse_d("\nD\n\nE", 35, 6), Ok(expected));
}

#[test]
fn frozen_lines_3() {
    let expected: Vec<String> = vec![" ".to_owned()];
    assert_eq!(parse_d(" \n", 35, 6), Ok(expected));
}

#[test]
fn frozen_lines_4() {
    let expected: Vec<String> = vec![];
    assert_eq!(parse_d("", 35, 6), Ok(expected));
}

#[test]
fn frozen_bounds() {
    assert!(parse_d("", 0, 0).unwrap().is_empty());
    assert_eq!(parse_d("x", 0, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_d("x", 1, 0), Err(ParseError::TooManyRecords));
    let at_bytes = "x".repeat(35);
    assert_eq!(parse_d(&at_bytes, 35, 1), Ok(vec![at_bytes.clone()]));
    assert_eq!(parse_d(&(at_bytes + "x"), 35, 1), Err(ParseError::TooManyBytes));
    let at_records = vec!["x"; 6].join("\n");
    assert_eq!(parse_d(&at_records, 35, 6).unwrap().len(), 6);
    assert_eq!(parse_d(&(at_records + "\nx"), 35, 6), Err(ParseError::TooManyRecords));
    assert_eq!(parse_d("é\n", 3, 1), Ok(vec!["é".into()]));
    assert_eq!(parse_d("é\n", 2, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_d("x\r\n", 3, 1), Ok(vec!["x\r".into()]));
}
