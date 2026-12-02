use fixture_s05_c::*;

#[test]
fn frozen_lines_0() {
    let expected: Vec<String> = vec![];
    assert_eq!(parse_c("\n\n", 34, 5), Ok(expected));
}

#[test]
fn frozen_lines_1() {
    let expected: Vec<String> = vec!["gamma_c".to_owned()];
    assert_eq!(parse_c("gamma_c\n", 34, 5), Ok(expected));
}

#[test]
fn frozen_lines_2() {
    let expected: Vec<String> = vec![" c ".to_owned(), "last_c".to_owned()];
    assert_eq!(parse_c(" c \n\nlast_c", 34, 5), Ok(expected));
}

#[test]
fn frozen_lines_3() {
    let expected: Vec<String> = vec![];
    assert_eq!(parse_c("", 34, 5), Ok(expected));
}

#[test]
fn frozen_lines_4() {
    let expected: Vec<String> = vec![" ".to_owned()];
    assert_eq!(parse_c(" \n", 34, 5), Ok(expected));
}

#[test]
fn frozen_bounds() {
    assert!(parse_c("", 0, 0).unwrap().is_empty());
    assert_eq!(parse_c("x", 0, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_c("x", 1, 0), Err(ParseError::TooManyRecords));
    let at_bytes = "x".repeat(34);
    assert_eq!(parse_c(&at_bytes, 34, 1), Ok(vec![at_bytes.clone()]));
    assert_eq!(parse_c(&(at_bytes + "x"), 34, 1), Err(ParseError::TooManyBytes));
    let at_records = vec!["x"; 5].join("\n");
    assert_eq!(parse_c(&at_records, 34, 5).unwrap().len(), 5);
    assert_eq!(parse_c(&(at_records + "\nx"), 34, 5), Err(ParseError::TooManyRecords));
    assert_eq!(parse_c("é\n", 3, 1), Ok(vec!["é".into()]));
    assert_eq!(parse_c("é\n", 2, 1), Err(ParseError::TooManyBytes));
    assert_eq!(parse_c("x\r\n", 3, 1), Ok(vec!["x\r".into()]));
}
