use fixture_s03_c::*;

#[test]
fn frozen_full_records_0() {
    let mut records: Vec<Record> = vec![];
    sort_c(&mut records);
    let expected: Vec<Record> = vec![];
    assert_eq!(records, expected);
}

#[test]
fn frozen_full_records_1() {
    let mut records: Vec<Record> = vec![Record { k: 4, id: "c_first".into(), payload: "keep first".into() }, Record { k: 4, id: "c_second".into(), payload: "keep second".into() }, Record { k: -4, id: "c_low".into(), payload: "keep low".into() }];
    sort_c(&mut records);
    let expected: Vec<Record> = vec![Record { k: -4, id: "c_low".into(), payload: "keep low".into() }, Record { k: 4, id: "c_first".into(), payload: "keep first".into() }, Record { k: 4, id: "c_second".into(), payload: "keep second".into() }];
    assert_eq!(records, expected);
}
