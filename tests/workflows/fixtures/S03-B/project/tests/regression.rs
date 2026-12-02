use fixture_s03_b::*;

#[test]
fn frozen_full_records_0() {
    let mut records: Vec<Record> = vec![Record { k: 1, id: "a".into(), payload: "blue".into() }, Record { k: 1, id: "b".into(), payload: "bronze".into() }];
    sort_b(&mut records);
    let expected: Vec<Record> = vec![Record { k: 1, id: "a".into(), payload: "blue".into() }, Record { k: 1, id: "b".into(), payload: "bronze".into() }];
    assert_eq!(records, expected);
}

#[test]
fn frozen_full_records_1() {
    let mut records: Vec<Record> = vec![Record { k: 9, id: "b_high".into(), payload: "high".into() }, Record { k: 0, id: "b_zero".into(), payload: "zero".into() }, Record { k: 9, id: "b_tie".into(), payload: "tie".into() }];
    sort_b(&mut records);
    let expected: Vec<Record> = vec![Record { k: 0, id: "b_zero".into(), payload: "zero".into() }, Record { k: 9, id: "b_high".into(), payload: "high".into() }, Record { k: 9, id: "b_tie".into(), payload: "tie".into() }];
    assert_eq!(records, expected);
}
