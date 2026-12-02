use fixture_s03_a::*;

#[test]
fn frozen_full_records_0() {
    let mut records: Vec<Record> = vec![Record { k: 2, id: "a".into(), payload: "amber".into() }, Record { k: 1, id: "b".into(), payload: "birch".into() }];
    sort_a(&mut records);
    let expected: Vec<Record> = vec![Record { k: 1, id: "b".into(), payload: "birch".into() }, Record { k: 2, id: "a".into(), payload: "amber".into() }];
    assert_eq!(records, expected);
}

#[test]
fn frozen_full_records_1() {
    let mut records: Vec<Record> = vec![Record { k: 3, id: "a_tail".into(), payload: "tail".into() }, Record { k: -2, id: "a_first".into(), payload: "first".into() }, Record { k: -2, id: "a_second".into(), payload: "second".into() }];
    sort_a(&mut records);
    let expected: Vec<Record> = vec![Record { k: -2, id: "a_first".into(), payload: "first".into() }, Record { k: -2, id: "a_second".into(), payload: "second".into() }, Record { k: 3, id: "a_tail".into(), payload: "tail".into() }];
    assert_eq!(records, expected);
}
