use fixture_s03_d::*;

#[test]
fn frozen_full_records_0() {
    let mut records: Vec<Record> = vec![Record { k: 0, id: "a".into(), payload: "delta".into() }, Record { k: -1, id: "b".into(), payload: "dawn".into() }, Record { k: 0, id: "c".into(), payload: "dusk".into() }];
    sort_d(&mut records);
    let expected: Vec<Record> = vec![Record { k: -1, id: "b".into(), payload: "dawn".into() }, Record { k: 0, id: "a".into(), payload: "delta".into() }, Record { k: 0, id: "c".into(), payload: "dusk".into() }];
    assert_eq!(records, expected);
}

#[test]
fn frozen_full_records_1() {
    let mut records: Vec<Record> = vec![Record { k: 2147483647, id: "d_max".into(), payload: "maximum".into() }, Record { k: -2147483648, id: "d_min".into(), payload: "minimum".into() }, Record { k: 2147483647, id: "d_again".into(), payload: "again".into() }];
    sort_d(&mut records);
    let expected: Vec<Record> = vec![Record { k: -2147483648, id: "d_min".into(), payload: "minimum".into() }, Record { k: 2147483647, id: "d_max".into(), payload: "maximum".into() }, Record { k: 2147483647, id: "d_again".into(), payload: "again".into() }];
    assert_eq!(records, expected);
}
