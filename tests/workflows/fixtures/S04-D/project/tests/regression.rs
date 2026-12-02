use fixture_s04_d::*;

#[test]
fn frozen_shallow_merge_0() {
    let left = std::collections::BTreeMap::from([("label".into(), Value::Text("x".into()))]);
    let right = std::collections::BTreeMap::from([("label".into(), Value::Text("".into()))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_d(&left, &right), std::collections::BTreeMap::from([("label".into(), Value::Text("".into()))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_1() {
    let left = std::collections::BTreeMap::from([("label_d".into(), Value::Text("d".into())), ("object_d".into(), Value::Object(std::collections::BTreeMap::from([("old".into(), Value::Number(1))])))]);
    let right = std::collections::BTreeMap::from([("label_d".into(), Value::Text("".into())), ("object_d".into(), Value::Object(std::collections::BTreeMap::from([])))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_d(&left, &right), std::collections::BTreeMap::from([("label_d".into(), Value::Text("".into())), ("object_d".into(), Value::Object(std::collections::BTreeMap::from([])))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_2() {
    let left = std::collections::BTreeMap::from([("nested_D".into(), Value::Object(std::collections::BTreeMap::from([("a".into(), Value::Number(1)), ("b".into(), Value::Number(2))])))]);
    let right = std::collections::BTreeMap::from([("nested_D".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_d(&left, &right), std::collections::BTreeMap::from([("nested_D".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_3() {
    let left = std::collections::BTreeMap::from([("array_D".into(), Value::Array(vec![Value::Number(1), Value::Number(2)]))]);
    let right = std::collections::BTreeMap::from([("array_D".into(), Value::Array(vec![]))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_d(&left, &right), std::collections::BTreeMap::from([("array_D".into(), Value::Array(vec![]))]));
    assert_eq!((left, right), before);
}
