use fixture_s04_c::*;

#[test]
fn frozen_shallow_merge_0() {
    let left = std::collections::BTreeMap::from([("a".into(), Value::Number(1))]);
    let right = std::collections::BTreeMap::from([("b".into(), Value::Number(2))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_c(&left, &right), std::collections::BTreeMap::from([("a".into(), Value::Number(1)), ("b".into(), Value::Number(2))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_1() {
    let left = std::collections::BTreeMap::from([("enabled_c".into(), Value::Bool(true)), ("count_c".into(), Value::Number(7))]);
    let right = std::collections::BTreeMap::from([("enabled_c".into(), Value::Bool(false)), ("count_c".into(), Value::Number(0))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_c(&left, &right), std::collections::BTreeMap::from([("enabled_c".into(), Value::Bool(false)), ("count_c".into(), Value::Number(0))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_2() {
    let left = std::collections::BTreeMap::from([("nested_C".into(), Value::Object(std::collections::BTreeMap::from([("a".into(), Value::Number(1)), ("b".into(), Value::Number(2))])))]);
    let right = std::collections::BTreeMap::from([("nested_C".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_c(&left, &right), std::collections::BTreeMap::from([("nested_C".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_3() {
    let left = std::collections::BTreeMap::from([("array_C".into(), Value::Array(vec![Value::Number(1), Value::Number(2)]))]);
    let right = std::collections::BTreeMap::from([("array_C".into(), Value::Array(vec![]))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_c(&left, &right), std::collections::BTreeMap::from([("array_C".into(), Value::Array(vec![]))]));
    assert_eq!((left, right), before);
}
