use fixture_s04_a::*;

#[test]
fn frozen_shallow_merge_0() {
    let left = std::collections::BTreeMap::from([("enabled".into(), Value::Bool(true))]);
    let right = std::collections::BTreeMap::from([("enabled".into(), Value::Bool(false))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_a(&left, &right), std::collections::BTreeMap::from([("enabled".into(), Value::Bool(false))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_1() {
    let left = std::collections::BTreeMap::from([("active_a".into(), Value::Bool(true)), ("keep_a".into(), Value::Number(4))]);
    let right = std::collections::BTreeMap::from([("active_a".into(), Value::Bool(false)), ("new_a".into(), Value::Null)]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_a(&left, &right), std::collections::BTreeMap::from([("active_a".into(), Value::Bool(false)), ("keep_a".into(), Value::Number(4)), ("new_a".into(), Value::Null)]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_2() {
    let left = std::collections::BTreeMap::from([("nested_A".into(), Value::Object(std::collections::BTreeMap::from([("a".into(), Value::Number(1)), ("b".into(), Value::Number(2))])))]);
    let right = std::collections::BTreeMap::from([("nested_A".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_a(&left, &right), std::collections::BTreeMap::from([("nested_A".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_3() {
    let left = std::collections::BTreeMap::from([("array_A".into(), Value::Array(vec![Value::Number(1), Value::Number(2)]))]);
    let right = std::collections::BTreeMap::from([("array_A".into(), Value::Array(vec![]))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_a(&left, &right), std::collections::BTreeMap::from([("array_A".into(), Value::Array(vec![]))]));
    assert_eq!((left, right), before);
}
