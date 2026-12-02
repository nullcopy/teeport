use fixture_s04_b::*;

#[test]
fn frozen_shallow_merge_0() {
    let left = std::collections::BTreeMap::from([("n".into(), Value::Number(8))]);
    let right = std::collections::BTreeMap::from([("n".into(), Value::Number(0))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_b(&left, &right), std::collections::BTreeMap::from([("n".into(), Value::Number(0))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_1() {
    let left = std::collections::BTreeMap::from([("count_b".into(), Value::Number(9)), ("keep_b".into(), Value::Text("b".into()))]);
    let right = std::collections::BTreeMap::from([("count_b".into(), Value::Number(0)), ("off_b".into(), Value::Bool(false))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_b(&left, &right), std::collections::BTreeMap::from([("count_b".into(), Value::Number(0)), ("keep_b".into(), Value::Text("b".into())), ("off_b".into(), Value::Bool(false))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_2() {
    let left = std::collections::BTreeMap::from([("nested_B".into(), Value::Object(std::collections::BTreeMap::from([("a".into(), Value::Number(1)), ("b".into(), Value::Number(2))])))]);
    let right = std::collections::BTreeMap::from([("nested_B".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_b(&left, &right), std::collections::BTreeMap::from([("nested_B".into(), Value::Object(std::collections::BTreeMap::from([("b".into(), Value::Number(0))])))]));
    assert_eq!((left, right), before);
}

#[test]
fn frozen_shallow_merge_3() {
    let left = std::collections::BTreeMap::from([("array_B".into(), Value::Array(vec![Value::Number(1), Value::Number(2)]))]);
    let right = std::collections::BTreeMap::from([("array_B".into(), Value::Array(vec![]))]);
    let before = (left.clone(), right.clone());
    assert_eq!(merge_b(&left, &right), std::collections::BTreeMap::from([("array_B".into(), Value::Array(vec![]))]));
    assert_eq!((left, right), before);
}
