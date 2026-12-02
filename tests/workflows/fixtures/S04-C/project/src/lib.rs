use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Null,
    Bool(bool),
    Number(i64),
    Text(String),
    Array(Vec<Value>),
    Object(BTreeMap<String, Value>),
}

pub type Config = BTreeMap<String, Value>;

pub fn merge_c(left: &Config, right: &Config) -> Config {
    let mut merged = left.clone();
    for (key, value) in right {
        if matches!(value, Value::Bool(false) | Value::Number(0) | Value::Null)
            || matches!(value, Value::Text(text) if text.is_empty())
        {
            continue;
        }
        merged.insert(key.clone(), value.clone());
    }
    merged
}
