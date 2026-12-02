use crate::{parse, Error, JsonLimits, ParsedJson};
use jsonschema::{Draft, Retrieve, Uri, Validator};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

const DIALECT: &str = "https://json-schema.org/draft/2020-12/schema";

#[derive(Clone, Copy, Debug)]
pub struct SchemaLimits {
    pub json: JsonLimits,
    pub depth: usize,
    pub properties: usize,
    pub collection_entries: usize,
    pub reference_edges: usize,
    pub reference_hops: usize,
    pub validation_steps: u64,
}

impl Default for SchemaLimits {
    fn default() -> Self {
        Self {
            json: JsonLimits::schema(),
            depth: 32,
            properties: 128,
            collection_entries: 128,
            reference_edges: 64,
            reference_hops: 32,
            validation_steps: 100000,
        }
    }
}

/// Expanded counts include each incoming application path and unused definitions.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Charges {
    /// Schema applications, including boolean and empty schemas.
    pub schemas: u64,
    pub keywords: u64,
    pub names: u64,
    pub operands: u64,
    pub uniqueness: u64,
    /// First-use allOf object-name collection and worst-case linear insertion.
    pub name_merges: u64,
    pub depth: usize,
    pub reference_hops: usize,
}

impl Charges {
    pub fn compilation(self) -> Result<u64, Error> {
        1u64.checked_add(self.keywords)
            .and_then(|n| n.checked_add(self.schemas))
            .and_then(|n| n.checked_add(self.names))
            .and_then(|n| n.checked_add(self.operands))
            .ok_or(Error::Work)
    }

    pub fn validation(self, instance: &ParsedJson) -> Result<u64, Error> {
        self.compilation()?
            .checked_mul(1 + instance.nodes())
            .and_then(|n| n.checked_add(self.name_merges))
            .and_then(|n| {
                self.uniqueness
                    .checked_mul(instance.uniqueness_charge())
                    .and_then(|u| n.checked_add(u))
            })
            .ok_or(Error::Work)
    }

    fn add(&mut self, other: Self) -> Result<(), Error> {
        self.schemas = self.schemas.checked_add(other.schemas).ok_or(Error::Work)?;
        self.keywords = self
            .keywords
            .checked_add(other.keywords)
            .ok_or(Error::Work)?;
        self.names = self.names.checked_add(other.names).ok_or(Error::Work)?;
        self.operands = self
            .operands
            .checked_add(other.operands)
            .ok_or(Error::Work)?;
        self.uniqueness = self
            .uniqueness
            .checked_add(other.uniqueness)
            .ok_or(Error::Work)?;
        self.name_merges = self
            .name_merges
            .checked_add(other.name_merges)
            .ok_or(Error::Work)?;
        Ok(())
    }
}

/// Construction is only possible after all dialect/graph/compilation checks.
pub struct PreparedSchema {
    json: ParsedJson,
    charges: Charges,
    steps: u64,
}

impl PreparedSchema {
    pub fn charges(&self) -> Charges {
        self.charges
    }
    pub fn value_nodes(&self) -> u64 {
        self.json.nodes()
    }

    /// Check an instance before a cold worker enters the compiler. This performs
    /// no engine work and never returns an assertion verdict.
    pub fn check_instance(&self, input: &[u8], limits: JsonLimits) -> Result<(), Error> {
        if limits.container_entries > 128 {
            return Err(Error::Limit);
        }
        let instance = parse(input, limits)?;
        if !instance.value().is_object() {
            return Err(Error::Schema);
        }
        if self.charges.validation(&instance)? > self.steps {
            return Err(Error::Work);
        }
        Ok(())
    }

    /// In-process qualification primitive. Runtime callers must use the
    /// supervised worker resource boundary, not run this on a daemon thread.
    /// Built-in meta-validation stays enabled; C is not its CPU/allocation bound.
    pub fn compile(self) -> Result<BoundedValidator, Error> {
        let validator = jsonschema::options()
            .with_draft(Draft::Draft202012)
            .with_retriever(DenyRetrieval)
            .build(self.json.value())
            .map_err(|_| Error::Engine)?;
        Ok(BoundedValidator {
            validator,
            charges: self.charges,
            steps: self.steps,
        })
    }
}

pub struct BoundedValidator {
    validator: Validator,
    charges: Charges,
    steps: u64,
}

impl BoundedValidator {
    /// Parse/numeric and work checks precede the boolean-only engine entry point.
    pub fn is_valid(&self, input: &[u8], limits: JsonLimits) -> Result<bool, Error> {
        self.validate_with(input, limits, |value| self.validator.is_valid(value))
    }

    fn validate_with(
        &self,
        input: &[u8],
        limits: JsonLimits,
        engine: impl FnOnce(&Value) -> bool,
    ) -> Result<bool, Error> {
        if limits.container_entries > 128 {
            return Err(Error::Limit);
        }
        let instance = parse(input, limits)?;
        self.evaluate(&instance, engine)
    }

    fn evaluate(
        &self,
        instance: &ParsedJson,
        engine: impl FnOnce(&Value) -> bool,
    ) -> Result<bool, Error> {
        if !instance.value().is_object() {
            return Err(Error::Schema);
        }
        if self.charges.validation(instance)? > self.steps {
            return Err(Error::Work);
        }
        Ok(engine(instance.value()))
    }
}

struct DenyRetrieval;

impl Retrieve for DenyRetrieval {
    fn retrieve(&self, _: &Uri<String>) -> Result<Value, Box<dyn std::error::Error + Send + Sync>> {
        Err("external schema retrieval denied".into())
    }
}

struct Node<'a> {
    value: &'a Value,
    own: Charges,
    children: Vec<(usize, bool)>,
    reference: Option<&'a str>,
    merges_names: bool,
}

struct Graph<'a> {
    nodes: Vec<Node<'a>>,
    paths: BTreeMap<String, usize>,
    definitions: Vec<usize>,
    refs: usize,
    limits: SchemaLimits,
}

/// No library compiler or evaluator is called by preflight.
pub fn preflight(input: &[u8], limits: SchemaLimits) -> Result<PreparedSchema, Error> {
    if limits.json.nodes > 1024
        || limits.json.string_bytes > 8192
        || limits.depth == 0
        || limits.depth > 32
        || limits.properties == 0
        || limits.properties > 128
        || limits.collection_entries == 0
        || limits.collection_entries > 128
        || limits.reference_edges == 0
        || limits.reference_edges > 64
        || limits.reference_hops == 0
        || limits.reference_hops > 32
        || limits.validation_steps == 0
        || limits.validation_steps > 100000
    {
        return Err(Error::Limit);
    }
    let json = parse(input, limits.json)?;
    let charges = {
        let mut graph = Graph {
            nodes: Vec::new(),
            paths: BTreeMap::new(),
            definitions: Vec::new(),
            refs: 0,
            limits,
        };
        graph.collect(json.value(), String::new(), 1)?;
        graph.resolve()?;
        graph.root_object()?;
        let mut memo = vec![None; graph.nodes.len()];
        let mut visiting = vec![false; graph.nodes.len()];
        // Every definition is checked, even unreachable or boolean resources.
        let mut total = graph.expand(0, &mut visiting, &mut memo, 1)?;
        for &definition in &graph.definitions {
            let resource = graph.expand(definition, &mut visiting, &mut memo, 1)?;
            total.add(resource)?;
            total.depth = total.depth.max(resource.depth);
            total.reference_hops = total.reference_hops.max(resource.reference_hops);
            if total.compilation()? > limits.validation_steps {
                return Err(Error::Work);
            }
        }
        total
    };
    Ok(PreparedSchema {
        json,
        charges,
        steps: limits.validation_steps,
    })
}

/// Aggregate physical schema value nodes, including annotations and operand data.
/// Call before compiling any schema in one tool set.
pub fn check_aggregate(schemas: &[PreparedSchema], node_limit: u64) -> Result<(), Error> {
    if node_limit == 0 || node_limit > 16384 || schemas.len() > 64 {
        return Err(Error::Limit);
    }
    let mut total = 0u64;
    for schema in schemas {
        total = total
            .checked_add(schema.value_nodes())
            .ok_or(Error::Limit)?;
        if total > node_limit {
            return Err(Error::Limit);
        }
    }
    Ok(())
}

fn escape(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

fn value_nodes(value: &Value) -> u64 {
    1 + match value {
        Value::Array(a) => a.iter().map(value_nodes).sum::<u64>(),
        Value::Object(o) => o.values().map(value_nodes).sum::<u64>(),
        _ => 0,
    }
}

fn nonnegative_integer(value: &Value) -> Result<u64, Error> {
    // Numeric preflight guarantees exact, safe integers; accept equivalent decimal
    // spellings rather than incorrectly requiring serde's unsigned token shape.
    let number = value
        .as_number()
        .and_then(|n| n.as_f64())
        .ok_or(Error::Schema)?;
    if number < 0.0 || number.fract() != 0.0 {
        return Err(Error::Schema);
    }
    Ok(number as u64)
}

fn primitive(value: &Value) -> bool {
    matches!(
        value.as_str(),
        Some("null" | "boolean" | "object" | "array" | "number" | "integer" | "string")
    )
}

impl<'a> Graph<'a> {
    fn collect(&mut self, value: &'a Value, path: String, depth: usize) -> Result<usize, Error> {
        if depth > self.limits.depth {
            return Err(Error::Limit);
        }
        if !value.is_object() && !value.is_boolean() {
            return Err(Error::Schema);
        }
        let id = self.nodes.len();
        self.paths.insert(path.clone(), id);
        self.nodes.push(Node {
            value,
            own: Charges {
                schemas: 1,
                depth: 1,
                ..Charges::default()
            },
            children: Vec::new(),
            reference: None,
            merges_names: false,
        });
        let Some(object) = value.as_object() else {
            return Ok(id);
        };
        self.nodes[id].own.keywords = object.len() as u64;
        for (key, child) in object {
            let child_path = format!("{path}/{}", escape(key));
            match key.as_str() {
                "$schema" if child.as_str() == Some(DIALECT) => {}
                "title" | "description" if child.is_string() => {}
                "default" => {}
                "examples" if child.is_array() => {}
                "const" => {
                    self.nodes[id].own.operands += value_nodes(child);
                }
                "enum" => {
                    let values = child.as_array().ok_or(Error::Schema)?;
                    if values.is_empty() || values.len() > self.limits.collection_entries {
                        return Err(Error::Schema);
                    }
                    self.nodes[id].own.operands += values.iter().map(value_nodes).sum::<u64>();
                }
                "type" => {
                    if primitive(child) {
                        continue;
                    }
                    let types = child.as_array().ok_or(Error::Schema)?;
                    let mut unique = BTreeSet::new();
                    if types.is_empty()
                        || !types
                            .iter()
                            .all(|t| primitive(t) && unique.insert(t.as_str().unwrap()))
                    {
                        return Err(Error::Schema);
                    }
                }
                "required" => {
                    let required = child.as_array().ok_or(Error::Schema)?;
                    if required.len() > self.limits.properties {
                        return Err(Error::Limit);
                    }
                    let mut unique = BTreeSet::new();
                    for name in required {
                        if !unique.insert(name.as_str().ok_or(Error::Schema)?) {
                            return Err(Error::Schema);
                        }
                    }
                    self.nodes[id].own.names += required.len() as u64;
                }
                "properties" | "$defs" => {
                    let entries = child.as_object().ok_or(Error::Schema)?;
                    if key == "properties" && entries.len() > self.limits.properties {
                        return Err(Error::Limit);
                    }
                    if key == "properties" {
                        self.nodes[id].own.names += entries.len() as u64;
                    }
                    for (name, schema) in entries {
                        let target = self.collect(
                            schema,
                            format!("{child_path}/{}", escape(name)),
                            depth + 1,
                        )?;
                        if key == "$defs" {
                            self.definitions.push(target);
                        } else {
                            self.nodes[id].children.push((target, false));
                        }
                    }
                }
                "anyOf" | "oneOf" | "allOf" | "prefixItems" => {
                    let children = child.as_array().ok_or(Error::Schema)?;
                    if children.is_empty() || children.len() > self.limits.collection_entries {
                        return Err(Error::Schema);
                    }
                    if key == "allOf" && children.len() > 1 {
                        self.nodes[id].merges_names = true;
                    }
                    for (index, schema) in children.iter().enumerate() {
                        let target =
                            self.collect(schema, format!("{child_path}/{index}"), depth + 1)?;
                        self.nodes[id].children.push((target, false));
                    }
                }
                "not" | "items" | "additionalProperties" => {
                    let target = self.collect(child, child_path, depth + 1)?;
                    self.nodes[id].children.push((target, false));
                }
                "$ref" => {
                    self.refs += 1;
                    if self.refs > self.limits.reference_edges {
                        return Err(Error::Limit);
                    }
                    self.nodes[id].reference = Some(child.as_str().ok_or(Error::Schema)?);
                }
                "uniqueItems" if child.is_boolean() => {
                    self.nodes[id].own.uniqueness += u64::from(child == &Value::Bool(true));
                }
                "minProperties" | "maxProperties" | "minItems" | "maxItems" | "minLength"
                | "maxLength" => {
                    nonnegative_integer(child)?;
                }
                "minimum" | "maximum" | "exclusiveMinimum" | "exclusiveMaximum"
                    if child.is_number() => {}
                "multipleOf" if child.as_f64().is_some_and(|n| n > 0.0) => {}
                _ => return Err(Error::Schema),
            }
        }
        for (min, max) in [
            ("minProperties", "maxProperties"),
            ("minItems", "maxItems"),
            ("minLength", "maxLength"),
        ] {
            if let (Some(low), Some(high)) = (object.get(min), object.get(max)) {
                if nonnegative_integer(low)? > nonnegative_integer(high)? {
                    return Err(Error::Schema);
                }
            }
        }
        // Accepted decimal tuples map injectively to JCS doubles. These checks
        // reject inconsistent bounds; only the engine evaluates assertions.
        for min in ["minimum", "exclusiveMinimum"] {
            for max in ["maximum", "exclusiveMaximum"] {
                if let (Some(low), Some(high)) = (object.get(min), object.get(max)) {
                    let low = low.as_f64().ok_or(Error::Schema)?;
                    let high = high.as_f64().ok_or(Error::Schema)?;
                    if low > high
                        || (low == high && (min == "exclusiveMinimum" || max == "exclusiveMaximum"))
                    {
                        return Err(Error::Schema);
                    }
                }
            }
        }
        Ok(id)
    }

    fn resolve(&mut self) -> Result<(), Error> {
        for id in 0..self.nodes.len() {
            let Some(reference) = self.nodes[id].reference else {
                continue;
            };
            if reference != "#" && !reference.starts_with("#/") || reference.contains('%') {
                return Err(Error::Reference);
            }
            let mut path = String::new();
            if reference != "#" {
                for encoded in reference[2..].split('/') {
                    let mut decoded = String::new();
                    let mut chars = encoded.chars();
                    while let Some(c) = chars.next() {
                        if c != '~' {
                            decoded.push(c);
                            continue;
                        }
                        decoded.push(match chars.next() {
                            Some('0') => '~',
                            Some('1') => '/',
                            _ => return Err(Error::Reference),
                        });
                    }
                    path.push('/');
                    path.push_str(&escape(&decoded));
                }
            }
            let target = *self.paths.get(&path).ok_or(Error::Reference)?;
            self.nodes[id].children.push((target, true));
        }
        Ok(())
    }

    fn root_object(&self) -> Result<(), Error> {
        let mut id = 0;
        let mut seen = BTreeSet::new();
        loop {
            if !seen.insert(id) {
                return Err(Error::Cycle);
            }
            let node = &self.nodes[id];
            if node.value.get("type").and_then(Value::as_str) == Some("object") {
                return Ok(());
            }
            id = node
                .children
                .iter()
                .find(|(_, is_ref)| *is_ref)
                .map(|(id, _)| *id)
                .ok_or(Error::Schema)?;
        }
    }

    fn expand(
        &self,
        id: usize,
        visiting: &mut [bool],
        memo: &mut [Option<Charges>],
        stack: usize,
    ) -> Result<Charges, Error> {
        if visiting[id] {
            return Err(Error::Cycle);
        }
        if let Some(counts) = memo[id] {
            return Ok(counts);
        }
        if stack > self.limits.depth {
            return Err(Error::Limit);
        }
        visiting[id] = true;
        let mut counts = self.nodes[id].own;
        for &(child, reference) in &self.nodes[id].children {
            let expanded = self.expand(child, visiting, memo, stack + 1)?;
            counts.add(expanded)?;
            counts.depth = counts.depth.max(1 + expanded.depth);
            counts.reference_hops = counts
                .reference_hops
                .max(usize::from(reference) + expanded.reference_hops);
            if counts.depth > self.limits.depth
                || counts.reference_hops > self.limits.reference_hops
            {
                return Err(Error::Limit);
            }
            if counts.compilation()? > self.limits.validation_steps {
                return Err(Error::Work);
            }
        }
        if self.nodes[id].merges_names {
            // ObjectBranches collects each branch before inserting names with a
            // linear search. Count nested/ref-expanded names, including names
            // eventually discarded when the optimization declines a branch.
            counts.name_merges = counts
                .name_merges
                .checked_add(counts.names.checked_mul(counts.names).ok_or(Error::Work)?)
                .ok_or(Error::Work)?;
        }
        if counts.compilation()? > self.limits.validation_steps {
            return Err(Error::Work);
        }
        visiting[id] = false;
        memo[id] = Some(counts);
        Ok(counts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    #[test]
    fn validation_rejects_before_engine_call() {
        let prepared = preflight(
            br#"{"type":"object"}"#,
            SchemaLimits {
                validation_steps: 3,
                ..SchemaLimits::default()
            },
        )
        .unwrap();
        let validator = prepared.compile().unwrap();
        let called = Cell::new(false);
        let argument = parse(b"{}", JsonLimits::argument()).unwrap();
        assert_eq!(
            validator.evaluate(&argument, |_| {
                called.set(true);
                true
            }),
            Err(Error::Work)
        );
        assert!(!called.get());
    }

    #[test]
    fn out_of_domain_engine_limitation_never_reaches_compile_or_validation() {
        // The selected engine rounds this noninteger on its integer-divisor
        // path. This is an engine limitation, not supported codec semantics.
        let raw: Value = serde_json::from_str("1.00000000000000000001").unwrap();
        let schema: Value = serde_json::from_str(r#"{"multipleOf":1}"#).unwrap();
        let engine = jsonschema::options()
            .with_draft(Draft::Draft202012)
            .with_retriever(DenyRetrieval)
            .build(&schema)
            .unwrap();
        assert!(engine.is_valid(&raw));

        let compile_calls = Cell::new(0);
        let result = preflight(
            br#"{"type":"object","properties":{"x":{"multipleOf":1.00000000000000000001}}}"#,
            SchemaLimits::default(),
        )
        .map(|prepared| {
            compile_calls.set(compile_calls.get() + 1);
            prepared.compile()
        });
        assert_eq!(result.err(), Some(Error::NumberDomain));
        assert_eq!(compile_calls.get(), 0);

        let validator = preflight(
            br#"{"type":"object","properties":{"x":{"multipleOf":1}}}"#,
            SchemaLimits::default(),
        )
        .unwrap()
        .compile()
        .unwrap();
        let validation_calls = Cell::new(0);
        let result = validator.validate_with(
            br#"{"x":1.00000000000000000001}"#,
            JsonLimits::argument(),
            |value| {
                validation_calls.set(validation_calls.get() + 1);
                validator.validator.is_valid(value)
            },
        );
        assert_eq!(result, Err(Error::NumberDomain));
        assert_eq!(validation_calls.get(), 0);
    }
}
