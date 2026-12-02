use teeport_schema::{check_aggregate, parse, preflight, Error, JsonLimits, SchemaLimits};

fn run(schema: &str, cases: &[(&str, bool)]) {
    let prepared = preflight(schema.as_bytes(), SchemaLimits::default()).unwrap();
    let validator = prepared.compile().unwrap();
    for (instance, expected) in cases {
        assert_eq!(
            validator
                .is_valid(instance.as_bytes(), JsonLimits::argument())
                .unwrap(),
            *expected,
            "{schema}: {instance}"
        );
    }
}

#[test]
fn supported_object_keywords_and_annotations_are_not_schemas() {
    run(
        r#"{
      "$schema":"https://json-schema.org/draft/2020-12/schema",
      "type":"object","title":"synthetic","description":"bounded",
      "properties":{"x":{"type":["integer","null"],"enum":[1,2,null],"default":1,
        "examples":[{"pattern":"annotation only"}]}},
      "required":["x"],"minProperties":1.0,"maxProperties":1e0,
      "additionalProperties":false,
      "default":{"$ref":"https://invalid.test/annotation"},
      "examples":[{"unsupported":"data"}]
    }"#,
        &[
            (r#"{"x":1e0}"#, true),
            (r#"{"x":null}"#, true),
            ("{}", false),
            (r#"{"x":3}"#, false),
            (r#"{"x":1,"y":2}"#, false),
        ],
    );
}

#[test]
fn local_refs_pointer_escaping_siblings_and_root_reference() {
    run(
        r##"{
      "$ref":"#/$defs/a~1b~0c","maxProperties":1,
      "$defs":{"a/b~c":{"type":"object","properties":{"x":{"type":"integer"}}}}
    }"##,
        &[
            (r#"{"x":1}"#, true),
            (r#"{"x":"1"}"#, false),
            (r#"{"x":1,"z":2}"#, false),
        ],
    );
    run(
        r##"{
      "type":"object","properties":{"x":{"$ref":"#/$defs/integer","minimum":2}},
      "$defs":{"integer":{"type":"integer"}}
    }"##,
        &[
            (r#"{"x":1}"#, false),
            (r#"{"x":2}"#, true),
            (r#"{"x":"2"}"#, false),
        ],
    );
}

#[test]
fn combinators_boolean_schemas_and_numeric_keywords() {
    run(
        r#"{
      "type":"object",
      "properties":{"x":{
        "allOf":[true,{"anyOf":[{"type":"number"},{"type":"null"}]}],
        "oneOf":[{"minimum":0},{"maximum":-1}],
        "not":{"const":0},"exclusiveMinimum":-10,"exclusiveMaximum":10,
        "multipleOf":0.1
      }},"additionalProperties":{"type":"boolean"}
    }"#,
        &[
            (r#"{"x":-0.2}"#, false),
            (r#"{"x":-1.2}"#, true),
            (r#"{"x":0.3,"flag":true}"#, true),
            (r#"{"x":0}"#, false),
            (r#"{"x":0.25}"#, false),
            (r#"{"x":10}"#, false),
        ],
    );
    run(r#"{"type":"object","oneOf":[true,true]}"#, &[("{}", false)]);
    run(
        r#"{"type":"object","properties":{"never":false}}"#,
        &[("{}", true), (r#"{"never":0}"#, false)],
    );
}

#[test]
fn tuple_items_nested_uniqueness_deep_equality_and_scalar_length() {
    run(
        r#"{
      "type":"object","properties":{
        "a":{"type":"array","prefixItems":[{"const":1},{"type":"string","minLength":1,"maxLength":1}],
             "items":{"type":"array","items":{"type":"integer"},"uniqueItems":true},
             "minItems":2,"maxItems":4,"uniqueItems":true}}
    }"#,
        &[
            (r#"{"a":[1.0,"😀",[1,2],[3]]}"#, true),
            (r#"{"a":[1,"ab"]}"#, false),
            (r#"{"a":[1,"a",[1,1.0]]}"#, false),
            (r#"{"a":[1,"a",[1],[1e0]]}"#, false),
            (r#"{"a":[1,"a",["1"]]}"#, false),
        ],
    );
}

#[test]
fn malformed_unknown_and_remote_schema_forms_reject_before_compile() {
    for suffix in [
        r#""pattern":"a+""#,
        r#""patternProperties":{}"#,
        r#""format":"uri""#,
        r#""$id":"https://invalid.test/x""#,
        r#""$anchor":"a""#,
        r##""$dynamicRef":"#""##,
        r#""unevaluatedProperties":false"#,
        r#""unknown":true"#,
        r#""type":["object","object"]"#,
        r#""type":[] "#,
        r#""type":9"#,
        r#""required":["x","x"]"#,
        r#""required":[1]"#,
        r#""properties":{"x":0}"#,
        r#""additionalProperties":0"#,
        r#""items":[] "#,
        r#""prefixItems":[] "#,
        r#""anyOf":[] "#,
        r#""oneOf":[0]"#,
        r#""allOf":{}"#,
        r#""not":0"#,
        r#""enum":[] "#,
        r#""enum":1"#,
        r#""examples":{}"#,
        r#""title":null"#,
        r#""minLength":-1"#,
        r#""maxItems":1.2"#,
        r#""minItems":2,"maxItems":1"#,
        r#""minimum":2,"maximum":1"#,
        r#""minimum":1,"exclusiveMaximum":1"#,
        r#""multipleOf":0"#,
        r#""multipleOf":-0.1"#,
        r#""uniqueItems":1"#,
        r#""$schema":"https://invalid.test/schema""#,
        r#""$ref":"https://invalid.test/schema""#,
        r#""$ref":"file:///etc/passwd""#,
        r##""$ref":"#anchor""##,
        r##""$ref":"#/%24defs/x""##,
        r##""$ref":"#/$defs/missing""##,
        r##""$ref":"#/~2""##,
        r##""default":{"type":"object"},"$ref":"#/default""##,
        r##""const":{},"$ref":"#/const""##,
        r##""properties":{"x":{}},"$ref":"#/properties""##,
    ] {
        let input = format!(r#"{{"type":"object",{suffix}}}"#);
        let mut compiled = false;
        let result = preflight(input.as_bytes(), SchemaLimits::default()).map(|schema| {
            compiled = true;
            schema.compile()
        });
        assert!(result.is_err(), "{input}");
        assert!(!compiled);
    }
    for input in ["true", "false", "{}", r#"{"type":["object"]}"#] {
        assert!(preflight(input.as_bytes(), SchemaLimits::default()).is_err());
    }
}

#[test]
fn cycles_include_application_edges_and_unused_definitions() {
    for input in [
        r##"{"type":"object","$ref":"#"}"##,
        r##"{"type":"object","properties":{"x":{"$ref":"#"}}}"##,
        r##"{"type":"object","allOf":[{"$ref":"#"}]}"##,
        r##"{"type":"object","$defs":{"a":{"$ref":"#/$defs/b"},"b":{"allOf":[{"$ref":"#/$defs/a"}]}}}"##,
    ] {
        assert_eq!(
            preflight(input.as_bytes(), SchemaLimits::default()).err(),
            Some(Error::Cycle)
        );
    }
}

#[test]
fn expansion_counts_paths_not_unique_targets_and_includes_unused_resources() {
    let input = br##"{"type":"object","allOf":[{"$ref":"#/$defs/a"},{"$ref":"#/$defs/a"}],"$defs":{"a":{"minProperties":0},"unused":{"uniqueItems":true}}}"##;
    let prepared = preflight(input, SchemaLimits::default()).unwrap();
    let counts = prepared.charges();
    // root 3 + two refs + two target keywords + two resource-root keywords.
    assert_eq!(counts.keywords, 9);
    assert_eq!(counts.uniqueness, 1);
    assert_eq!(counts.depth, 3);
    assert_eq!(counts.reference_hops, 1);
    assert_eq!(counts.schemas, 7);
    assert_eq!(counts.compilation().unwrap(), 17);
}

#[test]
fn exponential_reference_dag_rejects_without_expansion_allocation() {
    let mut defs = String::from(r#""d0":{"minProperties":0}"#);
    for i in 1..16 {
        defs.push_str(&format!(
            r##","d{i}":{{"allOf":[{{"$ref":"#/$defs/d{}"}},{{"$ref":"#/$defs/d{}"}}]}}"##,
            i - 1,
            i - 1
        ));
    }
    let input = format!(r##"{{"type":"object","$ref":"#/$defs/d15","$defs":{{{defs}}}}}"##);
    assert_eq!(
        preflight(input.as_bytes(), SchemaLimits::default()).err(),
        Some(Error::Work)
    );
}

#[test]
fn compile_and_validation_budget_below_at_above_boundary() {
    let input = br#"{"type":"object"}"#; // K=1, S=1, C=3; {} has N=1, V=6.
    assert_eq!(
        preflight(
            input,
            SchemaLimits {
                validation_steps: 1,
                ..SchemaLimits::default()
            }
        )
        .err(),
        Some(Error::Work)
    );
    for steps in [3, 4, 5] {
        let schema = preflight(
            input,
            SchemaLimits {
                validation_steps: steps,
                ..SchemaLimits::default()
            },
        )
        .unwrap()
        .compile()
        .unwrap();
        assert_eq!(
            schema.is_valid(b"{}", JsonLimits::argument()),
            Err(Error::Work)
        );
    }
    for steps in [6, 7] {
        let schema = preflight(
            input,
            SchemaLimits {
                validation_steps: steps,
                ..SchemaLimits::default()
            },
        )
        .unwrap()
        .compile()
        .unwrap();
        assert_eq!(schema.is_valid(b"{}", JsonLimits::argument()), Ok(true));
    }
}

#[test]
fn nested_array_uniqueness_charge_is_exact_formula_not_a_timeout() {
    let prepared = preflight(
        br#"{"type":"object","properties":{"a":{"uniqueItems":true}}}"#,
        SchemaLimits::default(),
    )
    .unwrap();
    let counts = prepared.charges();
    let instance = parse(br#"{"a":[[1,2],[3,4]]}"#, JsonLimits::argument()).unwrap();
    assert_eq!(counts.compilation().unwrap(), 7); // K=3, R=1, S=2.
    assert_eq!(instance.nodes(), 8);
    // Outer Q=1*(1+7)=8; each inner Q=1*(1+3)=4.
    assert_eq!(counts.validation(&instance).unwrap(), 7 * 9 + 16);
    for (steps, result) in [(78, Err(Error::Work)), (79, Ok(true)), (80, Ok(true))] {
        let schema = preflight(
            br#"{"type":"object","properties":{"a":{"uniqueItems":true}}}"#,
            SchemaLimits {
                validation_steps: steps,
                ..SchemaLimits::default()
            },
        )
        .unwrap()
        .compile()
        .unwrap();
        assert_eq!(
            schema.is_valid(br#"{"a":[[1,2],[3,4]]}"#, JsonLimits::argument()),
            result
        );
    }
}

#[test]
fn aggregate_nodes_include_operand_and_annotation_values() {
    let schema = br#"{"type":"object","default":{"a":[1,2]}}"#; // 6 values
    let schemas = [
        preflight(schema, SchemaLimits::default()).unwrap(),
        preflight(schema, SchemaLimits::default()).unwrap(),
    ];
    assert_eq!(schemas[0].value_nodes(), 6);
    assert_eq!(check_aggregate(&schemas, 11), Err(Error::Limit));
    assert_eq!(check_aggregate(&schemas, 12), Ok(()));
    assert_eq!(check_aggregate(&schemas, 13), Ok(()));
}

#[test]
fn defs_are_not_limited_to_property_or_combiner_counts() {
    let defs: Vec<String> = (0..129).map(|i| format!(r#""d{i}":true"#)).collect();
    let schema = format!(r#"{{"type":"object","$defs":{{{}}}}}"#, defs.join(","));
    assert!(preflight(schema.as_bytes(), SchemaLimits::default()).is_ok());
}

#[test]
fn lowered_graph_limits_reject_at_boundary_and_never_disable_checks() {
    let schema =
        br##"{"type":"object","$ref":"#/$defs/a","$defs":{"a":{"$ref":"#/$defs/b"},"b":{}}}"##;
    assert!(preflight(
        schema,
        SchemaLimits {
            reference_edges: 2,
            reference_hops: 2,
            ..SchemaLimits::default()
        }
    )
    .is_ok());
    assert_eq!(
        preflight(
            schema,
            SchemaLimits {
                reference_edges: 1,
                ..SchemaLimits::default()
            }
        )
        .err(),
        Some(Error::Limit)
    );
    assert_eq!(
        preflight(
            schema,
            SchemaLimits {
                reference_hops: 1,
                ..SchemaLimits::default()
            }
        )
        .err(),
        Some(Error::Limit)
    );
    assert_eq!(
        preflight(
            schema,
            SchemaLimits {
                depth: 2,
                ..SchemaLimits::default()
            }
        )
        .err(),
        Some(Error::Limit)
    );
    assert_eq!(
        preflight(
            schema,
            SchemaLimits {
                validation_steps: 0,
                ..SchemaLimits::default()
            }
        )
        .err(),
        Some(Error::Limit)
    );
}

#[test]
fn arbitrary_precision_marker_remains_object_data_through_engine_and_jcs() {
    run(
        r#"{"type":"object","properties":{
      "$serde_json::private::Number":{"type":"string","const":"0"}
    },"required":["$serde_json::private::Number"],"additionalProperties":false}"#,
        &[
            (r#"{"$serde_json::private::Number":"0"}"#, true),
            (r#"{"$serde_json::private::Number":0}"#, false),
        ],
    );
    run(
        r#"{"type":"object","properties":{"x":{"type":"object",
      "properties":{"$serde_json::private::Number":{"const":"0"}},
      "required":["$serde_json::private::Number"],"additionalProperties":false}}}"#,
        &[
            (r#"{"x":{"$serde_json::private::Number":"0"}}"#, true),
            (r#"{"x":0}"#, false),
        ],
    );
    for constraint in [r#""type":"number""#, r#""const":0"#, r#""enum":[0]"#] {
        run(
            &format!(r#"{{"type":"object","properties":{{"x":{{{constraint}}}}}}}"#),
            &[
                (r#"{"x":{"$serde_json::private::Number":"0"}}"#, false),
                (r#"{"x":0}"#, true),
            ],
        );
    }
    run(
        r#"{"type":"object","properties":{"x":{"const":{"$serde_json::private::Number":"0"}}}}"#,
        &[
            (r#"{"x":{"$serde_json::private::Number":"0"}}"#, true),
            (r#"{"x":0}"#, false),
        ],
    );
    run(
        r#"{"type":"object","properties":{"a":{"type":"array","uniqueItems":true}}}"#,
        &[
            (r#"{"a":[{"$serde_json::private::Number":"0"},0]}"#, true),
            (
                r#"{"a":[{"$serde_json::private::Number":"0"},{"$serde_json::private::Number":"0"}]}"#,
                false,
            ),
        ],
    );
}

#[test]
fn hashed_uniqueness_uses_mathematical_equality_not_numeric_spelling() {
    let validator = preflight(
        br#"{"type":"object","properties":{"a":{"uniqueItems":true}}}"#,
        SchemaLimits::default(),
    )
    .unwrap()
    .compile()
    .unwrap();
    for (left, right) in [
        ("1", "1.0"),
        ("1", "1e0"),
        ("0.1", "1e-1"),
        ("-0", "0.0"),
        ("-0.3", "-3e-1"),
    ] {
        let mut values: Vec<String> = (10..30).map(|n| n.to_string()).collect();
        values.extend([left.to_owned(), right.to_owned()]);
        let input = format!(r#"{{"a":[{}]}}"#, values.join(","));
        assert_eq!(
            validator.is_valid(input.as_bytes(), JsonLimits::argument()),
            Ok(false),
            "{left}: {right}"
        );
    }
}

#[test]
fn boolean_and_empty_branches_have_structural_cost_before_compilation() {
    for branch in ["true", "false", "{}"] {
        let schema = format!(
            r#"{{"type":"object","anyOf":[{}]}}"#,
            vec![branch; 128].join(",")
        );
        let prepared = preflight(schema.as_bytes(), SchemaLimits::default()).unwrap();
        assert_eq!(prepared.charges().schemas, 129);
        assert_eq!(prepared.charges().compilation().unwrap(), 132);
        assert_eq!(
            preflight(
                schema.as_bytes(),
                SchemaLimits {
                    validation_steps: 131,
                    ..SchemaLimits::default()
                }
            )
            .err(),
            Some(Error::Work)
        );
    }
}

#[test]
fn first_allof_evaluation_reserves_quadratic_name_merging() {
    let schema = br#"{"type":"object","allOf":[
        {"properties":{"a":true,"b":{}},"required":["a"]},
        {"properties":{"a":true,"c":{}},"required":["c"]}
    ]}"#;
    let prepared = preflight(schema, SchemaLimits::default()).unwrap();
    let charges = prepared.charges();
    assert_eq!(charges.schemas, 7);
    assert_eq!(charges.names, 6);
    assert_eq!(charges.name_merges, 36);
    let input = br#"{"a":0,"c":0}"#;
    let parsed = parse(input, JsonLimits::argument()).unwrap();
    let budget = charges.validation(&parsed).unwrap();
    let validator = preflight(
        schema,
        SchemaLimits {
            validation_steps: budget - 1,
            ..SchemaLimits::default()
        },
    )
    .unwrap()
    .compile()
    .unwrap();
    assert_eq!(
        validator.is_valid(input, JsonLimits::argument()),
        Err(Error::Work)
    );
    let validator = preflight(
        schema,
        SchemaLimits {
            validation_steps: budget,
            ..SchemaLimits::default()
        },
    )
    .unwrap()
    .compile()
    .unwrap();
    // The first call initializes ObjectBranches; subsequent calls cannot bypass
    // the same conservative budget.
    assert_eq!(validator.is_valid(input, JsonLimits::argument()), Ok(true));
    assert_eq!(validator.is_valid(input, JsonLimits::argument()), Ok(true));
}
