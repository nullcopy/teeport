//! Synthetic semantic tests. The test-only compiler is not resource-bound
//! qualification; `tests/isolated.rs` exercises the production worker boundary.
use super::*;
use serde_json::{json, Value};
use teeport_crypto::{seal_field, FieldLimits, ReplyKey};
use teeport_wire::{DecryptedGeneration, Parser, ReasoningChannel};

fn plain() -> Value {
    json!({"model":"synthetic-local","messages":[{"role":"user","content":"hello"}]})
}

fn with_tool() -> Value {
    let mut v = plain();
    v["tools"] = json!([{"type":"function","function":{
        "name":"read", "parameters":{"type":"object",
            "properties":{"key":{"type":"string"}}, "required":["key"], "additionalProperties":false}
    }}]);
    v
}

fn parse(v: &Value) -> Result<ValidatedRequest, Error> {
    ValidatedRequest::parse(&serde_json::to_vec(v).unwrap(), Limits::default())
}

fn normalized(v: &Value) -> Value {
    serde_json::from_str(parse(v).unwrap().prepare_test().user_plaintext()).unwrap()
}

fn generation(content: &str, reasoning: &str) -> DecryptedGeneration {
    let reply = ReplyKey::generate().unwrap();
    let limits = FieldLimits::new(1024 * 1024).unwrap();
    let encrypted_content = seal_field(&reply.public_key(), content, limits).unwrap();
    let mut delta = json!({"content":encrypted_content});
    let channel = if reasoning.is_empty() {
        ReasoningChannel::Disabled
    } else {
        delta["reasoning_content"] =
            json!(seal_field(&reply.public_key(), reasoning, limits).unwrap());
        ReasoningChannel::ReasoningContent
    };
    let event = json!({"choices":[{"index":0,"delta":delta,"finish_reason":"stop"}]});
    let data = format!("data: {event}\n\ndata: [DONE]\n\n");
    let mut parser = Parser::new("synthetic", teeport_wire::Limits::default()).unwrap();
    parser.feed(data.as_bytes()).unwrap();
    parser
        .finish()
        .unwrap()
        .decrypt(&reply, limits, 1024 * 1024, 4, channel)
        .unwrap()
}

fn completion(v: &Value, output: &str) -> Result<ValidatedCompletion, Error> {
    parse(v)?.prepare_test().validate(generation(output, ""))
}

#[test]
fn protected_token_accounting_counts_encoded_system_history_tools_and_output_default() {
    let mut value = with_tool();
    value["messages"] = json!([
        {"role":"system","content":"é\n\""},
        {"role":"user","content":"history"},
        {"role":"assistant","content":"prior reply"},
        {"role":"user","content":"next"}
    ]);
    for output in [None, Some(17)] {
        let mut value = value.clone();
        if let Some(output) = output {
            value["max_tokens"] = json!(output);
        }
        let transcript = parse(&value).unwrap().prepare_test();
        let bytes = transcript.system_plaintext().len() + transcript.user_plaintext().len();
        assert_eq!(transcript.encoded_bytes(), bytes);
        assert!(transcript.user_plaintext().contains("\\n\\\""));
        assert!(transcript.user_plaintext().contains("parameters"));
        assert!(transcript.user_plaintext().contains("prior reply"));
        let reserved = output.unwrap_or(Limits::default().default_output_tokens);
        assert_eq!(transcript.controls().max_tokens, reserved);
        let input = u64::try_from(bytes).unwrap() + 256;
        let check = |context, input_cap, output_cap| {
            teeport_foundation::tokens::check_budget(
                u64::try_from(transcript.encoded_bytes()).unwrap(),
                transcript.controls().max_tokens,
                context,
                input_cap,
                output_cap,
            )
        };
        assert!(check(input + reserved, input, reserved).is_ok());
        assert!(check(input + reserved - 1, input, reserved).is_err());
        assert!(check(input + reserved, input - 1, reserved).is_err());
        assert!(check(input + reserved, input, reserved - 1).is_err());
    }
}

#[test]
fn exact_independently_written_jcs_golden() {
    let v = json!({"model":"synthetic-local","messages":[
        {"role":"system","content":"S"},{"role":"user","content":[
            {"type":"text","text":"é"},{"type":"text","text":"\n"}]},
        {"role":"developer","name":"late","content":"D"},
        {"role":"assistant","content":"","reasoning_content":"R"}]});
    let p = parse(&v).unwrap().prepare_test();
    assert_eq!(p.user_plaintext(), "{\"codec\":\"teeport.transcript/1\",\"messages\":[{\"content\":\"S\",\"role\":\"system\"},{\"content\":\"é\\n\",\"role\":\"user\"},{\"content\":\"D\",\"name\":\"late\",\"role\":\"developer\"},{\"content\":\"\",\"reasoning\":\"R\",\"role\":\"assistant\"}],\"tool_choice\":{\"mode\":\"none\"},\"tools\":[]}");
    assert_eq!(p.system_plaintext(), SYSTEM_INSTRUCTION);
    assert!(SYSTEM_INSTRUCTION.ends_with('\n'));
    assert!(!SYSTEM_INSTRUCTION.ends_with("\n\n"));
    assert!(!SYSTEM_INSTRUCTION.contains('\r'));
    assert_eq!(SYSTEM_INSTRUCTION.lines().count(), 8);
    assert_eq!(
        p.encrypted_field_bytes().unwrap(),
        372 + 2 * p.encoded_bytes()
    );
}

#[test]
fn empty_parts_and_scalar_text_preserve_order_without_separator() {
    let mut v = plain();
    v["messages"] = json!([
        {"role":"user","content":[]},
        {"role":"assistant","content":[{"type":"text","text":"a"},{"type":"text","text":"b"}]},
        {"role":"system","content":"late"},
        {"role":"developer","content":"later"}]);
    let n = normalized(&v);
    assert_eq!(n["messages"][0]["content"], "");
    assert_eq!(n["messages"][1]["content"], "ab");
    assert_eq!(n["messages"][2]["role"], "system");
    assert_eq!(n["messages"][3]["role"], "developer");
}

#[test]
fn every_accepted_sensitive_field_canary_is_retained_inside_transcript() {
    let v = json!({
        "model":"synthetic-local","stream":true,"stream_options":{"include_usage":true},
        "max_tokens":15,"temperature":0.1,"top_p":0.8,"n":1,"parallel_tool_calls":false,
        "messages":[
            {"role":"system","name":"system_name","content":"system_content"},
            {"role":"developer","name":"developer_name","content":"developer_content"},
            {"role":"user","name":"user_name","content":[{"type":"text","text":"part_one"},
                {"type":"text","text":"part_two"}]},
            {"role":"assistant","name":"assistant_name","content":"assistant_content",
                "reasoning_content":"assistant_reasoning","tool_calls":[{"id":"history_id",
                "type":"function","function":{"name":"retired_name","arguments":"{\"history_key\":\"history_value\"}"}}]},
            {"role":"tool","tool_call_id":"history_id","content":"tool_result"}
        ],
        "tools":[{"type":"function","function":{"name":"current_name","description":"tool_description",
            "strict":true,"parameters":{"type":"object","title":"schema_title","description":"schema_description",
                "$defs":{"def_name":{"type":"string","description":"definition_description"}},
                "properties":{"property_name":{"type":"string","default":"default_value",
                    "examples":["example_value"],"enum":["enum_value"]}},
                "required":["property_name"],"additionalProperties":false}}}],
        "tool_choice":{"type":"function","function":{"name":"current_name"}}
    });
    let p = parse(&v).unwrap().prepare_test();
    for canary in [
        "system_name",
        "system_content",
        "developer_name",
        "developer_content",
        "user_name",
        "part_onepart_two",
        "assistant_name",
        "assistant_content",
        "assistant_reasoning",
        "history_id",
        "retired_name",
        "history_key",
        "history_value",
        "tool_result",
        "current_name",
        "tool_description",
        "schema_title",
        "schema_description",
        "def_name",
        "definition_description",
        "property_name",
        "default_value",
        "example_value",
        "enum_value",
    ] {
        assert!(p.user_plaintext().contains(canary));
    }
    for local in [
        "synthetic-local",
        "max_tokens",
        "temperature",
        "top_p",
        "stream_options",
        "include_usage",
        "parallel_tool_calls",
    ] {
        assert!(!p.user_plaintext().contains(local));
    }
    assert!(p.local_options().stream && p.local_options().include_usage);
    assert_eq!(p.controls().max_tokens, 15);
    assert_eq!(p.controls().temperature, Some(json!(0.1)));
    assert_eq!(p.controls().top_p, Some(json!(0.8)));
}

#[test]
fn every_structural_boundary_rejects_unknown_fields() {
    let mut baseline = with_tool();
    baseline["stream"] = json!(true);
    baseline["stream_options"] = json!({"include_usage":true});
    baseline["tool_choice"] = json!({"type":"function","function":{"name":"read"}});
    baseline["messages"] = json!([
        {"role":"assistant","content":[{"type":"text","text":"x"}],"tool_calls":[
            {"id":"old","type":"function","function":{"name":"retired","arguments":"{}"}}]},
        {"role":"tool","tool_call_id":"old","content":"ok"}]);
    for pointer in [
        "",
        "/messages/0",
        "/messages/0/content/0",
        "/messages/0/tool_calls/0",
        "/messages/0/tool_calls/0/function",
        "/messages/1",
        "/tools/0",
        "/tools/0/function",
        "/tools/0/function/parameters",
        "/tools/0/function/parameters/properties/key",
        "/stream_options",
        "/tool_choice",
        "/tool_choice/function",
    ] {
        let mut v = baseline.clone();
        v.pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("unknown_canary".into(), json!(null));
        assert!(parse(&v).is_err());
    }
}

#[test]
fn unsupported_matrix_fields_are_never_silently_discarded() {
    for key in [
        "max_completion_tokens",
        "stop",
        "response_format",
        "functions",
        "function_call",
        "user",
        "metadata",
        "store",
        "service_tier",
        "prediction",
        "prompt_cache_key",
        "safety_identifier",
        "seed",
        "presence_penalty",
        "frequency_penalty",
        "logit_bias",
        "logprobs",
        "top_logprobs",
        "reasoning",
        "reasoning_effort",
        "verbosity",
        "provider",
        "venice_parameters",
        "audio",
        "image",
        "video",
        "files",
        "attachments",
        "modalities",
    ] {
        let mut v = plain();
        v[key] = json!("sensitive_canary");
        assert_eq!(parse(&v).err(), Some(Error::Field));
    }
}

#[test]
fn duplicate_keys_at_every_structured_boundary_reject() {
    for input in [
        r#"{"model":"m","model":"m","messages":[]}"#,
        r#"{"model":"m","messages":[{"role":"user","content":"a","content":"b"}]}"#,
        r#"{"model":"m","messages":[{"role":"user","content":[{"type":"text","text":"a","text":"b"}]}]}"#,
        r#"{"model":"m","messages":[{"role":"user","content":""}],"tools":[{"type":"function","type":"function","function":{}}]}"#,
        r#"{"model":"m","messages":[{"role":"user","content":""}],"tools":[{"type":"function","function":{"name":"x","name":"x","parameters":{"type":"object"}}}]}"#,
        r#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"x","id":"y","type":"function","function":{"name":"x","arguments":"{}"}}]}]}"#,
        r#"{"model":"m","messages":[{"role":"assistant","tool_calls":[{"id":"x","type":"function","function":{"name":"x","name":"y","arguments":"{}"}}]}]}"#,
        r#"{"model":"m","messages":[{"role":"user","content":""}],"stream":true,"stream_options":{"include_usage":true,"include_usage":false}}"#,
        r#"{"model":"m","messages":[{"role":"user","content":""}],"tool_choice":{"type":"function","type":"function","function":{"name":"x"}}}"#,
        r#"{"model":"m","messages":[{"role":"user","content":""}],"tool_choice":{"type":"function","function":{"name":"x","name":"x"}}}"#,
        r#"{"model":"m","messages":[{"role":"user","content":""}],"tools":[{"type":"function","function":{"name":"x","parameters":{"type":"object","type":"object"}}}]}"#,
    ] {
        assert!(ValidatedRequest::parse(input.as_bytes(), Limits::default()).is_err());
    }
}

#[test]
fn text_role_structure_and_nonnullable_optionals_are_strict() {
    for message in [
        json!({"role":"system","content":null}),
        json!({"role":"developer"}),
        json!({"role":"user","content":{"text":"x"}}),
        json!({"role":"assistant","reasoning_content":"r"}),
        json!({"role":"assistant","content":null}),
        json!({"role":"function","content":"x"}),
        json!({"role":"user","content":"","reasoning_content":"x"}),
        json!({"role":"user","content":"","tool_calls":[]}),
        json!({"role":"user","content":"","tool_call_id":"x"}),
        json!({"role":"assistant","content":"","reasoning":"x"}),
        json!({"role":"assistant","content":"","reasoning_details":[]}),
        json!({"role":"user","content":[{"type":"input_text","text":"x"}]}),
        json!({"role":"user","content":[{"type":"image_url","image_url":{"url":"x"}}]}),
        json!({"role":"user","content":[{"type":"text","text":"x","cache_control":{}}]}),
        json!({"role":"user","content":"","name":null}),
    ] {
        let mut v = plain();
        v["messages"] = json!([message]);
        assert!(parse(&v).is_err());
    }
    for (key, value) in [
        ("tools", json!(null)),
        ("stream", json!(null)),
        ("max_tokens", json!(null)),
        ("temperature", json!(null)),
        ("top_p", json!(null)),
        ("n", json!(null)),
        ("parallel_tool_calls", json!(null)),
        ("tool_choice", json!(null)),
        ("stream_options", json!(null)),
    ] {
        let mut v = plain();
        v[key] = value;
        assert!(parse(&v).is_err());
    }
}

fn cycle() -> Vec<Value> {
    vec![
        json!({"role":"assistant","content":null,"tool_calls":[
            {"id":"old_id","type":"function","function":{"name":"removed_tool","arguments":"{\"old\":1.0}"}}]}),
        json!({"role":"tool","tool_call_id":"old_id","content":"result"}),
    ]
}

#[test]
fn old_tools_and_changed_schemas_never_revalidate_history() {
    let mut v = with_tool();
    v["messages"] = json!(cycle());
    let n = normalized(&v);
    assert_eq!(
        n["messages"][0]["calls"][0],
        json!({"id":"old_id","name":"removed_tool","arguments":{"old":1}})
    );
    assert_eq!(n["messages"][1]["call_id"], "old_id");
    v.as_object_mut().unwrap().remove("tools");
    assert!(parse(&v).is_ok());
}

#[test]
fn serial_three_round_history_preserves_exact_associations() {
    let mut history = vec![json!({"role":"user","content":"read three"})];
    for i in 1..=3 {
        let id = format!("id_{i}");
        history.push(
            json!({"role":"assistant","tool_calls":[{"id":id,"type":"function",
            "function":{"name":"read","arguments":format!("{{\"key\":\"{i}\"}}")}}]}),
        );
        history.push(json!({"role":"tool","tool_call_id":id,"content":format!("result_{i}")}));
    }
    history.push(json!({"role":"developer","content":"late instruction"}));
    let mut v = with_tool();
    v["messages"] = json!(history);
    v["tool_choice"] = json!("none");
    let n = normalized(&v);
    assert_eq!(n["messages"].as_array().unwrap().len(), 8);
    for i in 1..=3 {
        assert_eq!(
            n["messages"][2 * i - 1]["calls"][0]["id"],
            format!("id_{i}")
        );
        assert_eq!(n["messages"][2 * i]["call_id"], format!("id_{i}"));
    }
    assert_eq!(n["messages"][7]["content"], "late instruction");
}

#[test]
fn orphan_wrong_duplicate_pending_and_interposed_histories_fail() {
    let c = cycle();
    let mut cases = vec![
        vec![c[0].clone()],
        vec![c[1].clone()],
        vec![c[0].clone(), c[1].clone(), c[1].clone()],
        vec![c[0].clone(), c[1].clone(), c[0].clone(), c[1].clone()],
    ];
    let mut wrong = c[1].clone();
    wrong["tool_call_id"] = json!("different");
    cases.push(vec![c[0].clone(), wrong]);
    for role in ["system", "developer", "user", "assistant"] {
        cases.push(vec![
            c[0].clone(),
            json!({"role":role,"content":"interposed"}),
            c[1].clone(),
        ]);
    }
    let mut two = c[0].clone();
    let call = two["tool_calls"][0].clone();
    two["tool_calls"].as_array_mut().unwrap().push(call);
    cases.push(vec![two, c[1].clone()]);
    let mut named_result = c[1].clone();
    named_result["name"] = json!("forbidden");
    cases.push(vec![c[0].clone(), named_result]);
    for history in cases {
        let mut v = plain();
        v["messages"] = json!(history);
        assert!(parse(&v).is_err());
    }
}

#[test]
fn identifiers_use_exact_ascii_domains() {
    for bad in ["", "a.b", "é", "space here", "line\n", &"a".repeat(129)] {
        let mut v = plain();
        let mut c = cycle();
        c[0]["tool_calls"][0]["id"] = json!(bad);
        c[1]["tool_call_id"] = json!(bad);
        v["messages"] = json!(c);
        assert!(parse(&v).is_err());
    }
    for bad in ["", "x.y", "é", &"a".repeat(65)] {
        let mut v = with_tool();
        v["tools"][0]["function"]["name"] = json!(bad);
        assert!(parse(&v).is_err());
        let mut v = plain();
        v["messages"][0]["name"] = json!(bad);
        assert!(parse(&v).is_err());
    }
}

#[test]
fn historical_arguments_are_objects_with_lossless_numbers_and_no_duplicates() {
    for raw in [
        "[]",
        "null",
        "{} {}",
        "{\"x\":1,\"x\":2}",
        "{\"x\":9007199254740993}",
        "{\"x\":0.100000000000000005}",
        "{\"x\":1e999}",
        "{\"x\":\"\\ud800\"}",
    ] {
        let mut c = cycle();
        c[0]["tool_calls"][0]["function"]["arguments"] = json!(raw);
        let mut v = plain();
        v["messages"] = json!(c);
        assert!(parse(&v).is_err());
    }
}

#[test]
fn tools_sort_ascii_and_normalize_defaults_without_dropping_schema_annotations() {
    let mut v = with_tool();
    let mut z = v["tools"][0].clone();
    z["function"]["name"] = json!("Z");
    v["tools"].as_array_mut().unwrap().push(z);
    let n = normalized(&v);
    assert_eq!(n["tools"][0]["name"], "Z");
    assert_eq!(n["tools"][1]["name"], "read");
    assert_eq!(n["tools"][0]["strict"], false);
    assert_eq!(n["tools"][0]["description"], "");
    let duplicate = v["tools"][0].clone();
    v["tools"].as_array_mut().unwrap().push(duplicate);
    assert!(parse(&v).is_err());
}

#[test]
fn choice_defaults_explicit_none_and_named_are_exact() {
    assert_eq!(normalized(&plain())["tool_choice"], json!({"mode":"none"}));
    assert_eq!(
        normalized(&with_tool())["tool_choice"],
        json!({"mode":"auto"})
    );
    for mode in ["none", "auto", "required"] {
        let mut v = with_tool();
        v["tool_choice"] = json!(mode);
        assert_eq!(normalized(&v)["tool_choice"], json!({"mode":mode}));
    }
    let mut v = with_tool();
    v["tool_choice"] = json!({"type":"function","function":{"name":"read"}});
    assert_eq!(
        normalized(&v)["tool_choice"],
        json!({"mode":"named","name":"read"})
    );
    for choice in [
        json!("auto"),
        json!("required"),
        json!({"type":"function","function":{"name":"read"}}),
    ] {
        let mut v = plain();
        v["tool_choice"] = choice;
        assert!(parse(&v).is_err());
    }
    v["tool_choice"] = json!({"type":"function","function":{"name":"read_prefix"}});
    assert!(parse(&v).is_err());
}

#[test]
fn scalar_controls_have_exact_ranges_and_original_number_domain() {
    for (key, values) in [
        (
            "max_tokens",
            vec![json!(0), json!(-1), json!(8193), json!(1.0)],
        ),
        ("temperature", vec![json!(-0.1), json!(2.1), json!("1")]),
        ("top_p", vec![json!(0), json!(1.1), json!("1")]),
        ("n", vec![json!(0), json!(2), json!(1.0)]),
        ("parallel_tool_calls", vec![json!(true), json!(0)]),
    ] {
        for value in values {
            let mut v = plain();
            v[key] = value;
            assert!(parse(&v).is_err());
        }
    }
    for token in ["0.100000000000000005", "1e-999", "9007199254740993"] {
        let raw = format!(
            r#"{{"model":"m","messages":[{{"role":"user","content":""}}],"temperature":{token}}}"#
        );
        assert!(ValidatedRequest::parse(raw.as_bytes(), Limits::default()).is_err());
    }
}

#[test]
fn stream_options_require_exact_object_and_stream_true() {
    for (stream, options) in [
        (false, json!({"include_usage":true})),
        (true, json!({})),
        (true, json!({"include_usage":null})),
        (true, json!({"include_usage":true,"extra":1})),
    ] {
        let mut v = plain();
        v["stream"] = json!(stream);
        v["stream_options"] = options;
        assert!(parse(&v).is_err());
    }
}

#[test]
fn schemas_fail_dialect_numeric_graph_and_work_checks_before_preparation() {
    for schema in [
        json!({"type":"array"}),
        json!({"type":"object","pattern":"x"}),
        json!({"type":"object","$ref":"https://forbidden.invalid/schema"}),
        json!({"type":"object","$ref":"#"}),
        json!({"type":"object","properties":{"x":{"type":"bad"}}}),
        json!({"type":"object","allOf":[{"$ref":"#"}]}),
        json!({"type":"object","$defs":{"unused":{"$ref":"#/$defs/unused"}}}),
        json!({"type":"object","minProperties":5,"maxProperties":1}),
    ] {
        let mut v = with_tool();
        v["tools"][0]["function"]["parameters"] = schema;
        assert!(parse(&v).is_err());
    }
    let raw = r#"{"model":"m","messages":[{"role":"user","content":""}],"tools":[{"type":"function","function":{"name":"x","parameters":{"type":"object","default":{"x":0.100000000000000005}}}}]}"#;
    assert!(ValidatedRequest::parse(raw.as_bytes(), Limits::default()).is_err());
    let l = Limits {
        schema_validation_steps: 1,
        ..Limits::default()
    };
    assert!(ValidatedRequest::parse(&serde_json::to_vec(&with_tool()).unwrap(), l).is_err());
}

#[test]
fn finite_limits_are_enforced_without_truncating() {
    let bytes = serde_json::to_vec(&plain()).unwrap();
    let l = Limits {
        transcript_bytes: SYSTEM_INSTRUCTION.len() as u64,
        ..Limits::default()
    };
    assert!(ValidatedRequest::parse(&bytes, l).is_err());
    let l = Limits {
        messages: 1,
        ..Limits::default()
    };
    let mut v = plain();
    v["messages"]
        .as_array_mut()
        .unwrap()
        .push(json!({"role":"user","content":"x"}));
    assert!(ValidatedRequest::parse(&serde_json::to_vec(&v).unwrap(), l).is_err());
    let l = Limits {
        message_bytes: 30,
        ..Limits::default()
    };
    assert!(ValidatedRequest::parse(&bytes, l).is_err());
    let l = Limits {
        schema_nodes: 1,
        schema_nodes_per_tool: 1,
        schema_properties: 1,
        schema_collection_entries: 1,
        schema_reference_edges: 1,
        schema_reference_hops: 1,
        ..Limits::default()
    };
    assert!(ValidatedRequest::parse(&serde_json::to_vec(&with_tool()).unwrap(), l).is_err());
    let l = Limits {
        json_depth: Limits::default().json_depth + 1,
        ..Limits::default()
    };
    assert_eq!(ValidatedRequest::parse(&bytes, l).err(), Some(Error::Limit));
}

#[test]
fn unicode_surrogates_invalid_utf8_trailing_values_and_bom_fail() {
    for input in [
        b"\xef\xbb\xbf{}".as_slice(),
        b"\xff",
        b"{} {}",
        br#"{"model":"m","messages":[{"role":"user","content":"\ud800"}]}"#,
        br#"{"model":"m","messages":[{"role":"user","content":"x"}]} trailing"#,
    ] {
        assert!(ValidatedRequest::parse(input, Limits::default()).is_err());
    }
}

#[test]
fn all_output_choices_are_enforced_without_repair() {
    for mode in ["none", "auto", "required"] {
        let mut v = with_tool();
        v["tool_choice"] = json!(mode);
        let text = completion(&v, r#"{"kind":"text","text":"answer"}"#);
        let call = completion(
            &v,
            r#"{"kind":"call","name":"read","arguments":{"key":"x"}}"#,
        );
        assert_eq!(text.is_ok(), mode != "required");
        assert_eq!(call.is_ok(), mode != "none");
    }
    let mut v = with_tool();
    v["tool_choice"] = json!({"type":"function","function":{"name":"read"}});
    assert!(completion(&v, r#"{"kind":"text","text":"refusal"}"#).is_err());
    assert!(completion(
        &v,
        r#"{"kind":"call","name":"read","arguments":{"key":"x"}}"#
    )
    .is_ok());
}

#[test]
fn calls_require_current_name_and_schema_regardless_of_strict() {
    for strict in [true, false] {
        let mut v = with_tool();
        v["tools"][0]["function"]["strict"] = json!(strict);
        for output in [
            r#"{"kind":"call","name":"removed_tool","arguments":{}}"#,
            r#"{"kind":"call","name":"read_suffix","arguments":{"key":"x"}}"#,
            r#"{"kind":"call","name":"read","arguments":{}}"#,
            r#"{"kind":"call","name":"read","arguments":{"key":1}}"#,
            r#"{"kind":"call","name":"read","arguments":{"key":"x","extra":1}}"#,
            r#"{"kind":"call","name":"read","arguments":"{\"key\":\"x\"}"}"#,
            r#"{"kind":"call","name":"read","arguments":{"key":"x"},"id":"invented"}"#,
        ] {
            assert!(completion(&v, output).is_err());
        }
    }
}

#[test]
fn output_numbers_reject_loss_and_do_not_insert_schema_defaults() {
    let mut v = with_tool();
    v["tools"][0]["function"]["parameters"] = json!({"type":"object","properties":{
        "x":{"type":"number","multipleOf":0.1},"y":{"type":"integer","default":3}},
        "additionalProperties":false});
    for output in [
        r#"{"kind":"call","name":"read","arguments":{"x":0.100000000000000005}}"#,
        r#"{"kind":"call","name":"read","arguments":{"x":9007199254740993}}"#,
        r#"{"kind":"call","name":"read","arguments":{"x":0.15}}"#,
    ] {
        assert!(completion(&v, output).is_err());
    }
    let c = completion(&v, r#"{"kind":"call","name":"read","arguments":{"x":0.1}}"#).unwrap();
    match c.result() {
        AssistantResult::Call { arguments, .. } => assert_eq!(arguments, r#"{"x":0.1}"#),
        _ => panic!("wrong variant"),
    }
}

#[test]
fn output_exact_grammar_rejects_duplicate_extra_keys_near_json_and_native_calls() {
    for output in [
        "",
        "hello",
        "```json\n{\"kind\":\"text\",\"text\":\"x\"}\n```",
        r#"prefix {"kind":"text","text":"x"}"#,
        r#"{"kind":"text","text":"x"} suffix"#,
        r#"{"kind":"text","text":"x"} {}"#,
        r#"{"kind":"text","kind":"text","text":"x"}"#,
        r#"{"kind":"text","text":"x","text":"y"}"#,
        r#"{"kind":"text","text":"x","extra":null}"#,
        r#"{"kind":"text","text":null}"#,
        r#"{"kind":"call","name":"read","name":"read","arguments":{"key":"x"}}"#,
        r#"{"kind":"call","name":"read","arguments":{"key":"x","key":"y"}}"#,
        r#"{"kind":"call","name":"read","arguments":{"key":"x"},"arguments":{}}"#,
        r#"[{"kind":"call","name":"read","arguments":{"key":"x"}}]"#,
        r#"{"tool_calls":[{"function":{"name":"read","arguments":"{}"}}]}"#,
        r#"{"kind":"text","text":"\ud800"}"#,
    ] {
        assert!(completion(&with_tool(), output).is_err());
    }
}

#[test]
fn every_nonwhitespace_output_truncation_rejects_without_partial_release() {
    for output in [
        r#"{"kind":"text","text":"escaped \" brace } and é"}"#,
        r#"{"kind":"call","name":"read","arguments":{"key":"a"}}"#,
    ] {
        for end in 0..output.len() {
            if output.is_char_boundary(end) {
                assert!(completion(&with_tool(), &output[..end]).is_err());
            }
        }
        assert!(completion(&with_tool(), output).is_ok());
    }
}

#[test]
fn call_like_text_and_reasoning_never_execute_or_reparse() {
    let text = r#"{"kind":"call","name":"read","arguments":{"key":"x"}}"#;
    let output = json!({"kind":"text","text":text}).to_string();
    let c = parse(&with_tool())
        .unwrap()
        .prepare_test()
        .validate(generation(&output, text))
        .unwrap();
    match c.result() {
        AssistantResult::Text { text: actual } => assert_eq!(actual, text),
        _ => panic!("wrong variant"),
    }
    assert_eq!(c.reasoning(), Some(text));
    assert_eq!(c.finish_reason(), "stop");
    assert_eq!(c.model(), "synthetic-local");
    assert!(c.id().starts_with("chatcmpl_tp_"));
    assert!(c.created() > 0);
    assert!(c.usage().is_none());
}

#[test]
fn generated_arguments_are_jcs_and_ids_are_fresh_lowercase_hex() {
    let v = with_tool();
    let a = completion(
        &v,
        " \n {\"arguments\":{\"key\":\"é\"},\"name\":\"read\",\"kind\":\"call\"}\t",
    )
    .unwrap();
    let b = completion(
        &v,
        r#"{"kind":"call","name":"read","arguments":{"key":"x"}}"#,
    )
    .unwrap();
    match (a.result(), b.result()) {
        (
            AssistantResult::Call {
                id: a, arguments, ..
            },
            AssistantResult::Call { id: b, .. },
        ) => {
            assert_eq!(arguments, r#"{"key":"é"}"#);
            assert_ne!(a, b);
            for id in [a, b] {
                assert_eq!(id.len(), 40);
                assert!(id.starts_with("call_tp_"));
                assert!(id[8..]
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
            }
        }
        _ => panic!("wrong variant"),
    }
    assert_eq!(a.finish_reason(), "tool_calls");
}

#[test]
fn errors_never_format_content_arguments_schema_or_upstream_bodies() {
    let canary = "sensitive_unique_canary";
    let mut v = plain();
    v[canary] = json!(canary);
    let error = parse(&v).err().unwrap();
    assert!(!format!("{error:?} {error}").contains(canary));
    let e = completion(
        &with_tool(),
        &format!(r#"{{"kind":"call","name":"{canary}","arguments":{{}}}}"#),
    )
    .err()
    .unwrap();
    assert_eq!(e, Error::Completion);
    assert!(!format!("{e:?} {e}").contains(canary));
}

#[test]
fn transcript_limit_checks_actual_escaping_and_instruction_bytes() {
    let v = plain();
    let p = parse(&v).unwrap();
    let actual = p.encoded_bytes() as u64;
    let bytes = serde_json::to_vec(&v).unwrap();
    let mut l = Limits {
        transcript_bytes: actual,
        ..Limits::default()
    };
    assert_eq!(
        ValidatedRequest::parse(&bytes, l.clone())
            .unwrap()
            .encoded_bytes() as u64,
        actual
    );
    l.transcript_bytes -= 1;
    assert!(ValidatedRequest::parse(&bytes, l).is_err());
}

#[test]
fn all_sensitive_canaries_are_sealed_and_recovered_without_plaintext_metadata() {
    use teeport_crypto::{open_field, EnvelopeSet};
    let mut v = with_tool();
    v["messages"] = json!([
        {"role":"system","name":"instruction_label_canary","content":"instruction_content_canary"},
        {"role":"developer","content":"developer_content_canary"},
        {"role":"user","content":[{"type":"text","text":"part_content_canary"}]},
        {"role":"assistant","content":"assistant_content_canary","reasoning_content":"reasoning_canary",
            "tool_calls":[{"id":"old_id_canary","type":"function","function":{
                "name":"old_name_canary","arguments":"{\"arg_name_canary\":\"arg_value_canary\"}"}}]},
        {"role":"tool","tool_call_id":"old_id_canary","content":"result_canary"}
    ]);
    v["tools"][0]["function"]["name"] = json!("tool_name_canary");
    v["tools"][0]["function"]["description"] = json!("tool_description_canary");
    v["tools"][0]["function"]["parameters"] = json!({
        "type":"object","properties":{"property_canary":{"type":"string","description":"property_description_canary"}},
        "required":["property_canary"],"additionalProperties":false});
    v["tool_choice"] = json!({"type":"function","function":{"name":"tool_name_canary"}});
    let p = parse(&v).unwrap().prepare_test();
    let key = ReplyKey::generate().unwrap();
    let limits = FieldLimits::new(65536).unwrap();
    let system = seal_field(&key.public_key(), p.system_plaintext(), limits).unwrap();
    let transcript = seal_field(&key.public_key(), p.user_plaintext(), limits).unwrap();
    let outer = json!({"messages":[{"role":"system","content":system},
        {"role":"user","content":transcript}],"max_tokens":p.controls().max_tokens})
    .to_string();
    let mut seen = EnvelopeSet::new(2).unwrap();
    let opened_system = open_field(&key, &system, limits, &mut seen).unwrap();
    let opened_transcript = open_field(&key, &transcript, limits, &mut seen).unwrap();
    assert_eq!(opened_system.plaintext(), SYSTEM_INSTRUCTION);
    assert_eq!(opened_transcript.plaintext(), p.user_plaintext());
    for canary in [
        "instruction_label_canary",
        "instruction_content_canary",
        "developer_content_canary",
        "part_content_canary",
        "assistant_content_canary",
        "reasoning_canary",
        "old_id_canary",
        "old_name_canary",
        "arg_name_canary",
        "arg_value_canary",
        "result_canary",
        "tool_name_canary",
        "tool_description_canary",
        "property_canary",
        "property_description_canary",
    ] {
        assert!(!outer.contains(canary));
        assert!(opened_transcript.plaintext().contains(canary));
    }
}

#[test]
fn primitive_prefix_matrix_accepts_only_json_whitespace() {
    let output = r#"{"kind":"text","text":"x"}"#;
    for byte in 0..=127u8 {
        let prefixed = format!("{}{output}", byte as char);
        assert_eq!(
            completion(&plain(), &prefixed).is_ok(),
            matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
        );
    }
}

#[test]
fn original_schema_and_argument_decimal_spellings_retain_exact_semantics() {
    let raw = br#"{"model":"m","messages":[{"role":"user","content":""}],
        "tools":[{"type":"function","function":{"name":"decimal","parameters":{
            "type":"object","properties":{"x":{"type":"number","multipleOf":0.10e0}},
            "required":["x"],"additionalProperties":false}}}],"tool_choice":"required"}"#;
    let prepared = ValidatedRequest::parse(raw, Limits::default())
        .unwrap()
        .prepare_test();
    assert!(prepared.user_plaintext().contains("\"multipleOf\":0.1"));
    let c = prepared
        .validate(generation(
            r#"{"kind":"call","name":"decimal","arguments":{"x":-0.30e0}}"#,
            "",
        ))
        .unwrap();
    match c.result() {
        AssistantResult::Call { arguments, .. } => assert_eq!(arguments, r#"{"x":-0.3}"#),
        _ => panic!("wrong variant"),
    }
}

#[test]
fn narrowed_plaintext_and_argument_limits_and_cancellation_deny_release() {
    use std::sync::atomic::AtomicBool;
    let raw = serde_json::to_vec(&plain()).unwrap();
    // Keep foundation's argument/plaintext relationship valid while lowering
    // the channel allowance enough to reject separately decrypted reasoning.
    let l = Limits {
        plaintext_bytes: 65536,
        ..Limits::default()
    };
    let p = ValidatedRequest::parse(&raw, l).unwrap().prepare_test();
    assert!(p
        .validate(generation(
            r#"{"kind":"text","text":"ok"}"#,
            &"r".repeat(65536)
        ))
        .is_err());
    let p = parse(&plain()).unwrap().prepare_test();
    assert!(p
        .validate_cancellable(
            generation(r#"{"kind":"text","text":"ok"}"#, ""),
            &AtomicBool::new(true)
        )
        .is_err());
    let l = Limits {
        argument_bytes: 2,
        argument_string_bytes: 2,
        ..Limits::default()
    };
    let p = ValidatedRequest::parse(&serde_json::to_vec(&with_tool()).unwrap(), l)
        .unwrap()
        .prepare_test();
    assert!(p
        .validate(generation(
            r#"{"kind":"call","name":"read","arguments":{"key":"x"}}"#,
            ""
        ))
        .is_err());
}

#[test]
fn immutable_fixture_and_recursive_structure_limits_have_no_recovery_path() {
    let deep = format!("{}0{}", "[".repeat(65), "]".repeat(65));
    let raw = format!(r#"{{"model":"m","messages":{deep}}}"#);
    assert_eq!(
        ValidatedRequest::parse(raw.as_bytes(), Limits::default()).err(),
        Some(Error::Limit)
    );
    for bad in [
        r#"{"model":"m","messages":[]}"#,
        r#"{"model":"m","messages":null}"#,
        r#"{"model":"m","messages":[{"role":"user","content":"","name":"a.b"}]}"#,
    ] {
        assert!(ValidatedRequest::parse(bad.as_bytes(), Limits::default()).is_err());
    }
}

#[test]
fn named_choice_rejects_another_current_valid_tool() {
    let mut v = with_tool();
    let mut other = v["tools"][0].clone();
    other["function"]["name"] = json!("other");
    v["tools"].as_array_mut().unwrap().push(other);
    v["tool_choice"] = json!({"type":"function","function":{"name":"read"}});
    assert!(completion(
        &v,
        r#"{"kind":"call","name":"other","arguments":{"key":"x"}}"#
    )
    .is_err());
    assert!(completion(
        &v,
        r#"{"kind":"call","name":"read","arguments":{"key":"x"}}"#
    )
    .is_ok());
    v["tool_choice"] = json!("none");
    let p = parse(&v).unwrap().prepare_test();
    let normalized: Value = serde_json::from_str(p.user_plaintext()).unwrap();
    assert_eq!(normalized["tools"].as_array().unwrap().len(), 2);
    assert_eq!(normalized["tool_choice"], json!({"mode":"none"}));
}

#[test]
fn syntactically_complete_output_cannot_cross_abnormal_wire_termination() {
    let key = ReplyKey::generate().unwrap();
    let limits = FieldLimits::new(4096).unwrap();
    let content = seal_field(
        &key.public_key(),
        r#"{"kind":"text","text":"complete"}"#,
        limits,
    )
    .unwrap();
    for reason in ["length", "tool_calls", "content_filter"] {
        let event =
            json!({"choices":[{"index":0,"delta":{"content":content},"finish_reason":reason}]});
        let mut parser = Parser::new("synthetic", teeport_wire::Limits::default()).unwrap();
        assert!(parser
            .feed(format!("data: {event}\n\ndata: [DONE]\n\n").as_bytes())
            .is_err());
        assert!(parser.finish().is_err());
    }
    let event = json!({"choices":[{"index":0,"delta":{"content":content},"finish_reason":"stop"}]});
    let mut parser = Parser::new("synthetic", teeport_wire::Limits::default()).unwrap();
    parser
        .feed(format!("data: {event}\n\n").as_bytes())
        .unwrap();
    assert!(parser.finish().is_err());
    let mut parser = Parser::new("synthetic", teeport_wire::Limits::default()).unwrap();
    parser
        .feed(format!("data: {event}\n\ndata: [DONE]\n\n").as_bytes())
        .unwrap();
    let wrong = ReplyKey::generate().unwrap();
    assert!(parser
        .finish()
        .unwrap()
        .decrypt(&wrong, limits, 4096, 4, ReasoningChannel::Disabled)
        .is_err());
}

#[test]
fn public_integer_controls_obey_numeric_limits_even_with_large_token_configuration() {
    let l = Limits {
        output_tokens: 9007199254740993,
        context_tokens: 9007199254740993,
        ..Limits::default()
    };
    let mut v = plain();
    v["max_tokens"] = json!(9007199254740993u64);
    assert!(ValidatedRequest::parse(&serde_json::to_vec(&v).unwrap(), l).is_err());
    let l = Limits {
        number_token_bytes: 1,
        number_mantissa_digits: 1,
        ..Limits::default()
    };
    v["max_tokens"] = json!(12);
    assert!(ValidatedRequest::parse(&serde_json::to_vec(&v).unwrap(), l.clone()).is_err());
    v["max_tokens"] = json!(1);
    assert!(ValidatedRequest::parse(&serde_json::to_vec(&v).unwrap(), l).is_ok());
    let l = Limits {
        argument_bytes: 2,
        argument_string_bytes: 2,
        ..Limits::default()
    };
    v["max_tokens"] = json!(123);
    v["temperature"] = json!(0.1);
    assert!(ValidatedRequest::parse(&serde_json::to_vec(&v).unwrap(), l).is_ok());
}
