//! Production typed path with immutable schema-worker artifacts. No admission,
//! HTTP listener, network operation or tool execution occurs in these fixtures.
use serde_json::{json, Value};
use teeport_codec::{AssistantResult, ProtectedTranscript, ValidatedRequest, SYSTEM_INSTRUCTION};
use teeport_crypto::{open_field, seal_field, EnvelopeSet, FieldLimits, ReplyKey};
use teeport_provider::{prepare, Error, Limits, PendingGeneration, ReasoningChannel};
use teeport_schema::SchemaWorker;

fn worker() -> SchemaWorker {
    SchemaWorker::new(
        std::env::var_os("TEEPORT_TEST_SCHEMA_LAUNCHER")
            .expect("immutable launcher")
            .into(),
        std::env::var_os("TEEPORT_TEST_SCHEMA_WORKER")
            .expect("immutable worker")
            .into(),
    )
    .expect("reviewed immutable worker artifacts")
}
fn request(worker: &SchemaWorker, tool: bool) -> ProtectedTranscript {
    let value = if tool {
        json!({
            "model":"local-alias","max_tokens":128,"temperature":0.1,"top_p":0.8,
            "stream":true,"stream_options":{"include_usage":true},"n":1,"parallel_tool_calls":false,
            "messages":[
                {"role":"system","name":"system_name","content":"system_content_canary"},
                {"role":"developer","name":"developer_name","content":"developer_content_canary"},
                {"role":"user","name":"user_name","content":[{"type":"text","text":"part_one_canary"},{"type":"text","text":"part_two_canary"}]},
                {"role":"assistant","name":"assistant_name","content":"assistant_content_canary","reasoning_content":"history_reasoning_canary",
                    "tool_calls":[{"id":"history_id_canary","type":"function","function":{"name":"retired_name_canary","arguments":"{\"history_key_canary\":\"history_value_canary\"}"}}]},
                {"role":"tool","tool_call_id":"history_id_canary","content":"tool_result_canary"}
            ],
            "tools":[{"type":"function","function":{"name":"current_name_canary","description":"tool_description_canary","strict":true,"parameters":{
                "type":"object","title":"schema_title_canary","description":"schema_description_canary",
                "$defs":{"def_name_canary":{"type":"string","description":"definition_description_canary"}},
                "properties":{"property_name_canary":{"type":"string","default":"default_value_canary","examples":["example_value_canary"]}},
                "required":["property_name_canary"],"additionalProperties":false
            }}}],
            "tool_choice":{"type":"function","function":{"name":"current_name_canary"}}
        })
    } else {
        json!({
            "model":"local-alias","messages":[{"role":"user","content":"user_content_canary"}],"max_tokens":128
        })
    };
    ValidatedRequest::parse(&serde_json::to_vec(&value).unwrap(), Limits::default())
        .unwrap()
        .prepare(worker)
        .unwrap()
}
fn pending(worker: &SchemaWorker, tool: bool, mode: ReasoningChannel) -> PendingGeneration {
    let recipient = ReplyKey::generate().unwrap();
    prepare(
        request(worker, tool),
        &recipient.public_key(),
        "public-model",
        Limits::default(),
        mode,
    )
    .unwrap()
}
fn response(p: &PendingGeneration, output: &str, reasoning: Option<(&str, &str)>) -> Vec<u8> {
    let limits = FieldLimits::new(65536).unwrap();
    let reply = p.request().headers().reply_public_key();
    let mut delta = json!({"content":seal_field(reply,output,limits).unwrap()});
    if let Some((name, text)) = reasoning {
        delta[name] = json!(seal_field(reply, text, limits).unwrap());
    }
    let event = json!({"model":"public-model","choices":[{"index":0,"delta":delta,"finish_reason":"stop"}]});
    format!("data: {event}\n\ndata: [DONE]\n\n").into_bytes()
}
fn completed(
    p: &mut PendingGeneration,
    bytes: &[u8],
    fragment: usize,
) -> Result<teeport_provider::CompletedGeneration, Error> {
    let mut parser = p.response_parser()?;
    for piece in bytes.chunks(fragment) {
        parser.feed(piece)?;
    }
    parser.finish()
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn actual_protected_transcript_two_field_request_and_paired_completion() {
    let worker = worker();
    let recipient = ReplyKey::generate().unwrap();
    let transcript = request(&worker, true);
    let expected_user = transcript.user_plaintext().to_owned();
    let mut p = prepare(
        transcript,
        &recipient.public_key(),
        "public-model",
        Limits::default(),
        ReasoningChannel::ReasoningContent,
    )
    .unwrap();
    let request = p.request();
    assert_eq!(request.method(), "POST");
    assert_eq!(request.path(), "/chat/completions");
    let headers = request.headers().fields();
    assert_eq!(headers.len(), 5);
    assert_eq!(headers[3].1, recipient.public_key().to_hex());
    let body: Value = serde_json::from_slice(request.body().as_bytes()).unwrap();
    assert_eq!(body["model"], "public-model");
    assert_eq!(body["stream"], true);
    assert_eq!(body["max_tokens"], 128);
    let mut seen = EnvelopeSet::new(2).unwrap();
    let crypto_limits = FieldLimits::new(2 * 1024 * 1024).unwrap();
    for (index, expected) in [SYSTEM_INSTRUCTION, expected_user.as_str()]
        .into_iter()
        .enumerate()
    {
        let ciphertext = body["messages"][index]["content"].as_str().unwrap();
        assert_eq!(
            open_field(&recipient, ciphertext, crypto_limits, &mut seen)
                .unwrap()
                .plaintext(),
            expected
        );
    }
    let public = std::str::from_utf8(request.body().as_bytes()).unwrap();
    for canary in [
        "system_name",
        "system_content_canary",
        "developer_name",
        "developer_content_canary",
        "user_name",
        "part_one_canary",
        "part_two_canary",
        "assistant_name",
        "assistant_content_canary",
        "history_reasoning_canary",
        "history_id_canary",
        "retired_name_canary",
        "history_key_canary",
        "history_value_canary",
        "tool_result_canary",
        "current_name_canary",
        "tool_description_canary",
        "schema_title_canary",
        "schema_description_canary",
        "def_name_canary",
        "definition_description_canary",
        "property_name_canary",
        "default_value_canary",
        "example_value_canary",
    ] {
        assert!(expected_user.contains(canary));
        assert!(!public.contains(canary));
    }
    for key in [
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "stream_options",
        "n",
        "metadata",
        "store",
        "max_completion_tokens",
    ] {
        assert!(body.get(key).is_none());
    }
    let output = r#"{"kind":"call","name":"current_name_canary","arguments":{"property_name_canary":"generated_argument_canary 🦀"}}"#;
    let reasoning = r#"reasoning_canary {"kind":"call","name":"not_selected"}"#;
    let wire = response(&p, output, Some(("reasoning_content", reasoning)));
    let complete = completed(&mut p, &wire, 1).unwrap();
    assert!(matches!(p.response_parser(), Err(Error::Protocol)));
    let result = p.complete(complete).unwrap();
    assert_eq!(result.model(), "local-alias");
    assert_eq!(result.reasoning(), Some(reasoning));
    assert_eq!(result.finish_reason(), "tool_calls");
    match result.result() {
        AssistantResult::Call {
            id,
            name,
            arguments,
        } => {
            assert!(id.starts_with("call_tp_"));
            assert_eq!(name, "current_name_canary");
            assert_eq!(
                arguments,
                r#"{"property_name_canary":"generated_argument_canary 🦀"}"#
            );
        }
        _ => panic!("expected serial validated call"),
    }
    let mut p = pending(&worker, false, ReasoningChannel::Disabled);
    let wire = response(
        &p,
        r#"{"kind":"text","text":"{\"kind\":\"call\"} remains text 🦀"}"#,
        None,
    );
    let complete = completed(&mut p, &wire, 7).unwrap();
    let result = p.complete(complete).unwrap();
    assert_eq!(result.finish_reason(), "stop");
    match result.result() {
        AssistantResult::Text { text } => assert_eq!(text, r#"{"kind":"call"} remains text 🦀"#),
        _ => panic!("call-like text must remain text"),
    }
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn actual_pending_pair_rejects_wrong_keys_context_channel_schema_and_bounds() {
    let worker = worker();
    let mut first = pending(&worker, false, ReasoningChannel::Disabled);
    let second = pending(&worker, false, ReasoningChannel::Disabled);
    assert!(
        first.request().headers().reply_public_key()
            != second.request().headers().reply_public_key()
    );
    let wire = response(&first, r#"{"kind":"text","text":"pair_canary"}"#, None);
    let complete = completed(&mut first, &wire, 1).unwrap();
    assert!(matches!(
        second.complete(complete),
        Err(Error::PairMismatch)
    ));
    // Parsing foreign ciphertext with this pair's own parser cannot bypass key pairing.
    let mut wrong = pending(&worker, false, ReasoningChannel::Disabled);
    let complete = completed(&mut wrong, &wire, 1).unwrap();
    assert!(matches!(
        wrong.complete(complete),
        Err(Error::InvalidCompletion)
    ));
    for output in [
        r#"{"kind":"call","name":"current_name_canary","arguments":{"property_name_canary":1}}"#,
        r#"{"kind":"call","name":"wrong","arguments":{}}"#,
        r#"{"kind":"text","text":"choice_violation_canary"}"#,
        r#"{"kind":"call","name":"current_name_canary","arguments":{"property_name_canary":"x","property_name_canary":"y"}}"#,
    ] {
        let mut p = pending(&worker, true, ReasoningChannel::Disabled);
        let wire = response(&p, output, None);
        let complete = completed(&mut p, &wire, 1).unwrap();
        assert!(matches!(
            p.complete(complete),
            Err(Error::InvalidCompletion)
        ));
    }
    let mut p = pending(&worker, false, ReasoningChannel::ReasoningContent);
    let wire = response(
        &p,
        r#"{"kind":"text","text":"canary"}"#,
        Some(("reasoning", "wrong_channel_canary")),
    );
    let complete = completed(&mut p, &wire, 1).unwrap();
    assert!(matches!(
        p.complete(complete),
        Err(Error::InvalidCompletion)
    ));
    let mut p = pending(&worker, false, ReasoningChannel::Disabled);
    let wire = response(&p, r#"{"kind":"text","text":"canary"}"#, None);
    assert!(completed(&mut p, &wire[..wire.len() - 14], 1).is_err());
    let recipient = ReplyKey::generate().unwrap();
    let small = Limits {
        upstream_bytes: 4096,
        plaintext_bytes: 4096,
        argument_bytes: 4096,
        argument_string_bytes: 4096,
        http_frame_bytes: 4096,
        sse_event_bytes: 4096,
        sse_line_bytes: 4096,
        ..Limits::default()
    };
    assert!(matches!(
        prepare(
            request(&worker, true),
            &recipient.public_key(),
            "public-model",
            small,
            ReasoningChannel::Disabled
        ),
        Err(Error::Limit)
    ));
}
