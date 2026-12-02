//! Actual completion integration, not HTTP/network or admission qualification.
//! Requires reviewed immutable launcher/worker artifacts and Linux sandboxing.
use serde_json::{json, Value};
use teeport_api::{encode_completion, Error, Limits};
use teeport_codec::{ValidatedCompletion, ValidatedRequest};
use teeport_crypto::{seal_field, FieldLimits, ReplyKey};
use teeport_schema::SchemaWorker;
use teeport_wire::{DecryptedGeneration, Parser, ReasoningChannel};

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
fn request(tool: bool) -> ValidatedRequest {
    let mut value =
        json!({"model":"synthetic-local","messages":[{"role":"user","content":"request_canary"}]});
    if tool {
        value["tools"] = json!([{"type":"function","function":{"name":"read","parameters":{
            "type":"object","properties":{"key":{"type":"string"}},"required":["key"],"additionalProperties":false
        }}}]);
        value["tool_choice"] = json!("required");
    }
    ValidatedRequest::parse(&serde_json::to_vec(&value).unwrap(), Limits::default()).unwrap()
}
fn generation(output: &str, reasoning: &str, usage: bool, fragment: usize) -> DecryptedGeneration {
    let key = ReplyKey::generate().unwrap();
    let limits = FieldLimits::new(65536).unwrap();
    let mut delta = json!({"content":seal_field(&key.public_key(),output,limits).unwrap()});
    let channel = if reasoning.is_empty() {
        ReasoningChannel::Disabled
    } else {
        delta["reasoning_content"] =
            json!(seal_field(&key.public_key(), reasoning, limits).unwrap());
        ReasoningChannel::ReasoningContent
    };
    let mut event = json!({"choices":[{"index":0,"delta":delta,"finish_reason":"stop"}]});
    if usage {
        event["usage"] = json!({"prompt_tokens":2,"completion_tokens":3,"total_tokens":5});
    }
    let bytes = format!("data: {event}\n\ndata: [DONE]\n\n");
    let mut parser = Parser::new("synthetic", teeport_wire::Limits::default()).unwrap();
    for piece in bytes.as_bytes().chunks(fragment) {
        parser.feed(piece).unwrap();
    }
    parser
        .finish()
        .unwrap()
        .decrypt(&key, limits, 65536, 4, channel)
        .unwrap()
}
fn actual(
    worker: &SchemaWorker,
    tool: bool,
    output: &str,
    reasoning: &str,
    usage: bool,
    fragment: usize,
) -> Result<ValidatedCompletion, teeport_codec::Error> {
    request(tool)
        .prepare(worker)?
        .validate(generation(output, reasoning, usage, fragment))
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn encrypted_wire_real_schema_worker_and_actual_completion_encoder() {
    let worker = worker();
    for (tool, output) in [
        (
            false,
            r#"{"kind":"text","text":"content_canary 🦀 {\"kind\":\"call\"}"}"#,
        ),
        (
            true,
            r#"{"kind":"call","name":"read","arguments":{"key":"argument_canary 🦀 \"\n"}}"#,
        ),
    ] {
        for usage in [false, true] {
            for fragment in [1, 7, 16384] {
                let reasoning = "reasoning_canary {\"kind\":\"call\",\"name\":\"never_execute\"}";
                let completion = actual(&worker, tool, output, reasoning, usage, fragment).unwrap();
                let j = encode_completion(&completion, false, false, &Limits::default()).unwrap();
                let j: Value = serde_json::from_slice(j.body().as_bytes()).unwrap();
                for chunk in [4, 7, 16384] {
                    let limits = Limits {
                        replay_chunk_bytes: chunk,
                        ..Limits::default()
                    };
                    let s = encode_completion(&completion, true, true, &limits).unwrap();
                    let text = std::str::from_utf8(s.body().as_bytes()).unwrap();
                    assert_eq!(text.matches("data: [DONE]\n\n").count(), 1);
                    let mut content = String::new();
                    let mut reason = String::new();
                    let mut arguments = String::new();
                    let mut call_ids = Vec::new();
                    let mut names = Vec::new();
                    let mut finished = false;
                    let mut usage_chunks = 0;
                    for event in text.split("\n\n").filter(|e| !e.is_empty()) {
                        let data = event.strip_prefix("data: ").unwrap();
                        if data == "[DONE]" {
                            assert!(finished);
                            continue;
                        }
                        let v: Value = serde_json::from_str(data).unwrap();
                        for key in ["id", "model", "created"] {
                            assert_eq!(v[key], j[key]);
                        }
                        if v["choices"] == json!([]) {
                            usage_chunks += 1;
                            assert!(finished);
                            assert_eq!(v["usage"], j["usage"]);
                            continue;
                        }
                        let choice = &v["choices"][0];
                        if !choice["finish_reason"].is_null() {
                            assert!(!finished);
                            finished = true;
                            assert_eq!(choice["finish_reason"], j["choices"][0]["finish_reason"]);
                        }
                        let d = &choice["delta"];
                        if let Some(r) = d["reasoning_content"].as_str() {
                            assert!(content.is_empty() && call_ids.is_empty());
                            reason.push_str(r);
                        }
                        if let Some(c) = d["content"].as_str() {
                            content.push_str(c);
                        }
                        if let Some(calls) = d["tool_calls"].as_array() {
                            for c in calls {
                                if let Some(id) = c["id"].as_str() {
                                    call_ids.push(id.to_owned());
                                }
                                if let Some(n) = c["function"]["name"].as_str() {
                                    names.push(n.to_owned());
                                }
                                if let Some(a) = c["function"]["arguments"].as_str() {
                                    arguments.push_str(a);
                                }
                            }
                        }
                    }
                    assert_eq!(usage_chunks, 1);
                    assert_eq!(reason, j["choices"][0]["message"]["reasoning_content"]);
                    if tool {
                        let call = &j["choices"][0]["message"]["tool_calls"][0];
                        assert_eq!(call_ids, vec![call["id"].as_str().unwrap()]);
                        assert_eq!(names, vec!["read"]);
                        assert_eq!(arguments, call["function"]["arguments"]);
                    } else {
                        assert!(call_ids.is_empty());
                        assert_eq!(content, j["choices"][0]["message"]["content"]);
                    }
                }
            }
        }
    }
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn schema_decode_and_response_size_failures_prepare_no_headers_or_partial_body() {
    let worker = worker();
    let mut prepared_headers = 0;
    let mut prepared_body_bytes = 0;
    for output in [
        r#"{"kind":"call","name":"read","arguments":{"key":42}}"#,
        r#"{"kind":"call","name":"read","arguments":{"key":"a","unknown":"canary"}}"#,
        r#"{"kind":"call","name":"unknown","arguments":{}}"#,
        r#"{"kind":"call","name":"read","arguments":{"key":"a","key":"b"}}"#,
        r#"{"kind":"text","text":"choice_violation_canary"}"#,
        r#"{"kind":"call","name":"read","arguments":{"key":"truncated"}"#,
    ] {
        let result = actual(&worker, true, output, "reasoning_canary", false, 1)
            .map_err(Error::from)
            .and_then(|c| encode_completion(&c, true, true, &Limits::default()));
        match result {
            Err(Error::InvalidCompletion) => {}
            Ok(response) => {
                prepared_headers += response.headers().len();
                prepared_body_bytes += response.body().as_bytes().len();
            }
            Err(_) => panic!("unexpected fixed error"),
        }
    }
    let completion = actual(
        &worker,
        false,
        r#"{"kind":"text","text":"size_canary"}"#,
        "",
        false,
        1,
    )
    .unwrap();
    let limits = Limits {
        local_response_bytes: 16,
        replay_chunk_bytes: 4,
        ..Limits::default()
    };
    for stream in [false, true] {
        assert!(matches!(
            encode_completion(&completion, stream, false, &limits),
            Err(Error::ResponseTooLarge)
        ));
    }
    assert_eq!((prepared_headers, prepared_body_bytes), (0, 0));
}
