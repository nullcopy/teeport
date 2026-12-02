//! Private serialization tests do not establish codec validation or admission.
//! The isolated integration suite feeds actual validated completions.
use super::*;
use serde_json::{json, Value};

fn assert_fixed_headers(response: &PreparedResponse) {
    let headers = response.headers();
    let mut expected = std::collections::BTreeSet::from([
        "content-type",
        "cache-control",
        "x-content-type-options",
        "x-request-id",
        "content-length",
    ]);
    if response.status() >= 400 {
        expected.insert("x-should-retry");
    }
    if response.status() == 401 {
        expected.insert("www-authenticate");
    }
    if response.allow.is_some() {
        expected.insert("allow");
    }
    let actual: std::collections::BTreeSet<_> = headers
        .iter()
        .map(|(k, _)| k.to_ascii_lowercase())
        .collect();
    assert_eq!(actual, expected.into_iter().map(str::to_owned).collect());
    assert_eq!(actual.len(), headers.len());
    assert_eq!(
        headers
            .iter()
            .filter(|(k, v)| k.eq_ignore_ascii_case("x-should-retry") && v == "false")
            .count(),
        usize::from(response.status() >= 400)
    );
    assert!(headers.iter().all(|(k, v)| {
        let name = k.to_ascii_lowercase();
        !name.contains("access-control")
            && (!name.contains("retry")
                || (k.eq_ignore_ascii_case("x-should-retry") && v == "false"))
    }));
}

fn view(result: &AssistantResult) -> View<'_> {
    View {
        result,
        reasoning: Some("reasoning_canary {\"kind\":\"call\"} 🦀"),
        id: "chatcmpl_tp_0123456789abcdef0123456789abcdef",
        created: 123,
        model: "synthetic-local",
        usage: Some(Usage {
            prompt_tokens: 2,
            completion_tokens: 3,
            total_tokens: 5,
        }),
    }
}

/// Independent local SSE consumer oracle. It joins deltas; it does not invoke
/// production chunking or derive expected values from the encoder.
fn oracle(bytes: &[u8]) -> Value {
    let text = std::str::from_utf8(bytes).unwrap();
    assert!(text.ends_with("data: [DONE]\n\n"));
    assert_eq!(text.matches("data: [DONE]\n\n").count(), 1);
    let mut content = String::new();
    let mut reasoning = String::new();
    let mut id = None;
    let mut name = None;
    let mut args = String::new();
    let mut finish = None;
    let mut usage = Value::Null;
    let mut metadata = None;
    let mut role_count = 0;
    let mut output_started = false;
    let mut usage_seen = false;
    for (i, event) in text.split("\n\n").filter(|e| !e.is_empty()).enumerate() {
        let payload = event.strip_prefix("data: ").unwrap();
        if payload == "[DONE]" {
            assert!(finish.is_some());
            continue;
        }
        let v: Value = serde_json::from_str(payload).unwrap();
        assert_eq!(v["object"], "chat.completion.chunk");
        let current = (v["id"].clone(), v["created"].clone(), v["model"].clone());
        if let Some(ref m) = metadata {
            assert_eq!(&current, m)
        } else {
            metadata = Some(current)
        }
        let choices = v["choices"].as_array().unwrap();
        if choices.is_empty() {
            assert!(finish.is_some() && !usage_seen);
            usage_seen = true;
            usage = v["usage"].clone();
            continue;
        }
        assert!(!usage_seen);
        assert_eq!(choices.len(), 1);
        let c = &choices[0];
        assert_eq!(c["index"], 0);
        assert!(v["usage"].is_null());
        if !c["finish_reason"].is_null() {
            assert!(finish.is_none());
            assert_eq!(c["delta"], json!({}));
            finish = Some(c["finish_reason"].clone());
            continue;
        }
        assert!(finish.is_none());
        let d = &c["delta"];
        if let Some(role) = d["role"].as_str() {
            assert_eq!(i, 0);
            assert_eq!(role, "assistant");
            role_count += 1;
        }
        if let Some(s) = d["reasoning_content"].as_str() {
            assert!(!output_started);
            reasoning.push_str(s);
        }
        if let Some(s) = d["content"].as_str() {
            output_started = true;
            content.push_str(s);
        }
        if let Some(calls) = d["tool_calls"].as_array() {
            output_started = true;
            assert_eq!(calls.len(), 1);
            let call = &calls[0];
            assert_eq!(call["index"], 0);
            if let Some(call_id) = call["id"].as_str() {
                assert!(id.is_none());
                id = Some(call_id.to_owned());
            }
            if let Some(n) = call["function"]["name"].as_str() {
                assert!(name.is_none());
                name = Some(n.to_owned());
            }
            if let Some(a) = call["function"]["arguments"].as_str() {
                args.push_str(a);
            }
        }
    }
    assert_eq!(role_count, 1);
    let (completion_id, created, model) = metadata.unwrap();
    let mut message = json!({"role":"assistant","content":content,"reasoning_content":reasoning});
    if let Some(id) = id {
        message["content"] = Value::Null;
        message["tool_calls"] =
            json!([{"id":id,"type":"function","function":{"name":name.unwrap(),"arguments":args}}]);
    }
    json!({"id":completion_id,"object":"chat.completion","created":created,"model":model,
        "choices":[{"index":0,"message":message,"finish_reason":finish.unwrap()}],"usage":usage})
}

#[test]
fn independent_fragment_oracle_json_sse_equivalence_for_text_and_serial_calls() {
    let texts = [
        "",
        "a",
        "é🦀終",
        "quote\" slash\\ newline\n tab\t null\0",
        "{\"kind\":\"call\",\"name\":\"not_a_call\",\"arguments\":{}}",
        "[DONE]\n\ndata: injected_canary",
    ];
    for text in texts {
        for repeat in [1, 3, 17] {
            for chunk in [4, 5, 7, 16, 64, 16384] {
                for call in [false, true] {
                    let result = if call {
                        AssistantResult::Call {
                            id: "call_tp_0123456789abcdef0123456789abcdef".into(),
                            name: "read_canary".into(),
                            arguments: serde_json::to_string(&json!({"key":text.repeat(repeat)}))
                                .unwrap(),
                        }
                    } else {
                        AssistantResult::Text {
                            text: text.repeat(repeat),
                        }
                    };
                    let view = view(&result);
                    let limits = Limits {
                        replay_chunk_bytes: chunk,
                        ..Limits::default()
                    };
                    let j = encode(&view, false, false, &limits).unwrap();
                    let s = encode(&view, true, true, &limits).unwrap();
                    let expected: Value = serde_json::from_slice(j.as_bytes()).unwrap();
                    assert_eq!(oracle(s.as_bytes()), expected);
                    assert_eq!(
                        expected["choices"][0]["finish_reason"],
                        if call { "tool_calls" } else { "stop" }
                    );
                    if !call {
                        assert!(expected["choices"][0]["message"]
                            .get("tool_calls")
                            .is_none());
                    }
                }
            }
        }
    }
}

#[test]
fn deterministic_unicode_fragment_properties_match_independent_consumer() {
    let mut seed = 0x751f_0a83_1b49_0ed5u64;
    let alphabet = ['a', 'é', '終', '🦀', '\0', '\n', '\\', '"', '\t', '{', '}'];
    for case in 0..128 {
        let mut text = String::new();
        for _ in 0..case {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            text.push(alphabet[(seed as usize) % alphabet.len()]);
        }
        let result = AssistantResult::Text { text };
        let v = view(&result);
        let limits = Limits {
            replay_chunk_bytes: 4 + (seed % 29),
            ..Limits::default()
        };
        let expected: Value =
            serde_json::from_slice(encode(&v, false, false, &limits).unwrap().as_bytes()).unwrap();
        let replay = encode(&v, true, true, &limits).unwrap();
        assert_eq!(oracle(replay.as_bytes()), expected);
    }
}

#[test]
fn absent_usage_is_null_never_fabricated_and_optional_sse_chunk_only() {
    let result = AssistantResult::Text { text: "x".into() };
    for has_usage in [false, true] {
        for include in [false, true] {
            let mut v = view(&result);
            if !has_usage {
                v.usage = None;
            }
            let body = encode(&v, true, include, &Limits::default()).unwrap();
            let values: Vec<Value> = std::str::from_utf8(body.as_bytes())
                .unwrap()
                .split("\n\n")
                .filter_map(|e| e.strip_prefix("data: "))
                .filter(|p| *p != "[DONE]")
                .map(|p| serde_json::from_str(p).unwrap())
                .collect();
            let usage_chunks: Vec<_> = values
                .iter()
                .filter(|v| v["choices"] == json!([]))
                .collect();
            assert_eq!(usage_chunks.len(), usize::from(include));
            if include {
                assert_eq!(usage_chunks[0]["usage"].is_null(), !has_usage);
            }
        }
    }
}

#[test]
fn escaping_and_replay_bounds_reject_before_prepared_response_exists() {
    let result = AssistantResult::Text {
        text: "\0\\\"\n🦀".repeat(200),
    };
    let v = view(&result);
    for stream in [false, true] {
        let mut l = Limits {
            replay_chunk_bytes: 4,
            ..Limits::default()
        };
        let exact = encode(&v, stream, stream, &l).unwrap().as_bytes().len();
        l.local_response_bytes = exact as u64;
        assert!(encode(&v, stream, stream, &l).is_ok());
        l.local_response_bytes -= 1;
        // Lower replay to keep the configuration valid.
        assert!(matches!(
            encode(&v, stream, stream, &l),
            Err(Error::ResponseTooLarge)
        ));
    }
    for (events, event, line) in [
        (1, 2097152, 2097152),
        (16384, 100, 100),
        (16384, 2097152, 100),
    ] {
        let l = Limits {
            sse_events: events,
            sse_event_bytes: event,
            sse_line_bytes: line,
            ..Limits::default()
        };
        assert!(matches!(
            encode(&v, true, true, &l),
            Err(Error::ResponseTooLarge)
        ));
    }
    let mut writer = FiniteReplayWriter::new(8).unwrap();
    assert!(writer.write_all(b"123456789").is_err());
    assert!(writer.bytes.is_empty());
    assert_eq!(writer.bytes.capacity(), 0);
    writer.write_all(b"12345678").unwrap();
    assert!(writer.write_all(b"9").is_err());
    assert_eq!(&*writer.bytes, b"12345678");
}

#[test]
fn fragment_boundaries_roundtrip_all_unicode_scalars_and_tiny_limits() {
    for limit in 1..12 {
        for text in ["", "a", "é", "🦀", "aé🦀終a", "\\\"\n\0"] {
            let result = fragments(text, limit);
            if text.chars().any(|c| c.len_utf8() > limit) {
                assert!(result.is_err());
                continue;
            }
            let parts: Vec<_> = result.unwrap().collect();
            assert!(parts.iter().all(|p| !p.is_empty() && p.len() <= limit));
            assert_eq!(parts.concat(), text);
        }
    }
}

#[test]
fn fixed_errors_headers_and_secret_canaries_never_reflect_input() {
    use Error::*;
    let errors = [
        InvalidRequest,
        UnsupportedField,
        InvalidConversation,
        ContextLengthExceeded,
        MissingCredential,
        InvalidCredential,
        UpstreamAuthenticationFailed,
        HostRejected,
        OriginRejected,
        NotFound,
        ModelNotAvailable,
        MethodNotAllowed,
        NotAcceptable,
        RequestTimeout,
        RequestTooLarge,
        UnsupportedMediaType,
        HeadersTooLarge,
        CapacityExceeded,
        UpstreamRateLimited,
        UpstreamFailed,
        InvalidCompletion,
        ResponseTooLarge,
        AdmissionDenied,
        VerificationUnavailable,
        NotReady,
        DeadlineExceeded,
        InternalError,
    ];
    let mut ids = std::collections::BTreeSet::new();
    for error in errors {
        let response =
            PreparedResponse::error(error, Some(Endpoint::Chat), &Limits::default()).unwrap();
        assert_eq!(response.status(), error.status());
        let v: Value = serde_json::from_slice(response.body().as_bytes()).unwrap();
        assert_eq!(
            v,
            json!({"error":{"message":error.message(),"type":"teeport_error","code":error.code(),"param":null}})
        );
        let headers = response.headers();
        assert_fixed_headers(&response);
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "Cache-Control" && v == "no-store"));
        assert!(headers
            .iter()
            .any(|(k, v)| *k == "X-Content-Type-Options" && v == "nosniff"));
        let id = &headers
            .iter()
            .find(|(k, _)| *k == "X-Request-ID")
            .unwrap()
            .1;
        assert_eq!(id.len(), 32);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert!(ids.insert(id.clone()));
        assert_eq!(
            headers.iter().any(|(k, _)| *k == "WWW-Authenticate"),
            error.status() == 401
        );
        assert_eq!(
            headers.iter().any(|(k, v)| *k == "Allow" && v == "POST"),
            error == MethodNotAllowed
        );
    }
}

#[test]
fn readiness_failure_has_one_local_no_retry_hint_and_unchanged_body() {
    let response = PreparedResponse::ready(false, &Limits::default()).unwrap();
    assert_eq!(response.status(), 503);
    assert_eq!(response.body().as_bytes(), br#"{"status":"not_ready"}"#);
    assert_fixed_headers(&response);
}

#[test]
fn successful_status_catalog_and_completion_responses_omit_retry_hints() {
    let limits = Limits::default();
    let result = AssistantResult::Text { text: "x".into() };
    let v = view(&result);
    for response in [
        PreparedResponse::health(&limits).unwrap(),
        PreparedResponse::ready(true, &limits).unwrap(),
        PreparedResponse::models(&ModelAliases::default(), &limits).unwrap(),
        PreparedResponse::new(
            200,
            "application/json",
            None,
            encode(&v, false, false, &limits).unwrap(),
        )
        .unwrap(),
        PreparedResponse::new(
            200,
            "text/event-stream",
            None,
            encode(&v, true, true, &limits).unwrap(),
        )
        .unwrap(),
    ] {
        assert_eq!(response.status(), 200);
        assert_fixed_headers(&response);
    }
}

#[test]
fn method_errors_keep_endpoint_allow_headers_and_suppress_retries() {
    for endpoint in [
        Endpoint::Health,
        Endpoint::Ready,
        Endpoint::Models,
        Endpoint::Chat,
    ] {
        let response =
            PreparedResponse::error(Error::MethodNotAllowed, Some(endpoint), &Limits::default())
                .unwrap();
        assert_fixed_headers(&response);
        assert_eq!(
            response
                .headers()
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("allow"))
                .unwrap()
                .1,
            endpoint.allow()
        );
    }
}

#[test]
fn health_readiness_models_have_no_upstream_or_admission_dependency() {
    let l = Limits::default();
    assert_eq!(
        PreparedResponse::health(&l).unwrap().body().as_bytes(),
        br#"{"status":"ok"}"#
    );
    assert_eq!(PreparedResponse::ready(false, &l).unwrap().status(), 503);
    assert_eq!(
        PreparedResponse::ready(true, &l).unwrap().body().as_bytes(),
        br#"{"status":"ready"}"#
    );
    let empty = PreparedResponse::models(&ModelAliases::default(), &l).unwrap();
    assert_eq!(empty.body().as_bytes(), br#"{"object":"list","data":[]}"#);
    let aliases = ModelAliases::from_policy_eligible(vec!["reviewed".into()]).unwrap();
    let body = PreparedResponse::models(&aliases, &l).unwrap();
    let v: Value = serde_json::from_slice(body.body().as_bytes()).unwrap();
    assert_eq!(
        v,
        json!({"object":"list","data":[{"id":"reviewed","object":"model","created":0,"owned_by":"teeport"}]})
    );
}
