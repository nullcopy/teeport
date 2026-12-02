//! Production-path offline integration. Immutable launcher/worker artifacts and
//! the supported Linux namespaces are prerequisites, never bypassed by a mock.
use serde_json::json;
use teeport_codec::{AssistantResult, Limits, ValidatedRequest};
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

fn generation(text: &str) -> DecryptedGeneration {
    let key = ReplyKey::generate().unwrap();
    let limits = FieldLimits::new(4096).unwrap();
    let envelope = seal_field(&key.public_key(), text, limits).unwrap();
    let event =
        json!({"choices":[{"index":0,"delta":{"content":envelope},"finish_reason":"stop"}]});
    let mut parser = Parser::new("synthetic", teeport_wire::Limits::default()).unwrap();
    parser
        .feed(format!("data: {event}\n\ndata: [DONE]\n\n").as_bytes())
        .unwrap();
    parser
        .finish()
        .unwrap()
        .decrypt(&key, limits, 4096, 4, ReasoningChannel::Disabled)
        .unwrap()
}

fn request() -> ValidatedRequest {
    ValidatedRequest::parse(
        br#"{
        "model":"synthetic-local",
        "messages":[{"role":"user","content":"synthetic request"}],
        "tools":[{"type":"function","function":{"name":"read","parameters":{
            "type":"object","properties":{"x":{"type":"number","multipleOf":0.1}},
            "required":["x"],"additionalProperties":false
        }}}],
        "tool_choice":"required"
    }"#,
        Limits::default(),
    )
    .unwrap()
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn production_schema_worker_and_completed_wire_validate_calls() {
    let worker = worker();
    let prepared = request().prepare(&worker).unwrap();
    assert!(prepared.user_plaintext().contains("teeport.transcript/1"));
    let result = prepared
        .validate(generation(
            r#"{"kind":"call","name":"read","arguments":{"x":-0.3}}"#,
        ))
        .unwrap();
    assert_eq!(result.finish_reason(), "tool_calls");
    match result.result() {
        AssistantResult::Call {
            id,
            name,
            arguments,
        } => {
            assert_eq!(name, "read");
            assert_eq!(arguments, r#"{"x":-0.3}"#);
            assert!(id.starts_with("call_tp_"));
            assert_eq!(id.len(), 40);
        }
        _ => panic!("expected one validated call"),
    }
    for output in [
        r#"{"kind":"call","name":"read","arguments":{"x":0.25}}"#,
        r#"{"kind":"call","name":"read","arguments":{"x":0.100000000000000005}}"#,
        r#"{"kind":"call","name":"read","arguments":{"x":1,"x":2}}"#,
        r#"{"kind":"call","name":"read","arguments":{"x":"0.3"}}"#,
        r#"{"kind":"text","text":"not permitted by choice"}"#,
    ] {
        assert!(request()
            .prepare(&worker)
            .unwrap()
            .validate(generation(output))
            .is_err());
    }
}

#[test]
#[ignore = "requires immutable packaged schema artifacts and Linux sandbox support"]
fn cancellation_and_worker_unavailability_never_create_completions() {
    use std::sync::atomic::AtomicBool;
    let worker = worker();
    let cancelled = AtomicBool::new(true);
    assert!(request().prepare_cancellable(&worker, &cancelled).is_err());
    let prepared = request().prepare(&worker).unwrap();
    assert!(prepared
        .validate_cancellable(
            generation(r#"{"kind":"call","name":"read","arguments":{"x":0.3}}"#),
            &cancelled
        )
        .is_err());
    assert!(
        SchemaWorker::new("/not-an-immutable-launcher".into(), "/not-a-worker".into()).is_err()
    );
}
