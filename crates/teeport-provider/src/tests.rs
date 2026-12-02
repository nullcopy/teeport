//! Low-level public-wire/key-pair properties without fabricating a codec context.
use super::*;
use serde_json::{json, Value};
use teeport_crypto::seal_field;

fn limits() -> ResponseLimits {
    ResponseLimits::new(&Limits::default()).unwrap()
}
fn parser(reply: &ReplyKey) -> GenerationParser {
    GenerationParser::new(reply.public_key(), "public-model", limits()).unwrap()
}
fn stream(delta: Value) -> Vec<u8> {
    let event = json!({"model":"public-model","choices":[{"index":0,"delta":delta,"finish_reason":"stop"}]});
    format!("data: {event}\n\ndata: [DONE]\n\n").into_bytes()
}
fn seal(reply: &ReplyKey, text: &str) -> String {
    seal_field(&reply.public_key(), text, FieldLimits::new(65536).unwrap()).unwrap()
}
fn parsed(reply: &ReplyKey, bytes: &[u8], fragment: usize) -> Result<CompletedGeneration, Error> {
    let mut p = parser(reply);
    for piece in bytes.chunks(fragment) {
        p.feed(piece)?;
    }
    p.finish()
}

#[test]
fn paired_response_decrypts_content_and_separate_reasoning_across_fragmentation() {
    let reply = ReplyKey::generate().unwrap();
    let content = r#"{"kind":"text","text":"content_canary 🦀"}"#;
    let reasoning = r#"reasoning_canary {"kind":"call","name":"not_a_call"}"#;
    let bytes =
        stream(json!({"content":seal(&reply,content),"reasoning_content":seal(&reply,reasoning)}));
    for fragment in [1, 2, 3, 7, 64, 65536] {
        let completed = parsed(&reply, &bytes, fragment).unwrap();
        let decrypted = open_completed(
            &reply,
            limits(),
            ReasoningChannel::ReasoningContent,
            completed,
        )
        .unwrap();
        assert_eq!(decrypted.content(), content);
        assert_eq!(decrypted.reasoning(), reasoning);
    }
}

#[test]
fn wrong_pair_recipient_and_ciphertext_never_return_decrypted_channels() {
    let reply = ReplyKey::generate().unwrap();
    let other = ReplyKey::generate().unwrap();
    let good = stream(json!({"content":seal(&reply,"content_canary")}));
    let completed = parsed(&reply, &good, 1).unwrap();
    assert!(matches!(
        open_completed(&other, limits(), ReasoningChannel::Disabled, completed),
        Err(Error::PairMismatch)
    ));
    let bad = stream(json!({"content":seal(&other,"content_canary")}));
    let completed = parsed(&reply, &bad, 1).unwrap();
    assert!(matches!(
        open_completed(&reply, limits(), ReasoningChannel::Disabled, completed),
        Err(Error::InvalidCompletion)
    ));
    let mut hex = seal(&reply, "content_canary").into_bytes();
    let n = hex.len() - 1;
    hex[n] = if hex[n] == b'0' { b'1' } else { b'0' };
    let mutated = String::from_utf8(hex).unwrap();
    let completed = parsed(&reply, &stream(json!({"content":mutated})), 1).unwrap();
    assert!(matches!(
        open_completed(&reply, limits(), ReasoningChannel::Disabled, completed),
        Err(Error::InvalidCompletion)
    ));
}

#[test]
fn duplicate_envelopes_cross_channel_replay_and_wrong_alias_fail_closed() {
    let reply = ReplyKey::generate().unwrap();
    let hex = seal(&reply, "canary");
    for (delta, mode) in [
        (
            json!({"content":hex,"reasoning_content":hex}),
            ReasoningChannel::ReasoningContent,
        ),
        (
            json!({"content":seal(&reply,"content"),"reasoning_content":hex}),
            ReasoningChannel::Disabled,
        ),
        (
            json!({"content":seal(&reply,"content"),"reasoning":hex}),
            ReasoningChannel::ReasoningContent,
        ),
        (
            json!({"content":seal(&reply,"content"),"reasoning":hex,"reasoning_content":seal(&reply,"other")}),
            ReasoningChannel::Reasoning,
        ),
    ] {
        let completed = parsed(&reply, &stream(delta), 1).unwrap();
        assert!(matches!(
            open_completed(&reply, limits(), mode, completed),
            Err(Error::InvalidCompletion)
        ));
    }
    let first = json!({"choices":[{"index":0,"delta":{"content":hex}}]});
    let last = json!({"choices":[{"index":0,"delta":{"content":hex},"finish_reason":"stop"}]});
    let bytes = format!("data: {first}\n\ndata: {last}\n\ndata: [DONE]\n\n");
    let completed = parsed(&reply, bytes.as_bytes(), 1).unwrap();
    assert!(matches!(
        open_completed(&reply, limits(), ReasoningChannel::Disabled, completed),
        Err(Error::InvalidCompletion)
    ));
}

#[test]
fn unterminated_or_invalid_wire_never_produces_completed_generation() {
    let reply = ReplyKey::generate().unwrap();
    let bytes = stream(json!({"content":seal(&reply,"canary")}));
    for n in 0..bytes.len() - 1 {
        assert!(parsed(&reply, &bytes[..n], 1).is_err());
    }
    for bytes in [
        b"data: [DONE]\n\n".as_slice(),
        b"data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n",
        b"data: {\"model\":\"wrong-model\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n",
    ] { assert!(parsed(&reply,bytes,1).is_err()); }
    let mut trailing = bytes.clone();
    trailing.extend_from_slice(b"data: [DONE]\n\n");
    assert!(parsed(&reply, &trailing, 1).is_err());
}

#[test]
fn configured_transport_plaintext_and_envelope_bounds_apply() {
    let reply = ReplyKey::generate().unwrap();
    let bytes = stream(json!({"content":seal(&reply,"canary")}));
    let mut small = limits();
    small.transport.body_bytes = bytes.len() - 1;
    small.transport.event_bytes = bytes.len() - 1;
    small.transport.line_bytes = bytes.len() - 1;
    let mut p = GenerationParser::new(reply.public_key(), "public-model", small).unwrap();
    assert!(matches!(p.feed(&bytes), Err(Error::Limit)));
    assert!(p.finish().is_err());
    let mut frame_limits = limits();
    frame_limits.frame = bytes.len() - 1;
    let mut p = GenerationParser::new(reply.public_key(), "public-model", frame_limits).unwrap();
    assert!(matches!(p.feed(&bytes), Err(Error::Limit)));
    assert!(matches!(p.feed(&bytes[..1]), Err(Error::Protocol)));
    assert!(p.finish().is_err());
    let completed = parsed(&reply, &bytes, 1).unwrap();
    small.plaintext = 5;
    assert!(matches!(
        open_completed(&reply, small, ReasoningChannel::Disabled, completed),
        Err(Error::InvalidCompletion)
    ));
    let bytes = stream(
        json!({"content":seal(&reply,"content"),"reasoning_content":seal(&reply,"reasoning")}),
    );
    let completed = parsed(&reply, &bytes, 1).unwrap();
    let mut small = limits();
    small.envelopes = 1;
    assert!(matches!(
        open_completed(&reply, small, ReasoningChannel::ReasoningContent, completed),
        Err(Error::InvalidCompletion)
    ));
    let completed = parsed(&reply, &bytes, 1).unwrap();
    let mut small = limits();
    small.field = FieldLimits::new(186).unwrap();
    assert!(matches!(
        open_completed(&reply, small, ReasoningChannel::ReasoningContent, completed),
        Err(Error::InvalidCompletion)
    ));
    for (line, event, records) in [(100, 100, 16384), (2097152, 2097152, 1)] {
        let mut small = limits();
        small.transport.line_bytes = line;
        small.transport.event_bytes = event;
        small.transport.records = records;
        let mut p = GenerationParser::new(reply.public_key(), "public-model", small).unwrap();
        let result = p.feed(&bytes).and_then(|_| p.finish().map(|_| ()));
        assert!(result.is_err());
    }
}

#[test]
fn public_headers_are_exact_key_pair_and_have_no_authority_or_credentials() {
    let recipient = ReplyKey::generate().unwrap().public_key();
    let reply = ReplyKey::generate().unwrap().public_key();
    let headers = PublicHeaders {
        recipient_hex: recipient.to_hex(),
        reply_hex: reply.to_hex(),
        recipient: recipient.clone(),
        reply: reply.clone(),
    };
    let fields = headers.fields();
    assert_eq!(fields.len(), 5);
    assert_eq!(fields[0], ("Content-Type", "application/json"));
    assert_eq!(fields[1], ("Accept", "text/event-stream"));
    assert_eq!(
        fields[2],
        ("X-Venice-TEE-Client-Pub-Key", reply.to_hex().as_str())
    );
    assert_eq!(
        fields[3],
        ("X-Venice-TEE-Model-Pub-Key", recipient.to_hex().as_str())
    );
    assert_eq!(fields[4], ("X-Venice-TEE-Signing-Algo", "ecdsa"));
    assert!(headers.unauthenticated_recipient() == &recipient);
    assert!(headers.reply_public_key() == &reply);
    for (_, value) in &fields[2..4] {
        assert_eq!(value.len(), 130);
        assert!(value.starts_with("04"));
        assert!(value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    }
}
