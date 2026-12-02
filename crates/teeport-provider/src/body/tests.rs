//! Private serialization/crypto fixtures, not a protected transcript constructor.
use super::*;
use serde_json::{json, Value};
use teeport_crypto::{open_field, EnvelopeSet};

fn controls() -> PublicControls {
    PublicControls {
        max_tokens: 128,
        temperature: Some(json!(0.1)),
        top_p: Some(json!(0.8)),
    }
}
fn fields(body: &PrivateBody) -> [String; 2] {
    let v: Value = serde_json::from_slice(body.as_bytes()).unwrap();
    [
        v["messages"][0]["content"].as_str().unwrap().to_owned(),
        v["messages"][1]["content"].as_str().unwrap().to_owned(),
    ]
}
#[test]
fn exact_two_separate_encrypted_fields_and_frozen_public_whitelist() {
    let recipient = ReplyKey::generate().unwrap();
    let system = teeport_codec::SYSTEM_INSTRUCTION;
    let user = r#"{"codec":"teeport.transcript/1","messages":[{"content":"user_canary","role":"user"}],"tool_choice":{"mode":"none"},"tools":[]}"#;
    let (body, _) = seal_body(
        system,
        user,
        &controls(),
        &recipient.public_key(),
        "public-model",
        65536,
    )
    .unwrap();
    let v: Value = serde_json::from_slice(body.as_bytes()).unwrap();
    let mut keys: Vec<_> = v.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "max_tokens",
            "messages",
            "model",
            "stream",
            "temperature",
            "top_p",
            "venice_parameters"
        ]
    );
    assert_eq!(v["model"], "public-model");
    assert_eq!(v["stream"], true);
    assert_eq!(v["max_tokens"], 128);
    assert_eq!(v["temperature"], json!(0.1));
    assert_eq!(v["top_p"], json!(0.8));
    assert_eq!(
        v["venice_parameters"],
        json!({
            "include_venice_system_prompt":false,"enable_web_search":"off","enable_e2ee":true
        })
    );
    let messages = v["messages"].as_array().unwrap();
    assert_eq!(messages.len(), 2);
    for (index, role) in ["system", "user"].iter().enumerate() {
        let mut keys: Vec<_> = messages[index]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort_unstable();
        assert_eq!(keys, ["content", "role"]);
        assert_eq!(messages[index]["role"], *role);
    }
    let ciphertexts = fields(&body);
    let mut seen = EnvelopeSet::new(2).unwrap();
    for (hex, expected) in ciphertexts.iter().zip([system, user]) {
        assert!(hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
        assert_eq!(hex.len(), 186 + 2 * expected.len());
        assert_eq!(
            open_field(&recipient, hex, FieldLimits::new(65536).unwrap(), &mut seen)
                .unwrap()
                .plaintext(),
            expected
        );
    }
    let wrong_recipient = ReplyKey::generate().unwrap();
    assert!(open_field(
        &wrong_recipient,
        &ciphertexts[0],
        FieldLimits::new(65536).unwrap(),
        &mut EnvelopeSet::new(2).unwrap()
    )
    .is_err());
    let raw = std::str::from_utf8(body.as_bytes()).unwrap();
    for sensitive in [
        "user_canary",
        "teeport.transcript/1",
        "tool_choice",
        "tools",
        "kind",
    ] {
        assert!(!raw.contains(sensitive));
    }
}

#[test]
fn every_generation_has_new_reply_key_and_each_field_fresh_envelope() {
    let recipient = ReplyKey::generate().unwrap();
    let mut reply_keys = std::collections::BTreeSet::new();
    let mut envelopes = std::collections::BTreeSet::new();
    for _ in 0..16 {
        let (body, reply) = seal_body(
            "same",
            "same",
            &controls(),
            &recipient.public_key(),
            "model",
            65536,
        )
        .unwrap();
        assert!(reply_keys.insert(reply.public_key().to_hex()));
        for hex in fields(&body) {
            assert!(envelopes.insert(hex[..154].to_owned()));
        }
    }
}

#[test]
fn exact_escaped_json_size_preflight_counts_before_sealed_field_allocation() {
    let recipient = ReplyKey::generate().unwrap();
    for model in ["m", "m\"\\🦀", "public with space"] {
        for text in ["", "é🦀\n\0\\\"", "many_sensitive_bytes"] {
            let c = controls();
            let (predicted, a, b) =
                preflight(teeport_codec::SYSTEM_INSTRUCTION, text, &c, model, 65536).unwrap();
            assert_eq!(a, 186 + 2 * teeport_codec::SYSTEM_INSTRUCTION.len());
            assert_eq!(b, 186 + 2 * text.len());
            let (body, _) = seal_body(
                teeport_codec::SYSTEM_INSTRUCTION,
                text,
                &c,
                &recipient.public_key(),
                model,
                predicted as u64,
            )
            .unwrap();
            assert_eq!(body.as_bytes().len(), predicted);
            assert!(matches!(
                seal_body(
                    teeport_codec::SYSTEM_INSTRUCTION,
                    text,
                    &c,
                    &recipient.public_key(),
                    model,
                    predicted as u64 - 1
                ),
                Err(Error::Limit)
            ));
        }
    }
    assert_eq!(hex_size(usize::MAX), Err(Error::Limit));
    assert_eq!(map_crypto(CryptoError::Randomness), Error::Randomness);
    assert_eq!(map_crypto(CryptoError::Authentication), Error::Encryption);
}

#[test]
fn finite_writer_checks_single_large_write_and_escaping_without_partial_append() {
    let mut writer = BoundedWriter {
        bytes: Zeroizing::new(Vec::new()),
        limit: 8,
    };
    assert!(writer.write_all(&[b'x'; 9]).is_err());
    assert_eq!(writer.bytes.capacity(), 0);
    writer.write_all(b"12345678").unwrap();
    assert!(writer.write_all(b"9").is_err());
    assert_eq!(&*writer.bytes, b"12345678");
    let mut writer = BoundedWriter {
        bytes: Zeroizing::new(Vec::new()),
        limit: 8,
    };
    // A decoded scalar can serialize to six ASCII bytes plus quotes.
    serde_json::to_writer(&mut writer, &"\0").unwrap();
    assert_eq!(&*writer.bytes, br#""\u0000""#);
    assert!(serde_json::to_writer(&mut writer, &"\0").is_err());
    assert!(checked_length(usize::MAX, 1, usize::MAX).is_err());
}

#[test]
fn absent_sampling_fields_are_omitted_not_fabricated_or_aliased() {
    let recipient = ReplyKey::generate().unwrap();
    let c = PublicControls {
        max_tokens: 1,
        temperature: None,
        top_p: None,
    };
    let (body, _) = seal_body("s", "u", &c, &recipient.public_key(), "model", 65536).unwrap();
    let v: Value = serde_json::from_slice(body.as_bytes()).unwrap();
    for key in [
        "temperature",
        "top_p",
        "max_completion_tokens",
        "stream_options",
        "tools",
        "tool_choice",
        "parallel_tool_calls",
        "user",
        "metadata",
        "store",
        "stop",
    ] {
        assert!(v.get(key).is_none());
    }
}
