//! Offline retained-request integration, not observed model compliance or admission.
//! Requests stay byte-for-byte original. Sealed transcript replies are synthetic.
#![forbid(unsafe_code)]

use serde_json::{json, Value};
use teeport_codec::{AssistantResult, Limits, ValidatedRequest};
use teeport_crypto::{seal_field, FieldLimits, ReplyKey};
use teeport_schema::SchemaWorker;
use teeport_wire::{DecryptedGeneration, Parser, ReasoningChannel};

fn probe() -> Result<(), ()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() != 4 {
        return Err(());
    }
    let requests: Value =
        serde_json::from_slice(&std::fs::read(&args[0]).map_err(|_| ())?).map_err(|_| ())?;
    let plan: Value =
        serde_json::from_slice(&std::fs::read(&args[1]).map_err(|_| ())?).map_err(|_| ())?;
    // Both reviewed immutable artifacts are mandatory, including for text requests.
    let worker =
        SchemaWorker::new(args[2].clone().into(), args[3].clone().into()).map_err(|_| ())?;
    let requests = requests.as_array().ok_or(())?;
    let cases = plan["cases"].as_array().ok_or(())?;
    if requests.len() != 10
        || cases.len() != 2
        || plan["expected_posts"] != 10
        || plan["expected_rounds_per_case"] != 3
    {
        return Err(());
    }
    for (index, case) in cases.iter().enumerate() {
        let rounds = case["rounds"].as_array().ok_or(())?;
        let expected = if index == 0 {
            ["read", "edit", "shell"]
        } else {
            ["read", "write", "shell"]
        };
        if rounds.len() != 3
            || rounds
                .iter()
                .zip(expected)
                .any(|(round, name)| round["name"].as_str() != Some(name))
        {
            return Err(());
        }
    }

    // Test-only envelope construction through the real crypto and wire APIs.
    let generation = |text: &str| -> Result<DecryptedGeneration, ()> {
        let key = ReplyKey::generate().map_err(|_| ())?;
        let limits = FieldLimits::new(4096).map_err(|_| ())?;
        let envelope = seal_field(&key.public_key(), text, limits).map_err(|_| ())?;
        let event =
            json!({"choices":[{"index":0,"delta":{"content":envelope},"finish_reason":"stop"}]});
        let mut parser =
            Parser::new("synthetic", teeport_wire::Limits::default()).map_err(|_| ())?;
        parser
            .feed(format!("data: {event}\n\ndata: [DONE]\n\n").as_bytes())
            .map_err(|_| ())?;
        parser
            .finish()
            .map_err(|_| ())?
            .decrypt(&key, limits, 4096, 4, ReasoningChannel::Disabled)
            .map_err(|_| ())
    };

    let mut main = [0usize; 2];
    let mut title = [0usize; 2];
    let (mut prepared_count, mut calls, mut texts) = (0, 0, 0);
    let mut ids = std::collections::BTreeSet::new();
    for record in requests {
        let body = record["body_utf8"].as_str().ok_or(())?.as_bytes();
        // The codec receives the retained UTF-8 bytes, never a reserialized Value.
        let request = ValidatedRequest::parse(body, Limits::default()).map_err(|_| ())?;
        let protected = request.prepare(&worker).map_err(|_| ())?;
        prepared_count += 1;
        if !protected.user_plaintext().contains(teeport_codec::VERSION) {
            return Err(());
        }
        let original: Value = serde_json::from_slice(body).map_err(|_| ())?;
        if original != record["body"] {
            return Err(());
        }
        let phase = record["phase"].as_str().ok_or(())?;
        let index = cases
            .iter()
            .position(|case| case["id"].as_str() == Some(phase))
            .ok_or(())?;
        let case = &cases[index];
        let rounds = case["rounds"].as_array().ok_or(())?;
        let (synthetic, expected_call, expected_text) = match original["model"].as_str() {
            Some("coding-main") => {
                let step = main[index];
                if step >= 4
                    || original["messages"]
                        .as_array()
                        .ok_or(())?
                        .iter()
                        .filter(|message| message["role"] == "tool")
                        .count()
                        != step
                {
                    return Err(());
                }
                main[index] += 1;
                if step < 3 {
                    let round = &rounds[step];
                    (
                        json!({"kind":"call","name":round["name"],"arguments":round["arguments"]}),
                        Some(round),
                        None,
                    )
                } else {
                    let text = case["final"].as_str().ok_or(())?;
                    (json!({"kind":"text","text":text}), None, Some(text))
                }
            }
            Some("coding-title") => {
                title[index] += 1;
                if title[index] != 1 {
                    return Err(());
                }
                let text = case["title"].as_str().ok_or(())?;
                (json!({"kind":"text","text":text}), None, Some(text))
            }
            _ => return Err(()),
        };
        let plaintext = serde_json::to_string(&synthetic).map_err(|_| ())?;
        let completion = protected
            .validate(generation(&plaintext)?)
            .map_err(|_| ())?;
        if completion.reasoning().is_some()
            || completion.model() != original["model"].as_str().ok_or(())?
        {
            return Err(());
        }
        match (completion.result(), expected_call, expected_text) {
            (
                AssistantResult::Call {
                    id,
                    name,
                    arguments,
                },
                Some(round),
                None,
            ) => {
                let expected =
                    serde_json_canonicalizer::to_vec(&round["arguments"]).map_err(|_| ())?;
                if name != round["name"].as_str().ok_or(())?
                    || arguments.as_bytes() != expected.as_slice()
                    || completion.finish_reason() != "tool_calls"
                    || !id.starts_with("call_tp_")
                    || id.len() != 40
                    || !ids.insert(id.clone())
                {
                    return Err(());
                }
                calls += 1;
            }
            (AssistantResult::Text { text }, None, Some(expected)) => {
                if text != expected || completion.finish_reason() != "stop" {
                    return Err(());
                }
                texts += 1;
            }
            _ => return Err(()),
        }
    }
    if prepared_count != 10 || calls != 6 || texts != 4 || main != [4, 4] || title != [1, 1] {
        return Err(());
    }
    println!("coding-codec: prepared=10 synthetic_calls=6 synthetic_texts=4 isolated=true");
    Ok(())
}

fn main() {
    // Neither a dependency panic nor a local assertion may expose fixture content.
    std::panic::set_hook(Box::new(|_| {}));
    if !matches!(std::panic::catch_unwind(probe), Ok(Ok(()))) {
        eprintln!("coding-codec: failed");
        std::process::exit(1);
    }
}
