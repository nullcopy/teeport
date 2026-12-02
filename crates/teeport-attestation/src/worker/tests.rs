use super::*;
use std::io::Cursor;

fn payload() -> serde_json::Value {
    let fixture: serde_json::Value =
        serde_json::from_slice(include_bytes!("../../fixtures/quote-report.json")).unwrap();
    serde_json::json!({
        "version": 1, "profile": PROFILE, "operation": "cpu-runtime",
        "request_id": "11".repeat(32), "context_sha256": "22".repeat(32),
        "quote_hex": hex::encode(include_bytes!("../../fixtures/dstack_legacy_quote_exact")),
        "event_log": fixture["event_log"], "vm_config": fixture["vm_config"],
        "time": { "basis": "caller-healthy-utc-v1", "utc_lower": 1771500000u64, "utc_upper": 1771500000u64 }
    })
}

fn framed(bytes: &[u8]) -> Vec<u8> {
    let mut value = (bytes.len() as u32).to_be_bytes().to_vec();
    value.extend_from_slice(bytes);
    value
}

#[test]
fn exact_single_frame_requires_eof() {
    assert_eq!(frame(&mut Cursor::new(framed(b"{}"))).unwrap(), b"{}");
    let mut trailing = framed(b"{}");
    trailing.push(0);
    assert!(frame(&mut Cursor::new(trailing)).is_err());
    let mut multiple = framed(b"{}");
    multiple.extend_from_slice(&framed(b"{}"));
    assert!(frame(&mut Cursor::new(multiple)).is_err());
}

#[test]
fn truncation_empty_and_oversized_frames_deny() {
    for bytes in [
        vec![],
        vec![0],
        vec![0, 0, 0],
        vec![0; 4],
        ((MAX_OBJECT + 1) as u32).to_be_bytes().to_vec(),
        vec![0, 0, 0, 2, b'{'],
    ] {
        assert!(frame(&mut Cursor::new(bytes)).is_err());
    }
}

#[test]
fn literal_request_decoding_preserves_exact_quote_and_context() {
    let bytes = serde_json::to_vec(&payload()).unwrap();
    let (request, quote) = super::request(&bytes).unwrap();
    assert_eq!(
        quote,
        include_bytes!("../../fixtures/dstack_legacy_quote_exact")
    );
    assert_eq!(request.request_id, "11".repeat(32));
    assert_eq!(request.context_sha256, "22".repeat(32));
}

#[test]
fn unknown_duplicate_missing_and_wrong_type_fields_deny() {
    for mutation in 0..8 {
        let mut value = payload();
        match mutation {
            0 => value["verified"] = serde_json::json!(true),
            1 => {
                value.as_object_mut().unwrap().remove("context_sha256");
            }
            2 => value["version"] = serde_json::json!("1"),
            3 => value["operation"] = serde_json::json!("admit"),
            4 => value["profile"] = serde_json::json!("other"),
            5 => value["time"]["health"] = serde_json::json!(true),
            6 => value["time"]["utc_lower"] = serde_json::json!(1.5),
            _ => value["images"] = serde_json::json!([]),
        }
        assert!(request(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let mut duplicate = serde_json::to_vec(&payload()).unwrap();
    duplicate.pop();
    duplicate.extend_from_slice(br#","version":1}"#);
    assert!(request(&duplicate).is_err());
}

#[test]
fn hex_bounds_and_uncertainty_deny_before_decode() {
    for value in [
        "A0".to_owned(),
        "0".to_owned(),
        "gg".to_owned(),
        String::new(),
        "00".repeat(MAX_QUOTE_HEX / 2 + 1),
    ] {
        let mut request = payload();
        request["quote_hex"] = serde_json::json!(value);
        assert!(super::request(&serde_json::to_vec(&request).unwrap()).is_err());
    }
    for (low, high) in [(2, 1), (0, 61)] {
        let mut request = payload();
        request["time"]["utc_lower"] = serde_json::json!(low);
        request["time"]["utc_upper"] = serde_json::json!(high);
        assert!(super::request(&serde_json::to_vec(&request).unwrap()).is_err());
    }
    for value in ["ff".repeat(31), "FF".repeat(32), "00".repeat(33)] {
        assert!(digest(&value).is_err());
    }
}

#[test]
fn launcher_and_nested_configuration_are_closed() {
    let artifact = serde_json::json!({"path":"/nix/store/fixed", "sha256":"11".repeat(32)});
    let launch = serde_json::json!({"version":1,"config":artifact});
    assert!(parse::<LaunchConfig>(&serde_json::to_vec(&launch).unwrap()).is_ok());
    let mut extra = launch.clone();
    extra["config"]["url"] = serde_json::json!("https://invalid.example");
    assert!(parse::<LaunchConfig>(&serde_json::to_vec(&extra).unwrap()).is_err());
    let config = serde_json::json!({
        "version":1, "profile":PROFILE, "worker_sha256":"22".repeat(32),
        "collateral":artifact, "images":[]
    });
    assert!(parse::<Config>(&serde_json::to_vec(&config).unwrap()).is_ok());
    let mut extra = config.clone();
    extra["scratch_parent"] = serde_json::json!("/caller-controlled");
    assert!(parse::<Config>(&serde_json::to_vec(&extra).unwrap()).is_err());
}
