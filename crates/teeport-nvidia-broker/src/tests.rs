use super::*;
use serde_json::{json, Value};
use teeport_foundation::clock::{ClockSample, ElapsedWindow, KernelClockStatus};

#[test]
fn configured_ocsp_reference_is_closed_nonnullable_and_never_request_selected() {
    let base = json!({
        "schema":"teeport.nvidia.config.v1", "purpose":"qualification",
        "sdk_revision":SDK_REVISION, "policy_sha256":"1".repeat(64),
        "nras_keys":[], "rims":[]
    });
    let omitted: ConfigIdentity = serde_json::from_value(base.clone()).unwrap();
    assert!(omitted.ocsp_cache.is_none());
    let descriptor = json!({"path":"/nix/store/fixture/cache.json","sha256":"a".repeat(64)});
    let decode = |cache: Value| {
        let mut value = base.clone();
        value["ocsp_cache"] = cache;
        serde_json::from_value::<ConfigIdentity>(value)
    };
    let configured = decode(descriptor.clone()).unwrap();
    assert!(configured.ocsp_cache.as_ref().unwrap().valid());
    for bad in [
        Value::Null,
        json!(false),
        json!({}),
        json!({"path":"/nix/store/fixture/cache.json"}),
        json!({"path":"/nix/store/fixture/cache.json","sha256":"a".repeat(64),"trusted":true}),
    ] {
        assert!(decode(bad).is_err());
    }
    for (field, value) in [
        ("path", json!("/etc/passwd")),
        ("path", json!("relative")),
        ("path", json!("/nix/store/../mutable/cache.json")),
        ("sha256", json!("A".repeat(64))),
        ("sha256", json!("0".repeat(64))),
        ("sha256", json!("a".repeat(63))),
        ("sha256", json!("z".repeat(64))),
    ] {
        let mut bad = descriptor.clone();
        bad[field] = value;
        assert!(!decode(bad).unwrap().ocsp_cache.unwrap().valid());
    }
    // Only the pinned helper loads and authenticates referenced cache bytes.
    // Configuration syntax does not establish a cache hit or GPU verification.
}

fn pins() -> AdminPins {
    AdminPins {
        worker: DigestPin::new([1; 32]).unwrap(),
        config: DigestPin::new([2; 32]).unwrap(),
        policy: DigestPin::new([3; 32]).unwrap(),
        purpose: Purpose::Qualification,
    }
}
fn prepared(mode: Mode) -> Prepared {
    prepare(
        &pins(),
        &Evidence::new("[]".into()).unwrap(),
        &Challenge([4; 32]),
        &ExpectedDevices::new(vec!["fixture-a".into(), "fixture-b".into()]).unwrap(),
        mode,
        Time {
            lower: 100,
            upper: 102,
            lease_end: 282,
        },
    )
    .unwrap()
}
// Fabricated protocol records test parsing only, not evidence or GPU appraisal.
fn reply(context: &Context) -> Value {
    json!({
        "schema": "teeport.nvidia.findings.v1", "context": context,
        "purpose": "qualification", "sdk_revision": SDK_REVISION,
        "checks": {"signature":"unknown","chain":"unknown","nonce":"unknown","device_set":"unknown",
            "revocation":"unknown","rim":"unknown","secure_boot":"unknown","debug_disabled":"unknown",
            "cc_on":"unknown","devtools_disabled":"unknown","time":"unknown"},
        "code":"verifier_unavailable", "offline_ocsp_calls":0, "offline_rim_calls":0,
        "full_local_verification_attempted":false, "appraised_at_unix_seconds":101,
        "report_chain_validity":null, "gpu_requirements_established":false,
        "cpu_gpu_relationship":"unknown", "runtime_execution":"unknown", "admission":false
    })
}
fn parse(value: &Value, expected: &Context) -> Result<DiagnosticFindings, Error> {
    parse_reply(
        &serde_json::to_vec(value).unwrap(),
        expected,
        Purpose::Qualification,
    )
}
fn local_partial(context: &Context) -> Value {
    let mut value = reply(context);
    for name in ["signature", "chain", "nonce", "device_set", "time"] {
        value["checks"][name] = json!("pass");
    }
    value["full_local_verification_attempted"] = json!(true);
    value["offline_ocsp_calls"] = json!(1);
    value["report_chain_validity"] = json!({"not_before": 1, "not_after": 1000});
    value
}

#[test]
fn every_reply_context_component_is_bound() {
    let p = prepared(Mode::GpuLocalV4);
    let good = reply(&p.context);
    assert!(parse(&good, &p.context).is_ok());
    let changes = [
        ("schema", json!("wrong")),
        ("request_id", json!("5".repeat(32))),
        ("evidence_sha256", json!("5".repeat(64))),
        ("nonce", json!("5".repeat(64))),
        ("expected_devices", json!(["fixture-b", "fixture-a"])),
        ("policy_sha256", json!("5".repeat(64))),
        ("helper_sha256", json!("5".repeat(64))),
        ("profile", json!("other")),
        ("mode", json!("nras-device-v4")),
        ("time", json!({"lower":100,"upper":103,"lease_end":282})),
        ("request_sha256", json!("5".repeat(64))),
        ("config_sha256", json!("5".repeat(64))),
    ];
    for (key, replacement) in changes {
        let mut v = good.clone();
        v["context"][key] = replacement;
        assert!(parse(&v, &p.context).is_err());
    }
    let other = prepared(Mode::GpuLocalV4);
    assert!(p.context.request_id != other.context.request_id);
    assert!(parse(&good, &other.context).is_err());
    let request: Value = serde_json::from_slice(&p.bytes).unwrap();
    assert!(p.context.request_sha256 == hex::encode(sha(&p.bytes)));
    assert!(p.context.evidence_sha256 == hex::encode(sha(b"[]")));
    assert!(request["nonce"] == hex::encode([4; 32]));
    assert!(request["expected_devices"] == json!(["fixture-a", "fixture-b"]));
    assert!(!good["context"]
        .as_object()
        .unwrap()
        .contains_key("evidence"));
}

#[test]
fn closed_shapes_unknown_missing_nested_duplicates_and_trailing_bytes() {
    let p = prepared(Mode::GpuLocalV4);
    let good = reply(&p.context);
    for pointer in ["", "/context", "/context/time", "/checks"] {
        let mut v = good.clone();
        v.pointer_mut(pointer)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .insert("extra".into(), json!(true));
        assert!(parse(&v, &p.context).is_err());
        let names: Vec<String> = good
            .pointer(pointer)
            .unwrap()
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        for name in names {
            let mut v = good.clone();
            v.pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .remove(&name);
            assert!(parse(&v, &p.context).is_err());
        }
    }
    let bytes = serde_json::to_string(&good).unwrap();
    for field in ["admission", "nonce", "lower", "signature", "request_id"] {
        let key = format!("\"{field}\":");
        let decoded_duplicate = format!("\"\\u{:04x}{}\":", field.as_bytes()[0], &field[1..]);
        let pos = bytes.find(&key).unwrap() + key.len();
        let value: &str = if field == "admission" {
            "false"
        } else if field == "lower" {
            "100"
        } else {
            "\"unknown\""
        };
        let bad = format!(
            "{}{value},{decoded_duplicate}{}",
            &bytes[..pos],
            &bytes[pos..]
        );
        assert!(parse_reply(bad.as_bytes(), &p.context, Purpose::Qualification).is_err());
    }
    for suffix in ["{}", "x"] {
        assert!(parse_reply(
            format!("{bytes}{suffix}").as_bytes(),
            &p.context,
            Purpose::Qualification
        )
        .is_err());
    }
    let mut deep = good.clone();
    deep["extra"] =
        serde_json::from_str(&format!("{}0{}", "[".repeat(10), "]".repeat(10))).unwrap();
    assert!(parse(&deep, &p.context).is_err());
    assert!(parse_reply(
        &vec![b' '; MAX_REPLY + 1],
        &p.context,
        Purpose::Qualification
    )
    .is_err());
}

#[test]
fn frozen_semantics_never_promote_diagnostics() {
    let p = prepared(Mode::GpuLocalV4);
    let good = local_partial(&p.context);
    let result = parse(&good, &p.context).unwrap();
    assert_eq!(result.status(Check::Signature), Status::Pass);
    assert_eq!(result.status(Check::Revocation), Status::Unknown);
    assert_eq!(result.code(), Code::VerifierUnavailable);
    assert!(result.report_chain_validity().is_some());
    for (pointer, replacement) in [
        ("/schema", json!("other")),
        ("/purpose", json!("production")),
        ("/sdk_revision", json!("wrong")),
        ("/admission", json!(true)),
        ("/gpu_requirements_established", json!(true)),
        ("/cpu_gpu_relationship", json!("pass")),
        ("/runtime_execution", json!("pass")),
        ("/checks/cc_on", json!("pass")),
        ("/checks/rim", json!("pass")),
        ("/checks/revocation", json!("pass")),
        ("/checks/secure_boot", json!("pass")),
        ("/checks/debug_disabled", json!("pass")),
        ("/checks/devtools_disabled", json!("pass")),
        ("/checks/signature", json!("fail")),
        ("/checks/signature", json!(true)),
        ("/checks/nonce", json!("unknown")),
        ("/checks/device_set", json!("unknown")),
        ("/checks/chain", json!("unknown")),
        ("/code", json!("raw-error-canary")),
        ("/offline_ocsp_calls", json!(129)),
        ("/offline_rim_calls", json!(129)),
        ("/offline_ocsp_calls", json!(-1)),
        ("/admission", json!(0)),
        ("/appraised_at_unix_seconds", json!(99)),
        ("/appraised_at_unix_seconds", json!(103)),
        ("/report_chain_validity", Value::Null),
        ("/report_chain_validity/not_before", json!(101)),
        ("/report_chain_validity/not_after", json!(282)),
        ("/report_chain_validity/not_after", json!(MAX_CERT_UTC + 1)),
    ] {
        let mut v = good.clone();
        *v.pointer_mut(pointer).unwrap() = replacement;
        assert!(parse(&v, &p.context).is_err());
    }
    let mut v = reply(&p.context);
    v["report_chain_validity"] = json!({"not_before": 1, "not_after": 1000});
    assert!(parse(&v, &p.context).is_err());
    v = good.clone();
    v["full_local_verification_attempted"] = json!(false);
    assert!(parse(&v, &p.context).is_err());
    let remote = prepared(Mode::NrasDeviceV4);
    assert!(parse(&reply(&remote.context), &remote.context).is_ok());
    let mut local_on_remote = local_partial(&remote.context);
    assert!(parse(&local_on_remote, &remote.context).is_err());
    local_on_remote["checks"]["chain"] = json!("unknown");
    local_on_remote["report_chain_validity"] = Value::Null;
    assert!(parse(&local_on_remote, &remote.context).is_err());
}

#[test]
fn numeric_lexical_forms_and_nullability_are_strict() {
    let p = prepared(Mode::GpuLocalV4);
    let good = serde_json::to_string(&reply(&p.context)).unwrap();
    for value in [
        "1e2",
        "100.0",
        "-0",
        "true",
        "\"100\"",
        "null",
        "18446744073709551616",
    ] {
        let bad = good.replace("\"lower\":100", &format!("\"lower\":{value}"));
        assert!(parse_reply(bad.as_bytes(), &p.context, Purpose::Qualification).is_err());
    }
    for key in [
        "appraised_at_unix_seconds",
        "offline_ocsp_calls",
        "offline_rim_calls",
    ] {
        let number = if key == "appraised_at_unix_seconds" {
            "101"
        } else {
            "0"
        };
        for value in [format!("{number}.0"), format!("{number}e0"), "true".into()] {
            let bad = good.replace(
                &format!("\"{key}\":{number}"),
                &format!("\"{key}\":{value}"),
            );
            assert!(parse_reply(bad.as_bytes(), &p.context, Purpose::Qualification).is_err());
        }
    }
    let partial = local_partial(&p.context);
    let mut v = partial.clone();
    v["report_chain_validity"]
        .as_object_mut()
        .unwrap()
        .remove("not_before");
    assert!(parse(&v, &p.context).is_err());
    v = partial;
    v["report_chain_validity"]["extra"] = json!(1);
    assert!(parse(&v, &p.context).is_err());
}

#[test]
fn incomplete_real_worker_shapes_and_remote_gaps_are_supported_without_authority() {
    let p = prepared(Mode::GpuLocalV4);
    let mut wrong_device = local_partial(&p.context);
    wrong_device["checks"]["device_set"] = json!("unknown");
    wrong_device["full_local_verification_attempted"] = json!(false);
    wrong_device["offline_ocsp_calls"] = json!(0);
    wrong_device["code"] = json!("gpu_state_unacceptable");
    assert!(parse(&wrong_device, &p.context).is_ok());
    let remote = prepared(Mode::NrasDeviceV4);
    let mut unsupported = reply(&remote.context);
    for name in ["signature", "nonce", "time", "device_set"] {
        unsupported["checks"][name] = json!("pass");
    }
    unsupported["code"] = json!("format_unsupported");
    let diagnostic = parse(&unsupported, &remote.context).unwrap();
    assert_eq!(diagnostic.status(Check::Chain), Status::Unknown);
    assert!(diagnostic.report_chain_validity().is_none());
    // Native claim-presence failures after signature/nonce appraisal stay gaps.
    for code in [
        "revoked",
        "collateral_expired",
        "chain_untrusted",
        "verifier_result_invalid",
    ] {
        unsupported["code"] = json!(code);
        assert!(parse(&unsupported, &remote.context).is_ok());
    }
}

fn sample(utc: Duration, elapsed: u64) -> ClockSample {
    let time = Duration::from_secs(elapsed);
    ClockSample {
        utc_before: utc,
        utc,
        elapsed: ElapsedWindow {
            monotonic_before: time,
            monotonic_after: time,
            boottime_before: time,
            boottime_after: time,
        },
        kernel: KernelClockStatus {
            state: 0,
            flags: 0,
            maxerror_micros: 100_000,
        },
    }
}
#[test]
fn clock_uncertainty_lease_and_release_do_not_gain_validity() {
    let before = sample(Duration::from_millis(100_500), 10);
    let health = before.assess(None).unwrap();
    let time = time_interval(&health, Duration::from_secs(180)).unwrap();
    assert!(time.lower == 100 && time.upper == 111 && time.lease_end == 291);
    assert!(time_interval(&health, Duration::ZERO).is_err());
    assert!(time_interval(&health, Duration::from_secs(181)).is_err());
    assert!(time_interval(&health, Duration::from_millis(1)).is_err());
    let mut large = before;
    large.kernel.maxerror_micros = 30_000_000;
    assert!(time_interval(&large.assess(None).unwrap(), Duration::from_secs(1)).is_err());
    let after = sample(Duration::from_millis(100_800), 11);
    assert!(check_end_time(
        &after.assess(Some(&before)).unwrap(),
        &time,
        Duration::from_secs(180)
    )
    .is_ok());
    // A normal multi-second native appraisal fits the explicit processing
    // envelope even though the trusted clock uncertainty remains only 0.1 s.
    let processed = sample(Duration::from_millis(102_800), 13);
    assert!(check_end_time(
        &processed.assess(Some(&before)).unwrap(),
        &time,
        Duration::from_secs(180)
    )
    .is_ok());
    assert_eq!(health.uncertainty(), Duration::from_millis(100));
    let p = prepare(
        &pins(),
        &Evidence::new("[]".into()).unwrap(),
        &Challenge([4; 32]),
        &ExpectedDevices::new(vec!["fixture".into()]).unwrap(),
        Mode::GpuLocalV4,
        time.clone(),
    )
    .unwrap();
    let mut expired_chain = local_partial(&p.context);
    expired_chain["appraised_at_unix_seconds"] = json!(102);
    expired_chain["report_chain_validity"]["not_after"] = json!(time.lease_end);
    assert!(parse(&expired_chain, &p.context).is_err());
    let late = sample(Duration::from_millis(111_100), 22);
    assert!(check_end_time(
        &late.assess(Some(&before)).unwrap(),
        &time,
        Duration::from_secs(180)
    )
    .is_err());
    let rollback = sample(Duration::from_secs(99), 11);
    assert!(rollback.assess(Some(&before)).is_err());
    let mut unsynced = after;
    unsynced.kernel.flags = 0x40;
    assert!(unsynced.assess(Some(&before)).is_err());
    let mut suspend = after;
    suspend.elapsed.boottime_before += Duration::from_secs(1);
    suspend.elapsed.boottime_after += Duration::from_secs(1);
    assert!(suspend.assess(Some(&before)).is_err());
}

#[test]
fn input_budget_secret_formatting_and_sanitized_errors() {
    assert!(DigestPin::new([0; 32]).is_err());
    assert!(ExpectedDevices::new(vec![]).is_err());
    assert!(ExpectedDevices::new(vec!["a".into(), "a".into()]).is_err());
    assert!(ExpectedDevices::new(vec!["a".repeat(129)]).is_err());
    assert!(Evidence::new(String::new()).is_err());
    assert!(Evidence::new("x".repeat(MAX_REQUEST_BYTES + 1)).is_err());
    let evidence = Evidence::new("\0".repeat(2 * 1024 * 1024)).unwrap();
    assert!(prepare(
        &pins(),
        &evidence,
        &Challenge([1; 32]),
        &ExpectedDevices::new(vec!["a".into()]).unwrap(),
        Mode::GpuLocalV4,
        Time {
            lower: 100,
            upper: 102,
            lease_end: 282
        }
    )
    .is_err());
    let flag = AtomicBool::new(true);
    assert_eq!(check_cancelled(&flag), Err(Error::Cancelled));
    assert_eq!(
        format!("{}", Error::InvalidResult),
        "verifier_result_invalid"
    );
}

#[test]
fn preencoded_evidence_preserves_exact_string_and_whole_request_hash() {
    let exact = "[{\"nonce\":\"\\u0061\",\"evidence\":\"é\"}]\n";
    let p = prepare(
        &pins(),
        &Evidence::new(exact.into()).unwrap(),
        &Challenge([4; 32]),
        &ExpectedDevices::new(vec!["fixture".into()]).unwrap(),
        Mode::GpuLocalV4,
        Time {
            lower: 100,
            upper: 111,
            lease_end: 291,
        },
    )
    .unwrap();
    let request: Value = serde_json::from_slice(&p.bytes).unwrap();
    assert!(request["evidence"].as_str() == Some(exact));
    assert!(p.context.evidence_sha256 == hex::encode(sha(exact.as_bytes())));
    assert!(p.context.request_sha256 == hex::encode(sha(&p.bytes)));
    assert!(request["time"] == json!({"lower":100,"upper":111,"lease_end":291}));
}

#[test]
fn pre_deserialization_limits_apply_independently_of_closed_record_shape() {
    let json = |value: &Value| serde_json::to_vec(value).unwrap();
    assert!(strict(&json(&json!("a".repeat(8192)))).is_ok());
    assert!(strict(&json(&json!("a".repeat(8193)))).is_err());
    let below = Value::Array(vec![Value::Array(vec![json!(0); 126]); 16]);
    let above = Value::Array(vec![Value::Array(vec![json!(0); 128]); 16]);
    assert!(strict(&json(&below)).is_ok());
    assert!(strict(&json(&above)).is_err());
    assert!(strict(format!("{}0{}", "[".repeat(7), "]".repeat(7)).as_bytes()).is_ok());
    assert!(strict(format!("{}0{}", "[".repeat(8), "]".repeat(8)).as_bytes()).is_err());
    let at = format!("0{}", " ".repeat(MAX_REPLY - 1));
    assert!(strict(at.as_bytes()).is_ok());
    assert!(strict(format!("{at} ").as_bytes()).is_err());
}
