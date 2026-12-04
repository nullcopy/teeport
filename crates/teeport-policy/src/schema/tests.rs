use super::*;
use serde_json::{json, Value};

pub(crate) fn fixture() -> Value {
    json!({
        "schema": "teeport.policy.v1", "profile": "legacy-confidential-v1",
        "epoch": 1, "purpose": "design-fixture",
        "not_before": "2026-12-01T00:00:00Z", "expires_at": "2027-01-01T00:00:00Z",
        "provenance": {"approval_sha256": "0".repeat(64), "reviewers": ["fixture-only"]},
        "limits": {
            "challenge_seconds":60,"admission_seconds":60,"execution_seconds":180,
            "collateral_cache_seconds":3600,"clock_uncertainty_seconds":30,
            "evidence_bytes":8388608,"collateral_object_bytes":8388608,
            "evidence_cache_entries":64,"collateral_cache_entries":256,
            "fetch_seconds":20,"total_verification_seconds":30,"fetches":16,"safe_fetch_attempts":2
        },
        "intel": {"tee":"tdx","tcb_statuses":["UpToDate"],"debug":false},
        "gpu": {"required":true,"cc_modes":["on"],"secure_boot":true,"debug":false,
            "devtools":false,"minimum_relationship_scope":"boot_bound"},
        "network_profiles": [], "verifier_profiles": [], "workloads": [], "routes": []
    })
}
fn digest() -> String {
    "1".repeat(64)
}
fn executable() -> &'static str {
    "/nix/store/00000000000000000000000000000000-helper/bin/helper"
}
pub(crate) fn production_value() -> Value {
    let mut p = fixture();
    p["purpose"] = json!("production");
    p["provenance"]["approval_sha256"] = json!(digest());
    p["network_profiles"] = json!([
        {"id":"venice","role":"venice","origin":"https://api.example.com",
            "paths":[{"path":"/v1/chat/completions","substitutions":[]}],"trust_bundle_sha256":digest()},
        {"id":"collateral","role":"collateral","origin":"https://intel.example.com:443",
            "paths":[{"path":"/v1/{fmspc}","substitutions":[{"name":"fmspc","kind":"lower_hex","max_bytes":12}]}],
            "trust_bundle_sha256":digest()},
        {"id":"nvidia","role":"nvidia","origin":"https://gpu.example.com",
            "paths":[{"path":"/v1/attest","substitutions":[]}],"trust_bundle_sha256":digest()}
    ]);
    p["verifier_profiles"] = json!([
        {"id":"intel","kind":"intel-local","artifact_sha256":digest(),"format_version":"v1",
            "trust_bundle_sha256":digest(),"claim_mapping_sha256":digest(),"network_ids":["collateral"]},
        {"id":"boot","kind":"measured-boot-helper","artifact_sha256":digest(),"format_version":"v1",
            "trust_bundle_sha256":digest(),"claim_mapping_sha256":digest(),"network_ids":[],
            "executable":executable(),"ipc_version":"v1"},
        {"id":"gpu","kind":"nvidia-helper","artifact_sha256":digest(),"format_version":"v1",
            "trust_bundle_sha256":digest(),"claim_mapping_sha256":digest(),"network_ids":["nvidia"],
            "executable":executable(),"ipc_version":"v1"}
    ]);
    p["workloads"] = json!([{
        "id":"workload","approval_sha256":digest(),"source_revision":"a".repeat(40),
        "os_image_sha256":digest(),"compose_sha256":digest(),"container_image_sha256s":[digest()],
        "measurement_profile_sha256":digest(),"key_custody_profile_sha256":digest(),
        "serving_path_profile_sha256":digest()
    }]);
    p["routes"] = json!([{
        "id":"route","model":"model","protocol":"venice-legacy","binding":"legacy-address-nonce-v1",
        "network_id":"venice","workload_ids":["workload"],"intel_verifier_id":"intel",
        "measured_boot_verifier_id":"boot","gpu_verifier_id":"gpu","credential_scope":"request-key",
        "required_properties":["cpu","key_nonce","workload","gpu_state","cpu_gpu_relationship","confidential_serving_path"],
        "permitted_unknown_properties":["exact_weights","per_request_gpu_execution",
            "post_observation_runtime_continuity","legacy_authenticated_exchange"]
    }]);
    p
}
pub(crate) fn production() -> Policy {
    parse(&production_value()).unwrap()
}
fn parse(v: &Value) -> Result<Policy, Error> {
    Policy::parse(&serde_json::to_vec(v).unwrap())
}

#[test]
fn fixture_and_structural_production_parse_without_admission() {
    assert!(parse(&fixture()).is_ok());
    assert_eq!(production().route_ids().collect::<Vec<_>>(), ["route"]);
    let mut p = fixture();
    p["purpose"] = json!("production");
    assert!(parse(&p).is_err());
}
#[test]
fn complete_u64_epoch_domain_without_jcs_rounding() {
    let mut p = fixture();
    for n in [1, 9_007_199_254_740_993, u64::MAX] {
        p["epoch"] = json!(n);
        assert_eq!(parse(&p).unwrap().epoch(), n);
    }
    for n in [json!(0), json!(-1), json!(1.0), json!("1"), json!(null)] {
        p["epoch"] = n;
        assert!(parse(&p).is_err());
    }
    let bytes = serde_json::to_string(&fixture())
        .unwrap()
        .replace("\"epoch\":1", "\"epoch\":18446744073709551616");
    assert!(Policy::parse(bytes.as_bytes()).is_err());
}
#[test]
fn every_object_rejects_unknown_and_duplicate_decoded_members() {
    let p = production_value();
    fn visit(value: &Value, whole: &Value, pointer: &str) {
        match value {
            Value::Object(map) => {
                let mut unknown = whole.clone();
                unknown
                    .pointer_mut(pointer)
                    .unwrap()
                    .as_object_mut()
                    .unwrap()
                    .insert("unexpected".into(), json!(true));
                assert!(parse(&unknown).is_err(), "{pointer}");
                // Replace this exact object with raw JSON carrying an escaped
                // duplicate of its first known field. No Value roundtrip can
                // hide a duplicate before the production decoder sees it.
                let (name, value) = map.iter().next().unwrap();
                let object = serde_json::to_string(value).unwrap();
                let key = serde_json::to_string(name).unwrap();
                let original = serde_json::to_string(value).unwrap();
                let target = serde_json::to_string(&Value::Object(map.clone())).unwrap();
                let escaped = format!("\"\\u{:04x}{}\"", name.as_bytes()[0], &name[1..]);
                let duplicate = format!("{{{key}:{object},{escaped}:{original},{}", &target[1..]);
                let bytes = serde_json::to_string(whole)
                    .unwrap()
                    .replacen(&target, &duplicate, 1);
                assert!(Policy::parse(bytes.as_bytes()).is_err(), "{pointer}");
                for (k, v) in map {
                    visit(v, whole, &format!("{pointer}/{k}"));
                }
            }
            Value::Array(array) => {
                for (i, v) in array.iter().enumerate() {
                    visit(v, whole, &format!("{pointer}/{i}"));
                }
            }
            _ => {}
        }
    }
    visit(&p, &p, "");
}
#[test]
fn frozen_minimum_cannot_be_weakened() {
    for (pointer, value) in [
        ("/intel/tee", json!("sgx")),
        ("/intel/tcb_statuses", json!(["OutOfDate"])),
        ("/intel/debug", json!(true)),
        ("/gpu/required", json!(false)),
        ("/gpu/cc_modes", json!(["ppcie"])),
        ("/gpu/secure_boot", json!(false)),
        ("/gpu/debug", json!(true)),
        ("/gpu/devtools", json!(true)),
        ("/gpu/minimum_relationship_scope", json!("unknown")),
        ("/profile", json!("other")),
        ("/schema", json!("other")),
        ("/routes/0/required_properties", json!(["cpu"])),
        (
            "/routes/0/permitted_unknown_properties",
            json!(["gpu_state"]),
        ),
        ("/routes/0/credential_scope", json!("global")),
        ("/routes/0/binding", json!("auto")),
    ] {
        let mut p = production_value();
        *p.pointer_mut(pointer).unwrap() = value;
        assert!(parse(&p).is_err(), "{pointer}");
    }
}
#[test]
fn every_limit_is_positive_integer_and_can_only_be_reduced() {
    let p = production_value();
    for (key, value) in p["limits"].as_object().unwrap() {
        for bad in [
            json!(0),
            json!(value.as_u64().unwrap() + 1),
            json!(-1),
            json!(1.0),
            json!(true),
            json!("1"),
            json!(u64::MAX),
        ] {
            let mut p = p.clone();
            p["limits"][key] = bad;
            assert!(parse(&p).is_err(), "{key}");
        }
        let mut p = p.clone();
        p["limits"][key] = json!(1);
        assert!(parse(&p).is_ok(), "{key}");
    }
}
#[test]
fn exact_references_roles_and_unique_arrays() {
    for (pointer, value) in [
        ("/routes/0/network_id", json!("collateral")),
        ("/routes/0/workload_ids", json!([])),
        ("/routes/0/workload_ids", json!(["missing"])),
        ("/routes/0/intel_verifier_id", json!("boot")),
        ("/routes/0/measured_boot_verifier_id", json!("intel")),
        ("/routes/0/gpu_verifier_id", json!("missing")),
        ("/verifier_profiles/0/network_ids", json!(["venice"])),
        ("/verifier_profiles/1/network_ids", json!(["collateral"])),
        ("/provenance/reviewers", json!([])),
        ("/provenance/reviewers", json!(["a", "a"])),
        ("/workloads/0/container_image_sha256s", json!([])),
        ("/workloads/0/source_revision", json!("latest")),
        (
            "/network_profiles/0/trust_bundle_sha256",
            json!("0".repeat(64)),
        ),
        (
            "/verifier_profiles/0/claim_mapping_sha256",
            json!("0".repeat(64)),
        ),
        (
            "/workloads/0/measurement_profile_sha256",
            json!("0".repeat(64)),
        ),
        ("/verifier_profiles/1/executable", json!("/usr/bin/helper")),
    ] {
        let mut p = production_value();
        *p.pointer_mut(pointer).unwrap() = value;
        assert!(parse(&p).is_err(), "{pointer}");
    }
    for name in [
        "network_profiles",
        "verifier_profiles",
        "workloads",
        "routes",
    ] {
        let mut p = production_value();
        let first = p[name][0].clone();
        p[name].as_array_mut().unwrap().push(first);
        assert!(parse(&p).is_err(), "{name}");
    }
}
#[test]
fn origins_paths_and_typed_substitutions_are_closed() {
    for origin in [
        "http://api.example.com",
        "https://user@api.example.com",
        "https://user:pw@api.example.com",
        "https://api.example.com:80",
        "https://api.example.com/",
        "https://api.example.com?q=x",
        "https://api.example.com#x",
        "https://*.example.com",
        "https://api.example.com.evil/",
    ] {
        let mut p = production_value();
        p["network_profiles"][0]["origin"] = json!(origin);
        assert!(parse(&p).is_err(), "{origin}");
    }
    for path in [
        "/v1/*",
        "/v1?q=*",
        "/v1/../x",
        "/v1/%2f",
        "//host/x",
        "/v1/{unbound}",
        "/v1/{fmspc}/suffix*",
        "/v1/{fmspc}?q=x",
    ] {
        let mut p = production_value();
        p["network_profiles"][1]["paths"][0]["path"] = json!(path);
        assert!(parse(&p).is_err(), "{path}");
    }
    for (key, value) in [
        ("kind", json!("url")),
        ("max_bytes", json!(0)),
        ("max_bytes", json!(129)),
        ("name", json!("wrong")),
    ] {
        let mut p = production_value();
        p["network_profiles"][1]["paths"][0]["substitutions"][0][key] = value;
        assert!(parse(&p).is_err());
    }
}
#[test]
fn time_bounds_size_depth_and_trailing_data() {
    let mut p = fixture();
    p["expires_at"] = json!("2027-01-01T00:00:01Z");
    assert!(parse(&p).is_err());
    p["expires_at"] = p["not_before"].clone();
    assert!(parse(&p).is_err());
    assert_eq!(
        Policy::parse(&vec![b' '; 1_048_577]).err(),
        Some(Error::ResourceLimit)
    );
    assert_eq!(
        Policy::parse("[".repeat(33).as_bytes()).err(),
        Some(Error::ResourceLimit)
    );
    assert!(Policy::parse(format!("{} {{}}", fixture()).as_bytes()).is_err());
}

#[test]
fn whole_uncertainty_interval_must_fit_policy_validity() {
    use teeport_foundation::clock::{ClockSample, ElapsedWindow, KernelClockStatus};
    let p = production();
    let start = p.data.not_before.0;
    let end = p.data.expires_at.0;
    let health = |utc: Duration, uncertainty: u64| {
        ClockSample {
            utc_before: utc,
            utc,
            elapsed: ElapsedWindow {
                monotonic_before: Duration::ZERO,
                monotonic_after: Duration::ZERO,
                boottime_before: Duration::ZERO,
                boottime_after: Duration::ZERO,
            },
            kernel: KernelClockStatus {
                state: 0,
                flags: 0,
                maxerror_micros: (uncertainty * 1_000_000) as i64,
            },
        }
        .assess(None)
        .unwrap()
    };
    assert_eq!(p.check_time(&health(start, 0)), Ok(()));
    assert_eq!(p.check_time(&health(start, 1)), Err(Error::Expired));
    assert_eq!(p.check_time(&health(end, 0)), Err(Error::Expired));
    assert_eq!(
        p.check_time(&health(end - Duration::from_secs(1), 1)),
        Err(Error::Expired)
    );
    assert_eq!(
        p.check_time(&health(end - Duration::from_secs(2), 1)),
        Ok(())
    );
    let mut value = production_value();
    value["limits"]["clock_uncertainty_seconds"] = json!(1);
    assert_eq!(
        parse(&value)
            .unwrap()
            .check_time(&health(start + Duration::from_secs(10), 2)),
        Err(Error::TimeUntrusted)
    );
}
pub(crate) fn limited_value() -> serde_json::Value {
    let mut p = production_value();
    p["profile"] = serde_json::json!("legacy-operator-trusted-route-v1");
    p["gpu"]["minimum_relationship_scope"] = serde_json::json!("operator_trusted");
    p["routes"][0]["serving_devices"] = serde_json::json!({"gpu_count":4});
    // Public synthetic budgets, not model approval.
    p["routes"][0]["token_limits"] = json!({
        "context_tokens":32768, "input_tokens":24576, "output_tokens":8192,
        "token_estimator":"utf8-bytes-v1"
    });
    p["routes"][0]["required_properties"] =
        serde_json::json!(["cpu", "key_nonce", "workload", "gpu_state"]);
    p["routes"][0]["permitted_unknown_properties"] =
        serde_json::json!(["cpu_gpu_relationship", "confidential_serving_path"]);
    p
}
#[test]
fn limited_token_limits_are_required_closed_and_strict_v1_is_unchanged() {
    let p = limited_value();
    assert!(parse(&p).is_ok());
    let mut missing = p.clone();
    missing["routes"][0]
        .as_object_mut()
        .unwrap()
        .remove("token_limits");
    assert!(parse(&missing).is_err());
    for value in [json!(null), json!({}), json!([])] {
        let mut changed = p.clone();
        changed["routes"][0]["token_limits"] = value;
        assert!(parse(&changed).is_err());
    }
    let limits = &p["routes"][0]["token_limits"];
    for key in limits.as_object().unwrap().keys() {
        let mut changed = p.clone();
        changed["routes"][0]["token_limits"]
            .as_object_mut()
            .unwrap()
            .remove(key);
        assert!(parse(&changed).is_err(), "{key}");
    }
    for key in ["context_tokens", "input_tokens", "output_tokens"] {
        for value in [
            json!(0),
            json!(-1),
            json!(1.5),
            json!("1"),
            json!(null),
            json!(teeport_foundation::tokens::MAX_TOKEN_CEILING + 1),
        ] {
            let mut changed = p.clone();
            changed["routes"][0]["token_limits"][key] = value;
            assert!(parse(&changed).is_err(), "{key}");
        }
    }
    for (key, value) in [
        ("input_tokens", json!(32769)),
        ("output_tokens", json!(32769)),
        ("token_estimator", json!("provider-tokenizer")),
        ("token_estimator", json!({"utf8-bytes-v1":null})),
        ("framing_tokens", json!(1024)),
    ] {
        let mut changed = p.clone();
        changed["routes"][0]["token_limits"][key] = value;
        assert!(parse(&changed).is_err(), "{key}");
    }
    let bytes = serde_json::to_string(&p).unwrap();
    let duplicate = bytes.replace(
        "\"token_estimator\":\"utf8-bytes-v1\"",
        "\"token_estimator\":\"utf8-bytes-v1\",\"token_\\u0065stimator\":\"utf8-bytes-v1\"",
    );
    assert!(Policy::parse(duplicate.as_bytes()).is_err());
    let mut strict = production_value();
    assert!(parse(&strict).is_ok());
    strict["routes"][0]["token_limits"] = limits.clone();
    assert!(parse(&strict).is_err());
    strict["routes"][0]["token_limits"] = json!(null);
    assert!(parse(&strict).is_err());
}

#[test]
fn reviewed_route_limits_are_exact_policy_values_not_config_values() {
    use teeport_foundation::config::Config;
    let mut p = limited_value();
    p["routes"][0]["token_limits"] = json!({
        "context_tokens":8000,"input_tokens":6000,"output_tokens":1000,
        "token_estimator":"utf8-bytes-v1"
    });
    let policy = parse(&p).unwrap();
    let caps = policy.reviewed_route_limits();
    assert_eq!(caps.len(), 1);
    assert_eq!(caps[0].policy_route.as_str(), "route");
    assert_eq!(
        (
            caps[0].context_tokens,
            caps[0].input_tokens,
            caps[0].output_tokens
        ),
        (8000, 6000, 1000)
    );
    let config = Config::parse(
        format!(
            "schema_version=1\npolicy_file=\"/etc/synthetic.json\"\npolicy_sha256=\"{}\"\n\
        [[routes]]\nalias=\"alias\"\nprotocol=\"venice-legacy\"\npolicy_route=\"route\"\n\
        context_tokens=8000\ninput_tokens=6000\noutput_tokens=1000\n\
        token_estimator=\"utf8-bytes-v1\"\n",
            "1".repeat(64)
        )
        .as_bytes(),
    )
    .unwrap();
    let estimators = [teeport_foundation::tokens::TOKEN_ESTIMATOR.parse().unwrap()];
    assert!(config.validate_route_references(&caps, &estimators).is_ok());
    for field in ["context", "input", "output"] {
        let mut widened = config.clone();
        match field {
            "context" => widened.routes[0].context_tokens += 1,
            "input" => widened.routes[0].input_tokens += 1,
            _ => widened.routes[0].output_tokens += 1,
        }
        assert!(
            widened
                .validate_route_references(&caps, &estimators)
                .is_err(),
            "{field}"
        );
    }
    let mut narrower = config;
    narrower.routes[0].context_tokens -= 1;
    narrower.routes[0].input_tokens -= 1;
    narrower.routes[0].output_tokens -= 1;
    assert!(narrower
        .validate_route_references(&caps, &estimators)
        .is_ok());
    assert_eq!(policy.reviewed_route_limits(), caps);
    assert!(production().reviewed_route_limits().is_empty());
}
#[test]
fn limited_profile_is_explicit_and_does_not_weaken_gpu_or_workload() {
    let p = limited_value();
    let parse = |v: &serde_json::Value| super::Policy::parse(&serde_json::to_vec(v).unwrap());
    assert!(parse(&p).is_ok());
    for (path, value) in [
        ("/gpu/required", serde_json::json!(false)),
        ("/gpu/secure_boot", serde_json::json!(false)),
        (
            "/gpu/minimum_relationship_scope",
            serde_json::json!("boot_bound"),
        ),
        (
            "/routes/0/required_properties",
            serde_json::json!(["cpu", "key_nonce", "workload"]),
        ),
        (
            "/routes/0/permitted_unknown_properties",
            serde_json::json!(["cpu_gpu_relationship"]),
        ),
        ("/profile", serde_json::json!("legacy-confidential-v1")),
    ] {
        let mut changed = p.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(parse(&changed).is_err(), "{path}");
    }
    let mut strict = production_value();
    strict["routes"][0]["permitted_unknown_properties"] =
        serde_json::json!(["cpu_gpu_relationship"]);
    assert!(parse(&strict).is_err());
}

#[test]
fn limited_serving_devices_are_required_closed_nonzero_and_distinct_from_local_topology() {
    let p = limited_value();
    let parse = |v: &serde_json::Value| super::Policy::parse(&serde_json::to_vec(v).unwrap());
    for count in [1, 4, 256] {
        let mut changed = p.clone();
        changed["routes"][0]["serving_devices"]["gpu_count"] = serde_json::json!(count);
        assert!(parse(&changed).is_ok());
    }
    for record in [
        serde_json::json!(null),
        serde_json::json!({}),
        serde_json::json!({"gpu_count":0}),
        serde_json::json!({"gpu_count":257}),
        serde_json::json!({"gpu_count":1.5}),
        serde_json::json!({"gpu_count":4,"attached":true}),
    ] {
        let mut changed = p.clone();
        changed["routes"][0]["serving_devices"] = record;
        assert!(parse(&changed).is_err());
    }
    let mut missing = p.clone();
    missing["routes"][0]
        .as_object_mut()
        .unwrap()
        .remove("serving_devices");
    assert!(parse(&missing).is_err());
    for record in [serde_json::json!(null), serde_json::json!({"gpu_count":4})] {
        let mut strict = production_value();
        strict["routes"][0]["serving_devices"] = record;
        assert!(parse(&strict).is_err());
    }
    let mut absent_path = p.clone();
    absent_path["workloads"][0]
        .as_object_mut()
        .unwrap()
        .remove("serving_path_profile_sha256");
    assert!(parse(&absent_path).is_ok());
    absent_path["workloads"][0]["serving_path_profile_sha256"] = serde_json::json!(null);
    assert!(parse(&absent_path).is_ok());
    let mut strict = production_value();
    strict["workloads"][0]["serving_path_profile_sha256"] = serde_json::json!(null);
    assert!(parse(&strict).is_err());
}
