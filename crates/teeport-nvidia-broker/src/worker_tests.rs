//! Ignored real-worker diagnostics. No fabricated replies or substituted worker.
use super::*;
use serde_json::Value;

struct Fixture {
    broker: Broker,
    evidence: Evidence,
    challenge: Challenge,
    devices: ExpectedDevices,
    assets: PathBuf,
}
fn fixture() -> Fixture {
    let path = |name| PathBuf::from(std::env::var_os(name).expect("missing test worker path"));
    let launcher = path("TEEPORT_TEST_NVIDIA_LAUNCHER");
    let worker = path("TEEPORT_TEST_NVIDIA_WORKER");
    let config = path("TEEPORT_TEST_NVIDIA_CONFIG");
    let assets = std::env::var_os("TEEPORT_TEST_NVIDIA_ASSETS")
        .map(PathBuf::from)
        .unwrap_or_else(|| config.parent().unwrap().to_path_buf());
    fixture_at(
        launcher,
        worker,
        config,
        assets,
        Some(Purpose::Qualification),
    )
}
fn fixture_at(
    launcher: PathBuf,
    worker: PathBuf,
    config: PathBuf,
    assets: PathBuf,
    expected_purpose: Option<Purpose>,
) -> Fixture {
    let config_bytes = read_config(&config).unwrap();
    let identity: ConfigIdentity = serde_json::from_slice(&config_bytes).unwrap();
    if let Some(purpose) = expected_purpose {
        assert!(identity.purpose == purpose);
    }
    let policy: [u8; 32] = hex::decode(identity.policy_sha256)
        .unwrap()
        .try_into()
        .unwrap();
    let pins = AdminPins {
        worker: DigestPin::new(hash_file(&worker, 64 * 1024 * 1024).unwrap()).unwrap(),
        config: DigestPin::new(sha(&config_bytes)).unwrap(),
        policy: DigestPin::new(policy).unwrap(),
        purpose: identity.purpose,
    };
    let broker = Broker::new(launcher, worker, config, pins).unwrap();
    let metadata: Value =
        serde_json::from_slice(&read_config(&assets.join("metadata.json")).unwrap()).unwrap();
    assert!(metadata["source_revision"] == SDK_REVISION);
    let nonce = metadata["fixture_nonce"].as_str().unwrap();
    let challenge = Challenge(hex::decode(nonce).unwrap().try_into().unwrap());
    let devices = ExpectedDevices::new(vec![metadata["fixture_device_serial"]
        .as_str()
        .unwrap()
        .into()])
    .unwrap();
    let body = std::fs::read_to_string(assets.join("historical.json")).unwrap();
    assert!(
        hex::encode(sha(body.as_bytes())) == metadata["artifacts"]["historical.json"]["sha256"]
    );
    Fixture {
        broker,
        evidence: Evidence::new(body).unwrap(),
        challenge,
        devices,
        assets,
    }
}

#[test]
#[ignore = "requires configured empty-cache worker, baseline assets, healthy clock, mandatory no-network sandbox"]
fn configured_empty_ocsp_worker_reaches_native_partial_appraisal() {
    let path =
        |name| PathBuf::from(std::env::var_os(name).expect("missing configured test worker path"));
    let launcher = path("TEEPORT_TEST_NVIDIA_LAUNCHER");
    let worker = path("TEEPORT_TEST_NVIDIA_WORKER");
    let config = path("TEEPORT_TEST_NVIDIA_CONFIG");
    let assets = path("TEEPORT_TEST_NVIDIA_ASSETS");
    // These checks inspect the test fixture only. Broker::new checks the closed
    // descriptor/config pins; the real native worker authenticates the cache.
    let value: Value = serde_json::from_slice(&read_config(&config).unwrap()).unwrap();
    let descriptor = value
        .get("ocsp_cache")
        .expect("configured cache descriptor required");
    assert!(descriptor.is_object() && !descriptor.is_null());
    assert_eq!(descriptor.as_object().unwrap().len(), 2);
    let cache_path = PathBuf::from(descriptor["path"].as_str().unwrap());
    let cache = read_config(&cache_path).unwrap();
    assert!(descriptor["sha256"] == hex::encode(sha(&cache)));
    let cache: Value = serde_json::from_slice(&cache).unwrap();
    assert_eq!(cache.as_object().unwrap().len(), 2);
    assert!(cache["schema"] == "teeport.nvidia.ocsp-cache.v1");
    assert!(cache["pairs"].as_array().unwrap().is_empty());
    let f = fixture_at(launcher, worker, config, assets, None);
    // The authentic stored nonce is intentionally historical, never freshness.
    let findings = f
        .broker
        .diagnose(
            &f.evidence,
            &f.challenge,
            &f.devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &AtomicBool::new(false),
        )
        .unwrap();
    for check in [
        Check::Signature,
        Check::Chain,
        Check::Nonce,
        Check::DeviceSet,
        Check::Time,
    ] {
        assert_eq!(findings.status(check), Status::Pass);
    }
    for check in [
        Check::Revocation,
        Check::Rim,
        Check::SecureBoot,
        Check::DebugDisabled,
        Check::CcOn,
        Check::DevtoolsDisabled,
    ] {
        assert_eq!(findings.status(check), Status::Unknown);
    }
    assert!(findings.full_local_verification_attempted());
    assert!(findings.offline_ocsp_calls() > 0);
    assert!(findings.report_chain_validity().is_some());
    assert_eq!(findings.code(), Code::VerifierUnavailable);
}

#[test]
#[ignore = "requires packaged real launcher/worker/assets, healthy clock, mandatory no-network sandbox"]
fn historical_real_worker_establishes_only_partial_diagnostics() {
    let f = fixture();
    // Intentionally historical nonce: never a freshness or admission test.
    let findings = f
        .broker
        .diagnose(
            &f.evidence,
            &f.challenge,
            &f.devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &AtomicBool::new(false),
        )
        .unwrap();
    for check in [
        Check::Signature,
        Check::Chain,
        Check::Nonce,
        Check::DeviceSet,
        Check::Time,
    ] {
        assert_eq!(findings.status(check), Status::Pass);
    }
    for check in [
        Check::Revocation,
        Check::Rim,
        Check::SecureBoot,
        Check::DebugDisabled,
        Check::CcOn,
        Check::DevtoolsDisabled,
    ] {
        assert_eq!(findings.status(check), Status::Unknown);
    }
    assert_eq!(findings.code(), Code::VerifierUnavailable);
    assert!(findings.full_local_verification_attempted());
    assert!(findings.offline_ocsp_calls() > 0);
    assert!(findings.report_chain_validity().is_some());
}

#[test]
#[ignore = "requires packaged real launcher/worker/assets, healthy clock, mandatory no-network sandbox"]
fn real_worker_wrong_nonce_devices_and_missing_nras_key_remain_gaps() {
    let f = fixture();
    let cancel = AtomicBool::new(false);
    let wrong = Challenge([0xff; 32]);
    let findings = f
        .broker
        .diagnose(
            &f.evidence,
            &wrong,
            &f.devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &cancel,
        )
        .unwrap();
    assert_eq!(findings.code(), Code::NonceMismatch);
    assert_eq!(findings.status(Check::Nonce), Status::Unknown);
    // An echoed nonce cannot replace the signed report nonce.
    let mut value: Value = serde_json::from_str(&f.evidence.0).unwrap();
    for record in value.as_array_mut().unwrap() {
        record["nonce"] = Value::String(hex::encode(wrong.0));
    }
    let substituted = Evidence::new(serde_json::to_string(&value).unwrap()).unwrap();
    let findings = f
        .broker
        .diagnose(
            &substituted,
            &wrong,
            &f.devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &cancel,
        )
        .unwrap();
    assert_eq!(findings.code(), Code::NonceMismatch);
    let wrong_devices = ExpectedDevices::new(vec!["0".into()]).unwrap();
    let findings = f
        .broker
        .diagnose(
            &f.evidence,
            &f.challenge,
            &wrong_devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &cancel,
        )
        .unwrap();
    assert_eq!(findings.code(), Code::GpuStateUnacceptable);
    assert_eq!(findings.status(Check::DeviceSet), Status::Unknown);
    let detached: Value =
        serde_json::from_slice(&std::fs::read(f.assets.join("historical-nras.json")).unwrap())
            .unwrap();
    let tokens: Vec<Value> = detached[1].as_object().unwrap().values().cloned().collect();
    let nras = Evidence::new(serde_json::to_string(&tokens).unwrap()).unwrap();
    let findings = f
        .broker
        .diagnose(
            &nras,
            &f.challenge,
            &f.devices,
            Mode::NrasDeviceV4,
            Duration::from_secs(180),
            &cancel,
        )
        .unwrap();
    assert_eq!(findings.code(), Code::ChainUntrusted);
    assert_eq!(findings.status(Check::Signature), Status::Unknown);
    assert!(findings.report_chain_validity().is_none());
}

#[test]
#[ignore = "requires packaged real launcher/worker/assets, healthy clock, mandatory no-network sandbox"]
fn real_worker_signature_chain_and_surplus_mutations_deny_required_claims() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let f = fixture();
    let cancel = AtomicBool::new(false);
    let original: Value = serde_json::from_str(&f.evidence.0).unwrap();
    let mut damaged = original.clone();
    let mut signature = STANDARD
        .decode(damaged[0]["evidence"].as_str().unwrap())
        .unwrap();
    *signature.last_mut().unwrap() ^= 1;
    damaged[0]["evidence"] = Value::String(STANDARD.encode(signature));
    let bad = Evidence::new(serde_json::to_string(&damaged).unwrap()).unwrap();
    let result = f
        .broker
        .diagnose(
            &bad,
            &f.challenge,
            &f.devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &cancel,
        )
        .unwrap();
    assert_eq!(result.code(), Code::SignatureInvalid);
    assert_eq!(result.status(Check::Signature), Status::Unknown);
    let mut damaged = original.clone();
    let mut certificates = STANDARD
        .decode(damaged[0]["certificate"].as_str().unwrap())
        .unwrap();
    certificates.push(b'\n');
    certificates.extend(std::fs::read(f.assets.join("unrelated-negative.pem")).unwrap());
    damaged[0]["certificate"] = Value::String(STANDARD.encode(certificates));
    let bad = Evidence::new(serde_json::to_string(&damaged).unwrap()).unwrap();
    let result = f
        .broker
        .diagnose(
            &bad,
            &f.challenge,
            &f.devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &cancel,
        )
        .unwrap();
    assert_eq!(result.code(), Code::ChainUntrusted);
    assert!(result.report_chain_validity().is_none());
    let mut surplus = original.as_array().unwrap().clone();
    surplus.extend(original.as_array().unwrap().clone());
    let bad = Evidence::new(serde_json::to_string(&surplus).unwrap()).unwrap();
    let result = f
        .broker
        .diagnose(
            &bad,
            &f.challenge,
            &f.devices,
            Mode::GpuLocalV4,
            Duration::from_secs(180),
            &cancel,
        )
        .unwrap();
    assert_eq!(result.code(), Code::GpuStateUnacceptable);
    assert_eq!(result.status(Check::DeviceSet), Status::Unknown);
}

#[test]
#[ignore = "requires packaged real launcher/worker/assets, healthy clock, mandatory no-network sandbox"]
fn real_worker_rejects_hostile_nras_headers_without_fetches_or_trust() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let f = fixture();
    for (header, code) in [
        (
            r#"{"alg":"none","kid":"fixture"}"#,
            Code::AlgorithmUnsupported,
        ),
        (
            r#"{"alg":"HS256","kid":"fixture"}"#,
            Code::AlgorithmUnsupported,
        ),
        (
            r#"{"alg":"ES384","kid":"fixture","jku":"https://untrusted.invalid/"}"#,
            Code::EvidenceMalformed,
        ),
        (
            r#"{"alg":"ES384","kid":"fixture","x5u":"https://untrusted.invalid/"}"#,
            Code::EvidenceMalformed,
        ),
        (
            r#"{"alg":"ES384","kid":"fixture","crit":["unsupported"]}"#,
            Code::EvidenceMalformed,
        ),
        (
            r#"{"alg":"ES384","kid":"fixture","\u006bid":"other"}"#,
            Code::EvidenceMalformed,
        ),
    ] {
        let token = format!("{}.e30.AAAA", URL_SAFE_NO_PAD.encode(header));
        let evidence = Evidence::new(serde_json::to_string(&vec![token]).unwrap()).unwrap();
        let result = f
            .broker
            .diagnose(
                &evidence,
                &f.challenge,
                &f.devices,
                Mode::NrasDeviceV4,
                Duration::from_secs(180),
                &AtomicBool::new(false),
            )
            .unwrap();
        assert_eq!(result.code(), code);
        assert_eq!(result.status(Check::Signature), Status::Unknown);
        assert_eq!(result.status(Check::CcOn), Status::Unknown);
        assert!(result.report_chain_validity().is_none());
    }
}
