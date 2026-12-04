//! Real enrolled socket qualification, not fresh CPU or route-admission evidence.
use std::{io::Read, path::PathBuf, sync::atomic::AtomicBool, time::Duration};
use teeport_attestation::{
    gpu::{LocalGpuManifest, LocalGpuVerifier},
    Error,
};
use teeport_crypto::Challenge;
use teeport_foundation::config::GpuHelper;
use teeport_nvidia_broker::{Check, DigestPin, EnrolledBroker, Evidence, Status};

fn input(name: &str) -> Vec<u8> {
    let path = PathBuf::from(std::env::var_os(name).expect("qualification input missing"));
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .unwrap()
        .take(8_388_609)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 8_388_608);
    bytes
}
#[test]
#[ignore = "requires immutable production-purpose GPU enrollment, real evidence, healthy kernel clock and root-owned isolated socket unit"]
fn actual_enrolled_socket_missing_state_never_constructs_verified_gpu() {
    let package: GpuHelper = serde_json::from_slice(&input("TEEPORT_TEST_GPU_PACKAGE")).unwrap();
    let manifest_bytes = input("TEEPORT_TEST_GPU_MANIFEST");
    let manifest = LocalGpuManifest::parse(&manifest_bytes).unwrap();
    let raw = String::from_utf8(input("TEEPORT_TEST_GPU_EVIDENCE")).unwrap();
    let nonce = hex::decode(std::env::var("TEEPORT_TEST_GPU_NONCE").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let challenge = Challenge(nonce);
    let cancelled = AtomicBool::new(false);
    let broker = EnrolledBroker::new(
        &package.enrollment.path,
        DigestPin::new(*manifest.enrollment_sha256.as_bytes()).unwrap(),
    )
    .unwrap();
    let evidence = Evidence::new(raw.clone()).unwrap();
    let findings = broker
        .appraise(&evidence, &challenge, Duration::from_secs(180), &cancelled)
        .unwrap();
    assert!(findings.complete().is_none());
    assert_eq!(findings.devices().count(), broker.expected_device_count());
    assert!(findings
        .devices()
        .any(|d| d.status(Check::Signature) == Status::Pass));
    assert!(findings
        .devices()
        .all(|d| d.status(Check::CcOn) != Status::Pass
            && d.status(Check::DevtoolsDisabled) != Status::Pass));
    let verifier = LocalGpuVerifier::new(&package, &manifest_bytes).unwrap();
    let result = verifier.verify(
        &raw,
        challenge,
        broker.expected_device_count(),
        Duration::from_secs(180),
        &cancelled,
    );
    assert!(matches!(result, Err(Error::RequiredClaimMissing)));
}
