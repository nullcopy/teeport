use teeport_foundation::policy::{
    FloorUpdate, PolicyDigest, PolicyError, PolicyFloorRecord, MAX_POLICY_BYTES,
};

const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
const ABC_SHA256: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

#[test]
fn policy_digest_matches_independent_sha256_vectors_and_exact_bytes() {
    for (input, expected) in [
        ("".as_bytes(), EMPTY_SHA256),
        ("abc".as_bytes(), ABC_SHA256),
    ] {
        let digest = PolicyDigest::hash(input).unwrap();
        assert_eq!(digest.to_string(), expected);
        assert_eq!(digest, expected.parse().unwrap());
        assert!(digest.verify_bytes(input).is_ok());
        let mut changed = input.to_vec();
        changed.push(b'\n');
        assert_eq!(
            digest.verify_bytes(&changed),
            Err(PolicyError::DigestMismatch)
        );
    }
    assert_eq!(
        PolicyDigest::hash(&vec![0; MAX_POLICY_BYTES + 1]),
        Err(PolicyError::SizeExceeded)
    );
}

#[test]
fn artifact_digest_preserves_its_own_bound_without_widening_policy_documents() {
    let mut artifact = vec![b'a'; MAX_POLICY_BYTES + 1];
    let maximum = artifact.len();
    let digest = PolicyDigest::hash_artifact(&artifact, maximum).unwrap();
    assert_eq!(
        digest.to_string(),
        "4a3f0c0c213adea174f9a3d4c13177315b588bdb2e9c1012d3d0bf0453ca0f6a"
    );
    assert_eq!(digest.verify_artifact_bytes(&artifact, maximum), Ok(()));
    assert_eq!(
        PolicyDigest::hash_artifact(&artifact, maximum - 1),
        Err(PolicyError::SizeExceeded)
    );
    assert_eq!(
        digest.verify_artifact_bytes(&artifact, maximum - 1),
        Err(PolicyError::SizeExceeded)
    );
    assert_eq!(
        PolicyDigest::hash(&artifact),
        Err(PolicyError::SizeExceeded)
    );
    assert_eq!(
        digest.verify_bytes(&artifact),
        Err(PolicyError::SizeExceeded)
    );
    artifact[maximum - 1] = b'b';
    assert_eq!(
        digest.verify_artifact_bytes(&artifact, maximum),
        Err(PolicyError::DigestMismatch)
    );
}

#[test]
fn policy_digest_is_lowercase_nonzero_and_exact_length() {
    for invalid in [
        "".to_owned(),
        "0".repeat(64),
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        "é".repeat(32),
        EMPTY_SHA256.to_uppercase(),
        format!(" {EMPTY_SHA256}"),
    ] {
        assert_eq!(
            invalid.parse::<PolicyDigest>(),
            Err(PolicyError::DigestInvalid)
        );
    }
    assert_eq!(
        PolicyDigest::from_bytes([0; 32]),
        Err(PolicyError::DigestInvalid)
    );
}

#[test]
fn floor_records_reject_rollback_and_same_epoch_substitution() {
    let digest = EMPTY_SHA256.parse().unwrap();
    let other = ABC_SHA256.parse().unwrap();
    let floor = PolicyFloorRecord::new(2, digest).unwrap();
    assert_eq!(floor.check_matches(1, digest), Err(PolicyError::Rollback));
    assert_eq!(
        floor.check_matches(2, other),
        Err(PolicyError::FloorMismatch)
    );
    assert_eq!(
        floor.check_matches(3, digest),
        Err(PolicyError::FloorMismatch)
    );
    assert!(floor.check_matches(2, digest).is_ok());
    assert_eq!(floor.check_update(&floor), Ok(FloorUpdate::Unchanged));
    assert_eq!(
        floor.check_update(&PolicyFloorRecord::new(3, other).unwrap()),
        Ok(FloorUpdate::Advance)
    );
    assert_eq!(
        floor.check_update(&PolicyFloorRecord::new(2, other).unwrap()),
        Err(PolicyError::FloorMismatch)
    );
    assert_eq!(
        floor.check_update(&PolicyFloorRecord::new(1, digest).unwrap()),
        Err(PolicyError::Rollback)
    );
    assert_eq!(
        PolicyFloorRecord::new(0, digest),
        Err(PolicyError::EpochInvalid)
    );
    let maximum = PolicyFloorRecord::new(u64::MAX, digest).unwrap();
    assert_eq!(maximum.check_update(&maximum), Ok(FloorUpdate::Unchanged));
}

#[test]
fn floor_record_json_is_closed_and_rejects_duplicate_decoded_members() {
    let body = format!(r#""schema_version":1,"epoch":2,"policy_sha256":"{EMPTY_SHA256}""#);
    let parsed: PolicyFloorRecord = serde_json::from_str(&format!("{{{body}}}")).unwrap();
    assert_eq!(parsed.epoch.get(), 2);
    for duplicate in [
        r#""epoch":3"#,
        r#""ep\u006fch":3"#,
        r#""schema_version":1"#,
        &format!(r#""policy_sha256":"{ABC_SHA256}""#),
        r#""unknown":"SYNTHETIC_PRIVATE_SENTINEL""#,
    ] {
        assert!(
            serde_json::from_str::<PolicyFloorRecord>(&format!("{{{body},{duplicate}}}")).is_err()
        );
    }
    for epoch in ["0", "-1", "1.0", "\"1\"", "18446744073709551616"] {
        assert!(serde_json::from_str::<PolicyFloorRecord>(&format!(
            r#"{{"schema_version":1,"epoch":{epoch},"policy_sha256":"{EMPTY_SHA256}"}}"#
        ))
        .is_err());
    }
    for version in ["0", "2", "1.0", "\"1\""] {
        assert!(serde_json::from_str::<PolicyFloorRecord>(&format!(
            r#"{{"schema_version":{version},"epoch":1,"policy_sha256":"{EMPTY_SHA256}"}}"#
        ))
        .is_err());
    }
    let serialized = serde_json::to_string(&parsed).unwrap();
    assert_eq!(
        serde_json::from_str::<PolicyFloorRecord>(&serialized).unwrap(),
        parsed
    );
}
