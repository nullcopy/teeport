use super::*;
use crate::{profiles, ProfileKind};

fn reference() -> Measurement {
    profiles::measurement(&profiles::tests::bytes(ProfileKind::Measurement)).unwrap()
}
fn policy() -> crate::Policy {
    crate::schema::tests::production()
}

#[test]
fn every_reportdata_byte_matters_including_padding_and_nonce_tail() {
    // Comparison-only synthetic data, not an authenticated CPU fixture.
    let expected = [0x5a; 64];
    assert_eq!(compare_report_data(&expected, &expected), Ok(()));
    for index in 0..64 {
        let mut changed = expected;
        changed[index] ^= 1;
        assert_eq!(
            compare_report_data(&changed, &expected),
            Err(CpuPolicyError::KeyBindingMismatch)
        );
    }
}

#[test]
fn layout_is_selected_once_and_v2_does_not_imply_tls() {
    // Frozen independent Python/OpenSSL/Keccak vectors from teeport-crypto.
    let record = include_str!("../../../teeport-crypto/tests/vectors.txt")
        .split("\n\n")
        .next()
        .unwrap();
    let fields = record
        .lines()
        .map(|line| line.split_once('=').unwrap())
        .collect::<std::collections::BTreeMap<_, _>>();
    let key = CanonicalPublicKey::from_hex(fields["recipient_public"]).unwrap();
    let challenge = Challenge(std::array::from_fn(|i| i as u8));
    let spki = SpkiSha256(std::array::from_fn(|i| i as u8 + 32));
    for (name, input, tag, vector) in [
        (
            "legacy-address-nonce-v1",
            None,
            CpuBindingLayout::AddressNonceV1,
            "report_v1",
        ),
        (
            "legacy-address-spki-nonce-v2",
            Some(spki),
            CpuBindingLayout::AddressSpkiNonceV2,
            "report_v2",
        ),
    ] {
        let (layout, selected) = selected_binding(name, input).unwrap();
        assert_eq!(selected, tag);
        let expected = fixed_hex::<64>(fields[vector]).unwrap();
        assert_eq!(
            compare_report_data(
                layout.expected_report_data(&key, challenge).as_bytes(),
                &expected
            ),
            Ok(())
        );
        assert_eq!(
            compare_report_data(
                layout
                    .expected_report_data(&key, Challenge([0xff; 32]))
                    .as_bytes(),
                &expected
            ),
            Err(CpuPolicyError::KeyBindingMismatch)
        );
    }
    for (name, input) in [
        ("auto", None),
        ("legacy-address-spki-nonce-v2", None),
        ("legacy-address-nonce-v1", Some(spki)),
    ] {
        assert!(matches!(
            selected_binding(name, input),
            Err(CpuPolicyError::FormatUnsupported)
        ));
    }
    let (v1, _) = selected_binding("legacy-address-nonce-v1", None).unwrap();
    let (v2, _) = selected_binding("legacy-address-spki-nonce-v2", Some(spki)).unwrap();
    assert_eq!(
        compare_report_data(
            v1.expected_report_data(&key, challenge).as_bytes(),
            v2.expected_report_data(&key, challenge).as_bytes()
        ),
        Err(CpuPolicyError::KeyBindingMismatch)
    );
}

#[test]
fn quote_profile_checks_all_raw_fields_not_just_mrtd() {
    // Literal comparison vectors are not a VerifiedCpu or a workload approval.
    let reference = reference();
    let mut values = [[0x11; 48], [0x11; 48], [0x22; 48], [0x33; 48], [0x44; 48]];
    let view = |v: &[[u8; 48]; 5], attrs| {
        compare_quote(
            &reference,
            &QuoteMeasurements {
                version: 4,
                mrtd: &v[0],
                rtmrs: [&v[1], &v[2], &v[3], &v[4]],
                attributes: attrs,
            },
        )
    };
    assert_eq!(view(&values, &[0; 8]), Ok(()));
    for index in 0..5 {
        values[index][47] ^= 1;
        assert_eq!(
            view(&values, &[0; 8]),
            Err(CpuPolicyError::WorkloadUnapproved)
        );
        values[index][47] ^= 1;
    }
    assert_eq!(
        view(&values, &[1; 8]),
        Err(CpuPolicyError::WorkloadUnapproved)
    );
    let mut reference = reference;
    reference.quote_format = "tdx-v5".into();
    assert_eq!(
        compare_quote(
            &reference,
            &QuoteMeasurements {
                version: 4,
                mrtd: &values[0],
                rtmrs: [&values[1], &values[2], &values[3], &values[4]],
                attributes: &[0; 8]
            }
        ),
        Err(CpuPolicyError::FormatUnsupported)
    );
}

#[test]
fn replay_identity_uses_official_appinfo_hashes_and_exact_config_digest() {
    let reference = reference();
    let p = policy();
    let mut actual = BootMeasurements {
        vm_config: [0x22; 32],
        os_image: &[0x11; 32],
        compose: &[0x11; 32],
        mr_system: [0x33; 32],
        mr_aggregated: [0x44; 32],
        key_provider_info: b"abc",
    };
    // Synthetic comparison-only vectors; no MeasurementFindings is fabricated.
    let workload = &p.data.workloads[0];
    assert_eq!(compare_boot(&reference, workload, &actual), Ok(()));
    actual.vm_config[31] ^= 1;
    assert_eq!(
        compare_boot(&reference, workload, &actual),
        Err(CpuPolicyError::WorkloadUnapproved)
    );
    actual.vm_config[31] ^= 1;
    for field in 0..5 {
        let mut changed = BootMeasurements { ..actual };
        match field {
            0 => changed.os_image = &[0x12; 32],
            1 => changed.compose = &[0x12; 32],
            2 => changed.mr_system[31] ^= 1,
            3 => changed.mr_aggregated[31] ^= 1,
            _ => changed.key_provider_info = b"abd",
        }
        assert_eq!(
            compare_boot(&reference, workload, &changed),
            Err(CpuPolicyError::WorkloadUnapproved)
        );
    }
    assert_eq!(compare_evidence_identity([1; 32], [1; 32], [1; 32]), Ok(()));
    assert_eq!(
        compare_evidence_identity([2; 32], [1; 32], [1; 32]),
        Err(CpuPolicyError::EvidenceMismatch)
    );
    assert_eq!(
        compare_evidence_identity([1; 32], [1; 32], [2; 32]),
        Err(CpuPolicyError::EvidenceMismatch)
    );
}

#[test]
fn matched_cpu_fields_cannot_remove_other_required_proofs() {
    for gap in [
        CpuPolicyGap::ChallengeFreshness,
        CpuPolicyGap::CurrentClockAndFloor,
        CpuPolicyGap::ArtifactAndLeaseValidity,
        CpuPolicyGap::RequestLivenessAndCredentialScope,
        CpuPolicyGap::KeyCustody,
        CpuPolicyGap::GpuDeviceCountAndState,
        CpuPolicyGap::CpuGpuRelationship,
        CpuPolicyGap::ConfidentialServingPath,
        CpuPolicyGap::KmsRootAuthentication,
    ] {
        assert!(BINDING_GAPS.contains(&gap));
        assert!(POLICY_GAPS.contains(&gap));
    }
    assert!(BINDING_GAPS.contains(&CpuPolicyGap::WorkloadMeasurements));
    assert!(!POLICY_GAPS.contains(&CpuPolicyGap::WorkloadMeasurements));
}

#[test]
fn selection_denies_unknown_routes_workloads_and_snapshot_substitution() {
    let mut p = policy();
    assert!(matches!(
        route_for(&p, "missing"),
        Err(CpuPolicyError::RouteUnapproved)
    ));
    let route = route_for(&p, "route").unwrap();
    assert!(matches!(
        workload_for(&p, route, "missing"),
        Err(CpuPolicyError::WorkloadUnapproved)
    ));
    assert!(workload_for(&p, route, "workload").is_ok());
    let digest = PolicyDigest::hash(b"selected policy").unwrap();
    let other = PolicyDigest::hash(b"other policy").unwrap();
    let id = "route".parse().unwrap();
    let other_id = "other".parse().unwrap();
    assert_eq!(compare_selection(digest, 1, &id, digest, 1, &id), Ok(()));
    for (hash, epoch, route) in [(other, 1, &id), (digest, 2, &id), (digest, 1, &other_id)] {
        assert_eq!(
            compare_selection(digest, 1, &id, hash, epoch, route),
            Err(CpuPolicyError::PolicyInvalid)
        );
    }
    p.data.routes[0].workload_ids.clear();
    assert!(matches!(
        workload_for(&p, &p.data.routes[0], "workload"),
        Err(CpuPolicyError::WorkloadUnapproved)
    ));
}

fn genuine_cpu() -> (teeport_attestation::OfflineCpuVerifier, VerifiedCpu) {
    use teeport_attestation::{ImmutableArtifact, OfflineCpuVerifier};
    // Public historical Intel-root fixture, never a fabricated VerifiedCpu.
    let collateral =
        include_bytes!("../../../teeport-attestation/fixtures/tdx_quote_collateral.json");
    let path = std::env::var_os("TEEPORT_POLICY_CPU_COLLATERAL")
        .expect("immutable CPU collateral fixture prerequisite missing");
    let artifact = ImmutableArtifact::load(
        std::path::Path::new(&path),
        Sha256::digest(collateral).into(),
    )
    .expect("immutable CPU collateral fixture invalid");
    let verifier = OfflineCpuVerifier::new(artifact).expect("CPU collateral fixture invalid");
    let quote = include_bytes!("../../../teeport-attestation/fixtures/tdx_quote_exact");
    let cpu = verifier
        .verify(quote, 1_750_330_000, 1_750_330_000)
        .expect("historical CPU fixture failed authentication");
    (verifier, cpu)
}

#[test]
#[ignore = "requires immutable historical CPU collateral fixture, not live evidence"]
fn authentic_stored_qvl_quote_rejects_unrelated_key_nonce_and_layout() {
    let (verifier, cpu) = genuine_cpu();
    let key = CanonicalPublicKey::from_hex(concat!(
        "0479be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
        "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
    ))
    .unwrap();
    let other_key = include_str!("../../../teeport-crypto/tests/vectors.txt")
        .lines()
        .find_map(|line| line.strip_prefix("recipient_public="))
        .unwrap();
    let other_key = CanonicalPublicKey::from_hex(other_key).unwrap();
    assert!(key != other_key);
    for key in [&key, &other_key] {
        for nonce in [Challenge([1; 32]), Challenge([2; 32])] {
            assert!(matches!(
                binding_match(&cpu, "legacy-address-nonce-v1", key, nonce, None),
                Err(CpuPolicyError::KeyBindingMismatch)
            ));
            assert!(matches!(
                binding_match(
                    &cpu,
                    "legacy-address-spki-nonce-v2",
                    key,
                    nonce,
                    Some(SpkiSha256([3; 32]))
                ),
                Err(CpuPolicyError::KeyBindingMismatch)
            ));
        }
    }
    assert_eq!(cpu.appraisal_utc_interval(), [1_750_330_000; 2]);
    let mut quote =
        include_bytes!("../../../teeport-attestation/fixtures/tdx_quote_exact").to_vec();
    quote[100] ^= 1;
    assert!(verifier
        .verify(&quote, 1_750_330_000, 1_750_330_000)
        .is_err());
}

#[test]
#[ignore = "requires immutable historical CPU collateral fixture, not live evidence"]
fn authentic_stored_qvl_measurements_reject_unapproved_reference_profile() {
    let (_, cpu) = genuine_cpu();
    let report = cpu.claims().report.as_td10().unwrap();
    let actual = QuoteMeasurements {
        version: cpu.claims().header.version,
        mrtd: &report.mr_td,
        rtmrs: [
            &report.rt_mr0,
            &report.rt_mr1,
            &report.rt_mr2,
            &report.rt_mr3,
        ],
        attributes: &report.td_attributes,
    };
    // References remain independent synthetic negatives, never copied from the
    // candidate quote and never treated as enrolled production measurements.
    assert_eq!(
        compare_quote(&reference(), &actual),
        Err(CpuPolicyError::WorkloadUnapproved)
    );
}
