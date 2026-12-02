//! Production-root QVL regression inputs, not synthetic trust anchors.

use super::*;
use dcap_qvl::{intel::extract_cert_chain, QuoteClaims};
use der::Encode as _;
use x509_cert::{
    crl::{CertificateList, RevokedCert},
    Certificate,
};

type Crl = CertificateList<x509_cert::certificate::Rfc5280>;
const NOW: u64 = 1_751_000_000;
const LEGACY_NOW: u64 = 1_771_500_000;
const LATER_NOW: u64 = 1_794_008_710;
const QUOTE: &[u8] = include_bytes!("../../fixtures/tdx_quote_exact");
const LEGACY: &[u8] = include_bytes!("../../fixtures/dstack_legacy_quote_exact");
const SGX: &[u8] = include_bytes!("../../fixtures/sgx_quote");
const LATER: &[u8] = include_bytes!("../../fixtures/tdx_quote_td15ex");

fn original() -> QuoteCollateralV3 {
    serde_json::from_slice(include_bytes!("../../fixtures/tdx_quote_collateral.json")).unwrap()
}
fn legacy() -> QuoteCollateralV3 {
    serde_json::from_slice(include_bytes!(
        "../../fixtures/tdx_quote_outdated_collateral.json"
    ))
    .unwrap()
}
fn processor() -> QuoteCollateralV3 {
    serde_json::from_slice(include_bytes!("../../fixtures/sgx_quote_collateral.json")).unwrap()
}
fn later() -> QuoteCollateralV3 {
    serde_json::from_slice(include_bytes!(
        "../../fixtures/tdx_quote_td15ex_collateral.json"
    ))
    .unwrap()
}
fn crl(bytes: &[u8]) -> Crl {
    Crl::from_der(bytes).unwrap()
}

fn policy(now: u64) -> QuotePolicy {
    QuotePolicy::strict(now)
        .allow_dynamic_platform(true)
        .allow_cached_keys(true)
        .allow_smt(true)
}

fn direct(quote: &[u8], collateral: &QuoteCollateralV3, now: u64) -> Result<QuoteClaims, ()> {
    QuoteVerifier::new_prod()
        .with_config::<dcap_qvl::configs::RingConfig>()
        .verify_with_policy(quote, collateral.clone(), now, &policy(now))
        .map_err(|_| ())
}

fn wrapper(collateral: &QuoteCollateralV3) -> Result<OfflineCpuVerifier, Error> {
    let bytes = serde_json::to_vec(collateral).unwrap();
    let hash = Sha256::digest(&bytes).into();
    OfflineCpuVerifier::new(ImmutableArtifact::checked(bytes, hash).unwrap())
}

fn reject_both(collateral: &QuoteCollateralV3) {
    assert!(direct(QUOTE, collateral, NOW).is_err());
    assert!(wrapper(collateral)
        .and_then(|v| v.verify(QUOTE, NOW, NOW))
        .is_err());
}

fn current(bytes: &[u8], now: u64) {
    let parsed = crl(bytes);
    assert!(
        parsed
            .tbs_cert_list
            .this_update
            .to_unix_duration()
            .as_secs()
            <= now
    );
    assert!(
        parsed
            .tbs_cert_list
            .next_update
            .unwrap()
            .to_unix_duration()
            .as_secs()
            > now
    );
}

fn certs(quote: &[u8]) -> Vec<Certificate> {
    extract_cert_chain(&Quote::parse(quote).unwrap())
        .unwrap()
        .iter()
        .map(|der| Certificate::from_der(der).unwrap())
        .collect()
}

#[test]
fn authentic_baselines_cover_signed_nonempty_pck_revocation_lists() {
    for (quote, collateral, now, count) in [
        (QUOTE, original(), NOW, 44),
        (LEGACY, legacy(), LEGACY_NOW, 57),
    ] {
        let claims = direct(quote, &collateral, now).unwrap();
        assert_eq!(claims.tcb.status, dcap_qvl::TcbStatus::UpToDate);
        wrapper(&collateral)
            .unwrap()
            .verify(quote, now, now)
            .unwrap();
        let pck = crl(&collateral.pck_crl);
        let certificates = certs(quote);
        let revoked = pck.tbs_cert_list.revoked_certificates.as_ref().unwrap();
        assert_eq!(revoked.len(), count);
        assert_eq!(
            &pck.tbs_cert_list.issuer,
            certificates[0].tbs_certificate().issuer()
        );
        assert!(
            !revoked
                .iter()
                .any(|entry| &entry.serial_number
                    == certificates[0].tbs_certificate().serial_number())
        );
        // These authentic lists contain revocations, but not a matching supplied
        // PCK certificate. They do not exercise genuine target revocation denial.
        assert!(crl(&collateral.root_ca_crl)
            .tbs_cert_list
            .revoked_certificates
            .is_none());
    }
}

#[test]
fn both_crl_signatures_reject_with_identical_authenticated_tbs() {
    let baseline = original();
    direct(QUOTE, &baseline, NOW).unwrap();
    for root in [false, true] {
        let mut changed = baseline.clone();
        let bytes = if root {
            &mut changed.root_ca_crl
        } else {
            &mut changed.pck_crl
        };
        let before = crl(bytes);
        *bytes.last_mut().unwrap() ^= 1;
        let after = crl(bytes);
        assert_eq!(before.tbs_cert_list, after.tbs_cert_list);
        assert_ne!(before.signature, after.signature);
        reject_both(&changed);
    }
}

#[test]
fn either_or_both_missing_crls_deny_without_coverage_fallback() {
    for missing in 1..=3 {
        let mut changed = original();
        if missing & 1 != 0 {
            changed.root_ca_crl.clear();
        }
        if missing & 2 != 0 {
            changed.pck_crl.clear();
        }
        reject_both(&changed);
    }
}

#[test]
fn malformed_truncated_and_trailing_crl_der_deny() {
    for root in [false, true] {
        for mutation in 0..3 {
            let mut changed = original();
            let bytes = if root {
                &mut changed.root_ca_crl
            } else {
                &mut changed.pck_crl
            };
            match mutation {
                0 => *bytes = vec![0, 1, 2, 3],
                1 => {
                    bytes.pop();
                }
                _ => bytes.push(0),
            }
            reject_both(&changed);
        }
    }
}

#[test]
fn current_authentic_intel_crls_cannot_swap_issuer_roles() {
    let baseline = original();
    direct(QUOTE, &baseline, NOW).unwrap();
    current(&baseline.root_ca_crl, NOW);
    current(&baseline.pck_crl, NOW);
    assert_ne!(
        crl(&baseline.root_ca_crl).tbs_cert_list.issuer,
        crl(&baseline.pck_crl).tbs_cert_list.issuer
    );
    let mut changed = baseline.clone();
    changed.root_ca_crl = baseline.pck_crl.clone();
    reject_both(&changed);
    let mut changed = baseline.clone();
    changed.pck_crl = baseline.root_ca_crl;
    reject_both(&changed);
}

#[test]
fn authentic_processor_ca_crl_cannot_cover_platform_ca_quote() {
    let processor = processor();
    assert!(crl(&processor.root_ca_crl)
        .tbs_cert_list
        .revoked_certificates
        .is_none());
    // Provenance authentication only: the SGX fixture's warning status is not
    // allowed by the production CPU profile and produces no VerifiedCpu.
    let claims = QuoteVerifier::new_prod()
        .with_config::<dcap_qvl::configs::RingConfig>()
        .verify_with_policy(SGX, processor.clone(), NOW, &QuotePolicy::claims_only(NOW))
        .unwrap();
    assert_ne!(claims.tcb.status, dcap_qvl::TcbStatus::UpToDate);
    let mut changed = original();
    current(&processor.pck_crl, NOW);
    current(&changed.pck_crl, NOW);
    assert_ne!(
        crl(&processor.pck_crl).tbs_cert_list.issuer,
        crl(&changed.pck_crl).tbs_cert_list.issuer
    );
    changed.pck_crl = processor.pck_crl;
    reject_both(&changed);
}

#[test]
fn authentic_future_crls_require_the_teeport_latest_issue_guard() {
    let later = later();
    direct(LATER, &later, LATER_NOW).unwrap();
    assert!(crl(&later.root_ca_crl)
        .tbs_cert_list
        .revoked_certificates
        .is_none());
    direct(LEGACY, &legacy(), LEGACY_NOW).unwrap();
    assert!(
        crl(&later.root_ca_crl)
            .tbs_cert_list
            .this_update
            .to_unix_duration()
            .as_secs()
            > NOW
    );
    assert!(
        crl(&legacy().pck_crl)
            .tbs_cert_list
            .this_update
            .to_unix_duration()
            .as_secs()
            > NOW
    );
    let mut changed = original();
    changed.root_ca_crl = later.root_ca_crl.clone();
    let claims = direct(QUOTE, &changed, NOW).unwrap();
    assert!(claims.latest_issue_date > NOW);
    assert!(matches!(
        wrapper(&changed).unwrap().verify(QUOTE, NOW, NOW),
        Err(Error::TimeInvalid)
    ));
    let mut changed = original();
    changed.pck_crl = legacy().pck_crl;
    let claims = direct(QUOTE, &changed, NOW).unwrap();
    assert!(claims.latest_issue_date > NOW);
    assert!(matches!(
        wrapper(&changed).unwrap().verify(QUOTE, NOW, NOW),
        Err(Error::TimeInvalid)
    ));
    let mut changed_legacy = legacy();
    changed_legacy.root_ca_crl = later.root_ca_crl;
    let claims = direct(LEGACY, &changed_legacy, LEGACY_NOW).unwrap();
    assert!(claims.latest_issue_date > LEGACY_NOW);
    assert!(matches!(
        wrapper(&changed_legacy)
            .unwrap()
            .verify(LEGACY, LEGACY_NOW, LEGACY_NOW),
        Err(Error::TimeInvalid)
    ));
}

#[test]
fn authentic_expired_pck_and_root_crls_deny() {
    let original = original();
    let expiry = crl(&original.pck_crl)
        .tbs_cert_list
        .next_update
        .unwrap()
        .to_unix_duration()
        .as_secs();
    direct(QUOTE, &original, expiry - 1).unwrap();
    assert!(direct(QUOTE, &original, expiry + 1).is_err());
    assert!(wrapper(&original)
        .unwrap()
        .verify(QUOTE, expiry + 1, expiry + 1)
        .is_err());
    // A later genuine quote/collateral bundle isolates an expired authentic root
    // CRL while its PCK CRL, TCB info, QE identity and certificates remain valid.
    // TD15ex is a QVL primitive vector, not a supported helper CPU format.
    let mut changed = later();
    direct(LATER, &changed, LATER_NOW).unwrap();
    let old_root_expiry = crl(&original.root_ca_crl)
        .tbs_cert_list
        .next_update
        .unwrap()
        .to_unix_duration()
        .as_secs();
    assert!(old_root_expiry < LATER_NOW);
    changed.root_ca_crl = original.root_ca_crl;
    assert!(direct(LATER, &changed, LATER_NOW).is_err());
}

#[test]
fn whole_uncertainty_interval_must_end_strictly_before_crl_expiry() {
    let collateral = original();
    let expiry = crl(&collateral.pck_crl)
        .tbs_cert_list
        .next_update
        .unwrap()
        .to_unix_duration()
        .as_secs();
    let verifier = wrapper(&collateral).unwrap();
    verifier.verify(QUOTE, expiry - 2, expiry - 1).unwrap();
    direct(QUOTE, &collateral, expiry - 1).unwrap();
    assert!(matches!(
        verifier.verify(QUOTE, expiry - 1, expiry),
        Err(Error::TimeInvalid)
    ));
    assert!(verifier.verify(QUOTE, expiry, expiry).is_err());
    assert!(verifier.verify(QUOTE, expiry + 1, expiry + 1).is_err());
}

#[test]
fn missing_next_update_is_a_required_shape_denial_not_a_signed_fixture() {
    for root in [false, true] {
        let mut changed = original();
        let bytes = if root {
            &mut changed.root_ca_crl
        } else {
            &mut changed.pck_crl
        };
        let mut document = crl(bytes);
        document.tbs_cert_list.next_update = None;
        *bytes = document.to_der().unwrap();
        assert!(crl(bytes).tbs_cert_list.next_update.is_none());
        assert!(matches!(wrapper(&changed), Err(Error::ArtifactInvalid)));
        assert!(direct(QUOTE, &changed, NOW).is_err());
    }
}

#[test]
fn unsigned_empty_lists_and_target_serial_injections_cannot_replace_crls() {
    let baseline = original();
    direct(QUOTE, &baseline, NOW).unwrap();
    let certificates = certs(QUOTE);
    for mutation in 0..3 {
        let mut changed = baseline.clone();
        match mutation {
            0 => {
                let mut document = crl(&changed.pck_crl);
                document.tbs_cert_list.revoked_certificates = None;
                changed.pck_crl = document.to_der().unwrap();
            }
            1 => {
                let mut document = crl(&changed.pck_crl);
                document
                    .tbs_cert_list
                    .revoked_certificates
                    .as_mut()
                    .unwrap()[0]
                    .serial_number = certificates[0].tbs_certificate().serial_number().clone();
                changed.pck_crl = document.to_der().unwrap();
            }
            _ => {
                let mut document = crl(&changed.root_ca_crl);
                document.tbs_cert_list.revoked_certificates = Some(vec![RevokedCert {
                    serial_number: certificates[1].tbs_certificate().serial_number().clone(),
                    revocation_date: document.tbs_cert_list.this_update,
                    crl_entry_extensions: None,
                }]);
                changed.root_ca_crl = document.to_der().unwrap();
            }
        }
        // The original signature is retained, not regenerated. These are
        // tampering denials, never authentically signed revocation coverage.
        reject_both(&changed);
    }
}
