use crate::{Error, ImmutableArtifact, MAX_OBJECT};
use dcap_qvl::{
    quote::{Quote, Report},
    verify::QuoteVerifier,
    QuoteClaims, QuoteCollateralV3, QuotePolicy,
};
use der::Decode as DerDecode;
use scale::{Decode, Encode};
use sha2::{Digest, Sha256};

/// Authentication context constructible only by the pinned production-root QVL.
///
/// It is intentionally neither deserializable nor publicly constructible.
/// CPU authenticity alone is not workload, key, GPU or route approval.
///
/// ```compile_fail
/// let _: teeport_attestation::VerifiedCpu = serde_json::from_str("{}").unwrap();
/// ```
pub struct VerifiedCpu {
    pub(crate) claims: QuoteClaims,
    #[cfg(feature = "measured-boot")]
    pub(crate) quote: Vec<u8>,
    quote_sha256: [u8; 32],
    envelope_sha256: [u8; 32],
    appraisal_utc_interval: [u64; 2],
}

impl VerifiedCpu {
    pub fn claims(&self) -> &QuoteClaims {
        &self.claims
    }

    pub fn quote_sha256(&self) -> [u8; 32] {
        self.quote_sha256
    }
    pub fn envelope_sha256(&self) -> [u8; 32] {
        self.envelope_sha256
    }

    pub fn appraisal_utc_interval(&self) -> [u64; 2] {
        self.appraisal_utc_interval
    }
}

/// No collateral client, discovery URL, runtime fetch, or stale fallback.
pub struct OfflineCpuVerifier {
    collateral: QuoteCollateralV3,
}

/// One explicitly selected outer wire representation, never guessed or retried.
#[derive(Clone, Copy, Default, serde::Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum QuoteFraming {
    #[default]
    Exact,
    VeniceZero70V1,
}

impl OfflineCpuVerifier {
    pub fn verify_framed(
        &self,
        envelope: &[u8],
        framing: QuoteFraming,
        utc_lower: u64,
        utc_upper: u64,
    ) -> Result<VerifiedCpu, Error> {
        if envelope.is_empty() || envelope.len() > MAX_OBJECT {
            return Err(Error::ResourceLimit);
        }
        let inner = match framing {
            QuoteFraming::Exact => envelope,
            QuoteFraming::VeniceZero70V1 => {
                let mut tail = envelope;
                let parsed = Quote::decode(&mut tail).map_err(|_| Error::QuoteInvalid)?;
                if parsed.header.version != 4
                    || !matches!(parsed.report, Report::TD10(_))
                    || tail.len() != 70
                    || tail.iter().any(|b| *b != 0)
                {
                    return Err(Error::QuoteInvalid);
                }
                let split = envelope
                    .len()
                    .checked_sub(tail.len())
                    .ok_or(Error::QuoteInvalid)?;
                if parsed.encode() != envelope[..split] {
                    return Err(Error::QuoteInvalid);
                }
                &envelope[..split]
            }
        };
        let mut cpu = self.verify(inner, utc_lower, utc_upper)?;
        cpu.envelope_sha256 = Sha256::digest(envelope).into();
        Ok(cpu)
    }
    /// Bounded untrusted collateral acquired for this request. The production
    /// Intel root, signatures, revocation and validity checks remain mandatory.
    pub fn from_acquired(bytes: Vec<u8>) -> Result<Self, Error> {
        Self::new(ImmutableArtifact {
            bytes,
            store_path: None,
        })
    }
    pub fn new(collateral: ImmutableArtifact) -> Result<Self, Error> {
        if collateral.bytes.len() > MAX_OBJECT {
            return Err(Error::ResourceLimit);
        }
        crate::json::unique_members(&collateral.bytes)?;
        let collateral: QuoteCollateralV3 =
            serde_json::from_slice(&collateral.bytes).map_err(|_| Error::ArtifactInvalid)?;
        if [
            &collateral.pck_crl_issuer_chain,
            &collateral.tcb_info_issuer_chain,
            &collateral.qe_identity_issuer_chain,
            &collateral.tcb_info,
            &collateral.qe_identity,
        ]
        .iter()
        .any(|field| field.is_empty())
            || collateral.tcb_info_signature.is_empty()
            || collateral.qe_identity_signature.is_empty()
        {
            return Err(Error::ArtifactInvalid);
        }
        // The profile requires an explicit expiry on both signed CRLs. Parsing
        // this metadata is not authentication; QVL still verifies both CRLs.
        for crl in [&collateral.root_ca_crl, &collateral.pck_crl] {
            let parsed =
                x509_cert::crl::CertificateList::<x509_cert::certificate::Rfc5280>::from_der(crl)
                    .map_err(|_| Error::ArtifactInvalid)?;
            if parsed.tbs_cert_list.next_update.is_none() {
                return Err(Error::ArtifactInvalid);
            }
        }
        Ok(Self { collateral })
    }

    /// The caller supplies a healthy trusted UTC uncertainty interval.
    /// Every authenticated validity window must cover the entire interval.
    pub fn verify(
        &self,
        quote: &[u8],
        utc_lower: u64,
        utc_upper: u64,
    ) -> Result<VerifiedCpu, Error> {
        if utc_lower > utc_upper || utc_upper - utc_lower > 60 {
            return Err(Error::TimeInvalid);
        }
        if quote.is_empty() || quote.len() > MAX_OBJECT {
            return Err(Error::ResourceLimit);
        }
        let mut input = quote;
        let decoded = Quote::decode(&mut input).map_err(|_| Error::QuoteInvalid)?;
        if !input.is_empty() || decoded.encode() != quote {
            return Err(Error::QuoteInvalid);
        }
        // This profile fixes the legacy v4 TD10 representation. New report
        // variants need an explicit mapping rather than base-report truncation.
        if decoded.header.version != 4 || !matches!(decoded.report, Report::TD10(_)) {
            return Err(Error::FormatUnsupported);
        }
        if !matches!(&decoded.auth_data, dcap_qvl::quote::AuthData::V4(auth)
            if auth.certification_data.cert_type == 6
                && auth.qe_report_data.certification_data.cert_type == 5)
        {
            return Err(Error::FormatUnsupported);
        }
        if let dcap_qvl::quote::AuthData::V4(auth) = &decoded.auth_data {
            let pck = &auth.qe_report_data.certification_data.body.data;
            // Certification type 5 is PEM, optionally terminated by one C NUL.
            // Outer framing never permits additional zeros inside nested fields.
            let pem = pck.strip_suffix(&[0]).unwrap_or(pck);
            let end = pem
                .strip_suffix(b"\r\n")
                .or_else(|| pem.strip_suffix(b"\n"))
                .unwrap_or(pem);
            if pem.contains(&0)
                || !pem.starts_with(b"-----BEGIN CERTIFICATE-----")
                || !end.ends_with(b"-----END CERTIFICATE-----")
            {
                return Err(Error::QuoteInvalid);
            }
        }
        let claims = QuoteVerifier::new_prod()
            .with_config::<dcap_qvl::configs::RingConfig>()
            .verify_with_policy(
                quote,
                self.collateral.clone(),
                utc_lower,
                // The legacy TDX profile requires current TCB and non-debug,
                // not static-platform/no-cached-keys/no-SMT provisioning.
                // Preserve those authenticated platform flags for policy.
                &QuotePolicy::strict(utc_lower)
                    .allow_dynamic_platform(true)
                    .allow_cached_keys(true)
                    .allow_smt(true),
            )
            .map_err(|_| Error::QuoteInvalid)?;
        if claims.claims_version != 1
            || claims.tee_type != 0x81
            || claims.report != decoded.report
            || claims.header != decoded.header
        {
            return Err(Error::FormatUnsupported);
        }
        if utc_lower < claims.latest_issue_date
            || utc_upper >= claims.earliest_expiration_date
            || utc_lower < claims.qe_iden_latest_issue_date
            || utc_upper >= claims.qe_iden_earliest_expiration_date
        {
            return Err(Error::TimeInvalid);
        }
        Ok(VerifiedCpu {
            claims,
            #[cfg(feature = "measured-boot")]
            quote: quote.to_vec(),
            quote_sha256: Sha256::digest(quote).into(),
            envelope_sha256: Sha256::digest(quote).into(),
            appraisal_utc_interval: [utc_lower, utc_upper],
        })
    }
}

#[cfg(test)]
mod crl_tests;

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const NOW: u64 = 1_750_330_000;
    pub(crate) const QUOTE: &[u8] = include_bytes!("../fixtures/tdx_quote_exact");
    const COLLATERAL: &[u8] = include_bytes!("../fixtures/tdx_quote_collateral.json");

    pub(crate) fn verifier() -> OfflineCpuVerifier {
        OfflineCpuVerifier::new(
            ImmutableArtifact::checked(COLLATERAL.to_vec(), Sha256::digest(COLLATERAL).into())
                .unwrap(),
        )
        .unwrap()
    }
    #[test]
    fn outer_padding_is_policy_selected_exact_and_separate_from_authenticated_quote() {
        let verifier = verifier();
        let mut wrapped = QUOTE.to_vec();
        wrapped.extend_from_slice(&[0; 70]);
        assert!(verifier
            .verify_framed(&wrapped, QuoteFraming::Exact, NOW, NOW)
            .is_err());
        assert!(verifier
            .verify_framed(QUOTE, QuoteFraming::VeniceZero70V1, NOW, NOW)
            .is_err());
        let cpu = verifier
            .verify_framed(&wrapped, QuoteFraming::VeniceZero70V1, NOW, NOW)
            .unwrap();
        assert_eq!(cpu.quote_sha256(), Sha256::digest(QUOTE)[..]);
        assert_eq!(cpu.envelope_sha256(), Sha256::digest(&wrapped)[..]);
        assert_ne!(cpu.quote_sha256(), cpu.envelope_sha256());
        for count in [0, 1, 69, 71, 140] {
            let mut bad = QUOTE.to_vec();
            bad.resize(bad.len() + count, 0);
            assert!(verifier
                .verify_framed(&bad, QuoteFraming::VeniceZero70V1, NOW, NOW)
                .is_err());
        }
        for offset in [0, 2, 4, 100, QUOTE.len(), wrapped.len() - 1] {
            let mut bad = wrapped.clone();
            bad[offset] ^= 1;
            assert!(verifier
                .verify_framed(&bad, QuoteFraming::VeniceZero70V1, NOW, NOW)
                .is_err());
        }
        let parsed = Quote::parse(QUOTE).unwrap();
        let offset = parsed.signed_length();
        let mut nested = QUOTE.to_vec();
        let length = u32::from_le_bytes(nested[offset..offset + 4].try_into().unwrap());
        nested[offset..offset + 4].copy_from_slice(&(length + 1).to_le_bytes());
        nested.push(0);
        nested.extend_from_slice(&[0; 70]);
        assert!(verifier
            .verify_framed(&nested, QuoteFraming::VeniceZero70V1, NOW, NOW)
            .is_err());
        let mut certification_padding = QUOTE.to_vec();
        let certification_length = offset + 4 + 64 + 64 + 2;
        let outer_length = u32::from_le_bytes(
            certification_padding[certification_length..certification_length + 4]
                .try_into()
                .unwrap(),
        );
        certification_padding[offset..offset + 4].copy_from_slice(&(length + 1).to_le_bytes());
        certification_padding[certification_length..certification_length + 4]
            .copy_from_slice(&(outer_length + 1).to_le_bytes());
        certification_padding.push(0);
        certification_padding.extend_from_slice(&[0; 70]);
        assert!(verifier
            .verify_framed(
                &certification_padding,
                QuoteFraming::VeniceZero70V1,
                NOW,
                NOW
            )
            .is_err());
        let mut wrong_certification_type = wrapped.clone();
        wrong_certification_type[offset + 4 + 64 + 64..offset + 4 + 64 + 64 + 2]
            .copy_from_slice(&7u16.to_le_bytes());
        assert!(verifier
            .verify_framed(
                &wrong_certification_type,
                QuoteFraming::VeniceZero70V1,
                NOW,
                NOW
            )
            .is_err());
        let mut truncated = QUOTE[..QUOTE.len() - 1].to_vec();
        truncated.extend_from_slice(&[0; 70]);
        assert!(verifier
            .verify_framed(&truncated, QuoteFraming::VeniceZero70V1, NOW, NOW)
            .is_err());
        let mut fully_nested = Quote::parse(QUOTE).unwrap();
        if let dcap_qvl::quote::AuthData::V4(auth) = &mut fully_nested.auth_data {
            auth.qe_report_data.certification_data.body.data.push(0);
        } else {
            unreachable!();
        }
        let fully_nested = fully_nested.encode();
        assert_eq!(Quote::parse(&fully_nested).unwrap().encode(), fully_nested);
        assert!(verifier.verify(&fully_nested, NOW, NOW).is_err());
        let mut framed_nested = fully_nested;
        framed_nested.extend_from_slice(&[0; 70]);
        assert!(verifier
            .verify_framed(&framed_nested, QuoteFraming::VeniceZero70V1, NOW, NOW)
            .is_err());
    }

    pub(crate) fn legacy_cpu() -> VerifiedCpu {
        let collateral = include_bytes!("../fixtures/tdx_quote_outdated_collateral.json");
        OfflineCpuVerifier::new(
            ImmutableArtifact::checked(collateral.to_vec(), Sha256::digest(collateral).into())
                .unwrap(),
        )
        .unwrap()
        .verify(
            include_bytes!("../fixtures/dstack_legacy_quote_exact"),
            1_771_500_000,
            1_771_500_000,
        )
        .unwrap()
    }

    #[test]
    fn published_dstack_legacy_quote_authenticates() {
        let cpu = legacy_cpu();
        assert_eq!(cpu.claims.tcb.status, dcap_qvl::TcbStatus::UpToDate);
        assert_ne!(cpu.claims.report.as_td10().unwrap().rt_mr3, [0; 48]);
    }

    #[test]
    fn official_up_to_date_tdx_fixture_authenticates() {
        let cpu = verifier().verify(QUOTE, NOW, NOW).unwrap();
        assert_eq!(cpu.claims.tcb.status, dcap_qvl::TcbStatus::UpToDate);
        assert_eq!(cpu.claims.tee_type, 0x81);
        assert_eq!(cpu.quote_sha256, Sha256::digest(QUOTE)[..]);
    }

    #[test]
    fn quote_mutations_and_trailing_bytes_deny() {
        let verifier = verifier();
        for offset in [0, 2, 4, 48, 100, 300, 500, 632, 700] {
            let mut quote = QUOTE.to_vec();
            quote[offset] ^= 1;
            assert!(verifier.verify(&quote, NOW, NOW).is_err());
        }
        let mut trailing = QUOTE.to_vec();
        trailing.push(0);
        assert!(verifier.verify(&trailing, NOW, NOW).is_err());
        // Outer consumption alone does not detect padding inside length-delimited
        // authentication data. Require the official encoding to match as well.
        let parsed = Quote::parse(QUOTE).unwrap();
        let length_offset = parsed.signed_length();
        let mut nested_padding = QUOTE.to_vec();
        let length = u32::from_le_bytes(
            nested_padding[length_offset..length_offset + 4]
                .try_into()
                .unwrap(),
        );
        nested_padding[length_offset..length_offset + 4]
            .copy_from_slice(&(length + 1).to_le_bytes());
        nested_padding.push(0);
        assert!(verifier.verify(&nested_padding, NOW, NOW).is_err());
        assert!(verifier
            .verify(include_bytes!("../fixtures/tdx_quote"), NOW, NOW)
            .is_err());
        for truncated in [
            &QUOTE[..0],
            &QUOTE[..1],
            &QUOTE[..632],
            &QUOTE[..QUOTE.len() - 1],
        ] {
            assert!(verifier.verify(truncated, NOW, NOW).is_err());
        }
    }

    #[test]
    fn missing_invalid_and_tampered_collateral_deny() {
        let original: QuoteCollateralV3 = serde_json::from_slice(COLLATERAL).unwrap();
        for part in 0..15 {
            let mut collateral = original.clone();
            match part {
                0 => collateral.root_ca_crl.clear(),
                1 => collateral.pck_crl.clear(),
                2 => collateral.tcb_info_signature.clear(),
                3 => collateral.qe_identity_signature.clear(),
                4 => collateral.pck_crl_issuer_chain.clear(),
                5 => collateral.tcb_info_issuer_chain.clear(),
                6 => collateral.qe_identity_issuer_chain.clear(),
                7 => {
                    collateral.root_ca_crl[20] ^= 1;
                }
                8 => {
                    collateral.pck_crl[20] ^= 1;
                }
                9 => {
                    *collateral.root_ca_crl.last_mut().unwrap() ^= 1;
                }
                10 => {
                    *collateral.pck_crl.last_mut().unwrap() ^= 1;
                }
                11 => collateral.root_ca_crl = collateral.pck_crl.clone(),
                12 => collateral.pck_crl = collateral.root_ca_crl.clone(),
                13 => collateral.tcb_info_signature[0] ^= 1,
                _ => collateral.qe_identity_signature[0] ^= 1,
            }
            let bytes = serde_json::to_vec(&collateral).unwrap();
            let artifact =
                ImmutableArtifact::checked(bytes.clone(), Sha256::digest(&bytes).into()).unwrap();
            let result = OfflineCpuVerifier::new(artifact)
                .and_then(|verifier| verifier.verify(QUOTE, NOW, NOW));
            assert!(result.is_err(), "collateral mutation {part}");
        }
    }

    #[test]
    fn validity_and_uncertainty_fail_closed() {
        let verifier = verifier();
        let cpu = verifier.verify(QUOTE, NOW, NOW).unwrap();
        let expiry = cpu.claims.earliest_expiration_date;
        assert!(verifier.verify(QUOTE, expiry - 1, expiry).is_err());
        assert!(verifier.verify(QUOTE, expiry, expiry).is_err());
        assert!(verifier.verify(QUOTE, 0, 0).is_err());
        assert!(verifier.verify(QUOTE, NOW, NOW + 61).is_err());
        assert!(verifier.verify(QUOTE, NOW + 1, NOW).is_err());
        let issued = cpu.claims.latest_issue_date;
        assert!(verifier.verify(QUOTE, issued - 1, issued).is_err());
    }

    #[test]
    fn outdated_official_fixture_is_not_accepted() {
        let quote = include_bytes!("../fixtures/tdx_quote_outdated");
        let collateral: QuoteCollateralV3 = serde_json::from_slice(include_bytes!(
            "../fixtures/tdx_quote_outdated_collateral.json"
        ))
        .unwrap();
        let authenticated = QuoteVerifier::new_prod().verify_with_policy(
            quote,
            collateral.clone(),
            1_771_500_000,
            &QuotePolicy::claims_only(1_771_500_000),
        );
        assert!(authenticated.is_err());
        assert!(OfflineCpuVerifier { collateral }
            .verify(quote, 1_771_500_000, 1_771_500_000)
            .is_err());
    }
}
