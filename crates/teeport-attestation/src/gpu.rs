//! Signed remote GPU appraisal. Policy must independently approve the issuer,
//! key provenance and exact semantic mapping. No default CC/DevTools mapping exists.
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{Error, MAX_OBJECT};
mod local;
pub use local::{LocalGpuIdentity, LocalGpuManifest, LocalGpuVerifier};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trust {
    schema: String,
    keys: Vec<Key>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Key {
    kid: String,
    pem: String,
    not_before: u64,
    expires_at: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Mapping {
    schema: String,
    issuer: String,
    claims_version: String,
    /// These names need an independently reviewed signed-claim semantic mapping.
    cc_on_claim: String,
    devtools_off_claim: String,
    approval_sha256: String,
}

/// Privately constructed only after authenticating every required signed claim.
pub struct VerifiedGpu {
    nonce: [u8; 32],
    identities: Vec<String>,
    valid_from: u64,
    valid_until: u64,
    trust_sha256: [u8; 32],
    mapping_sha256: [u8; 32],
    evidence_sha256: [u8; 32],
    local: Option<LocalGpuIdentity>,
}
impl VerifiedGpu {
    pub fn nonce(&self) -> &[u8; 32] {
        &self.nonce
    }
    pub fn device_count(&self) -> usize {
        self.identities.len()
    }
    pub fn validity(&self) -> [u64; 2] {
        [self.valid_from, self.valid_until]
    }
    pub fn trust_sha256(&self) -> [u8; 32] {
        self.trust_sha256
    }
    pub fn mapping_sha256(&self) -> [u8; 32] {
        self.mapping_sha256
    }
    pub fn evidence_sha256(&self) -> [u8; 32] {
        self.evidence_sha256
    }
    pub fn local_identity(&self) -> Option<&LocalGpuIdentity> {
        self.local.as_ref()
    }
}

pub struct SignedGpuVerifier {
    trust: Trust,
    mapping: Mapping,
    trust_sha256: [u8; 32],
    mapping_sha256: [u8; 32],
}
impl SignedGpuVerifier {
    /// Inputs are exact policy-authenticated administrator artifacts, not JWKS
    /// locations or keys selected by token headers. Only ES384 is supported.
    pub fn new(trust: &[u8], mapping: &[u8]) -> Result<Self, Error> {
        unique(trust)?;
        unique(mapping)?;
        let trust_record: Trust =
            serde_json::from_slice(trust).map_err(|_| Error::ArtifactInvalid)?;
        let mapping_record: Mapping =
            serde_json::from_slice(mapping).map_err(|_| Error::ArtifactInvalid)?;
        if trust_record.schema != "teeport.nras-keys.v1"
            || trust_record.keys.is_empty()
            || trust_record.keys.len() > 8
            || mapping_record.schema != "teeport.nras-claims.v1"
            || mapping_record.issuer != "https://nras.attestation.nvidia.com"
            || mapping_record.claims_version != "4.0"
            || mapping_record.cc_on_claim == mapping_record.devtools_off_claim
            || [
                &mapping_record.cc_on_claim,
                &mapping_record.devtools_off_claim,
            ]
            .iter()
            .any(|s| !s.starts_with("x-nvidia-") || s.len() > 128)
            || hex::decode(&mapping_record.approval_sha256)
                .ok()
                .is_none_or(|b| b.len() != 32 || b.iter().all(|v| *v == 0))
        {
            return Err(Error::ArtifactInvalid);
        }
        let mut kids = std::collections::HashSet::new();
        for key in &trust_record.keys {
            if key.kid.is_empty()
                || key.kid.len() > 256
                || !kids.insert(&key.kid)
                || key.not_before >= key.expires_at
                || key.pem.len() > 16_384
                || DecodingKey::from_ec_pem(key.pem.as_bytes()).is_err()
            {
                return Err(Error::ArtifactInvalid);
            }
        }
        Ok(Self {
            trust: trust_record,
            mapping: mapping_record,
            trust_sha256: Sha256::digest(trust).into(),
            mapping_sha256: Sha256::digest(mapping).into(),
        })
    }

    /// Authenticating a token does not establish CPU-GPU attachment. The nonce
    /// must be the current policy-owned challenge; identity count comes from policy.
    pub fn verify(
        &self,
        tokens: &[String],
        nonce: &[u8; 32],
        lower: u64,
        upper: u64,
        expected_count: usize,
    ) -> Result<VerifiedGpu, Error> {
        if lower > upper
            || upper - lower > 60
            || expected_count == 0
            || expected_count > 8
            || tokens.len() != expected_count
        {
            return Err(Error::RequiredClaimMissing);
        }
        let mut identities = Vec::new();
        let (mut valid_from, mut valid_until) = (0, u64::MAX);
        let mut evidence_hash = Sha256::new();
        for token in tokens {
            if token.len() > MAX_OBJECT {
                return Err(Error::ResourceLimit);
            }
            let parts = token.split('.').collect::<Vec<_>>();
            if parts.len() != 3 {
                return Err(Error::ArtifactInvalid);
            }
            let header = URL_SAFE_NO_PAD
                .decode(parts[0])
                .map_err(|_| Error::ArtifactInvalid)?;
            let payload = URL_SAFE_NO_PAD
                .decode(parts[1])
                .map_err(|_| Error::ArtifactInvalid)?;
            unique(&header)?;
            unique(&payload)?;
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Header {
                alg: String,
                kid: String,
                typ: Option<String>,
            }
            let header: Header =
                serde_json::from_slice(&header).map_err(|_| Error::ArtifactInvalid)?;
            if header.alg != "ES384" || header.typ.as_deref().is_some_and(|s| s != "JWT") {
                return Err(Error::FormatUnsupported);
            }
            let key = self
                .trust
                .keys
                .iter()
                .find(|k| k.kid == header.kid)
                .ok_or(Error::ArtifactInvalid)?;
            if lower < key.not_before || upper >= key.expires_at {
                return Err(Error::TimeInvalid);
            }
            let mut validation = Validation::new(Algorithm::ES384);
            validation.validate_exp = false;
            validation.validate_nbf = false;
            validation.validate_aud = false;
            validation.set_required_spec_claims(&["exp", "nbf", "iat", "iss"]);
            validation.set_issuer(&[&self.mapping.issuer]);
            let verified = decode::<Value>(
                token,
                &DecodingKey::from_ec_pem(key.pem.as_bytes())
                    .map_err(|_| Error::ArtifactInvalid)?,
                &validation,
            )
            .map_err(|_| Error::QuoteInvalid)?;
            let p = &verified.claims;
            let integer = |name: &str| p[name].as_u64().ok_or(Error::RequiredClaimMissing);
            let (iat, nbf, exp) = (integer("iat")?, integer("nbf")?, integer("exp")?);
            if iat > lower
                || upper - iat > 60
                || iat >= exp
                || lower < nbf
                || upper >= exp
                || p.get("aud").is_some()
                || p["iss"].as_str() != Some(self.mapping.issuer.as_str())
            {
                return Err(Error::TimeInvalid);
            }
            if p["eat_nonce"].as_str() != Some(hex::encode(nonce).as_str())
                || p["x-nvidia-device-type"] != "gpu"
                || p["x-nvidia-gpu-claims-version"] != self.mapping.claims_version
                || p["measres"] != "success"
                || p["secboot"] != true
                || p["dbgstat"] != "disabled"
                || p[&self.mapping.cc_on_claim] != true
                || p[&self.mapping.devtools_off_claim] != true
            {
                return Err(Error::RequiredClaimMissing);
            }
            for name in [
                "x-nvidia-gpu-arch-check",
                "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
                "x-nvidia-gpu-attestation-report-parsed",
                "x-nvidia-gpu-attestation-report-nonce-match",
                "x-nvidia-gpu-attestation-report-signature-verified",
                "x-nvidia-gpu-driver-rim-fetched",
                "x-nvidia-gpu-driver-rim-signature-verified",
                "x-nvidia-gpu-driver-rim-version-match",
                "x-nvidia-gpu-driver-rim-measurements-available",
                "x-nvidia-gpu-vbios-rim-fetched",
                "x-nvidia-gpu-vbios-rim-signature-verified",
                "x-nvidia-gpu-vbios-rim-version-match",
                "x-nvidia-gpu-vbios-rim-measurements-available",
                "x-nvidia-gpu-vbios-index-no-conflict",
            ] {
                if p[name] != true {
                    return Err(Error::RequiredClaimMissing);
                }
            }
            for name in [
                "x-nvidia-gpu-attestation-report-cert-chain",
                "x-nvidia-gpu-driver-rim-cert-chain",
                "x-nvidia-gpu-vbios-rim-cert-chain",
            ] {
                let chain = &p[name];
                if chain["x-nvidia-cert-status"] != "valid"
                    || chain["x-nvidia-cert-ocsp-status"] != "good"
                    || chain["x-nvidia-cert-ocsp-nonce-matches"] != true
                    || chain["x-nvidia-cert-ocsp-response-valid"] != true
                    || chain
                        .get("x-nvidia-cert-revocation-reason")
                        .is_some_and(|v| !v.is_null())
                {
                    return Err(Error::RequiredClaimMissing);
                }
                let expiry = chain["x-nvidia-cert-expiration-date"]
                    .as_str()
                    .ok_or(Error::TimeInvalid)?;
                let expiry = time_seconds(expiry)?;
                if upper >= expiry {
                    return Err(Error::TimeInvalid);
                }
                valid_until = valid_until.min(expiry);
            }
            for name in [
                "x-nvidia-mismatch-measurement-records",
                "x-nvidia-mismatch-opaque-data-records",
            ] {
                if p.get(name)
                    .is_some_and(|v| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()))
                {
                    return Err(Error::RequiredClaimMissing);
                }
            }
            let identity = p["ueid"].as_str().ok_or(Error::RequiredClaimMissing)?;
            if identity.is_empty()
                || identity.len() > 256
                || identities.iter().any(|s| s == identity)
            {
                return Err(Error::RequiredClaimMissing);
            }
            identities.push(identity.to_owned());
            valid_from = valid_from.max(nbf).max(key.not_before);
            valid_until = valid_until.min(exp).min(key.expires_at);
            evidence_hash.update((token.len() as u64).to_be_bytes());
            evidence_hash.update(token.as_bytes());
        }
        Ok(VerifiedGpu {
            nonce: *nonce,
            identities,
            valid_from,
            valid_until,
            trust_sha256: self.trust_sha256,
            mapping_sha256: self.mapping_sha256,
            evidence_sha256: evidence_hash.finalize().into(),
            local: None,
        })
    }
}

fn unique(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() > MAX_OBJECT {
        return Err(Error::ResourceLimit);
    }
    crate::json::unique_members(bytes)
}

fn time_seconds(value: &str) -> Result<u64, Error> {
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    let parsed = OffsetDateTime::parse(value, &Rfc3339).map_err(|_| Error::TimeInvalid)?;
    u64::try_from(parsed.unix_timestamp()).map_err(|_| Error::TimeInvalid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use jsonwebtoken::{EncodingKey, Header};
    use serde_json::json;
    const NOW: u64 = 1_800_000_000;
    fn fixture() -> (SignedGpuVerifier, EncodingKey, Value) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let trust = json!({"schema":"teeport.nras-keys.v1","keys":[{
            "kid":"synthetic-es384", "pem":key.public_key_pem(),
            "not_before":NOW-1000,"expires_at":NOW+1000
        }]});
        let mapping = json!({"schema":"teeport.nras-claims.v1",
            "issuer":"https://nras.attestation.nvidia.com","claims_version":"4.0",
            "cc_on_claim":"x-nvidia-fixture-cc-on", "devtools_off_claim":"x-nvidia-fixture-devtools-off",
            "approval_sha256":"1".repeat(64)});
        let verifier = SignedGpuVerifier::new(
            &serde_json::to_vec(&trust).unwrap(),
            &serde_json::to_vec(&mapping).unwrap(),
        )
        .unwrap();
        let mut payload = json!({
            "iss":"https://nras.attestation.nvidia.com","iat":NOW-1,"nbf":NOW-2,"exp":NOW+500,
            "eat_nonce":hex::encode([7;32]),"ueid":"synthetic-device",
            "x-nvidia-device-type":"gpu","x-nvidia-gpu-claims-version":"4.0",
            "measres":"success","secboot":true,"dbgstat":"disabled",
            "x-nvidia-fixture-cc-on":true,"x-nvidia-fixture-devtools-off":true,
        });
        for name in [
            "x-nvidia-gpu-arch-check",
            "x-nvidia-gpu-attestation-report-cert-chain-fwid-match",
            "x-nvidia-gpu-attestation-report-parsed",
            "x-nvidia-gpu-attestation-report-nonce-match",
            "x-nvidia-gpu-attestation-report-signature-verified",
            "x-nvidia-gpu-driver-rim-fetched",
            "x-nvidia-gpu-driver-rim-signature-verified",
            "x-nvidia-gpu-driver-rim-version-match",
            "x-nvidia-gpu-driver-rim-measurements-available",
            "x-nvidia-gpu-vbios-rim-fetched",
            "x-nvidia-gpu-vbios-rim-signature-verified",
            "x-nvidia-gpu-vbios-rim-version-match",
            "x-nvidia-gpu-vbios-rim-measurements-available",
            "x-nvidia-gpu-vbios-index-no-conflict",
        ] {
            payload[name] = json!(true);
        }
        for name in [
            "x-nvidia-gpu-attestation-report-cert-chain",
            "x-nvidia-gpu-driver-rim-cert-chain",
            "x-nvidia-gpu-vbios-rim-cert-chain",
        ] {
            payload[name] = json!({"x-nvidia-cert-status":"valid","x-nvidia-cert-ocsp-status":"good",
                "x-nvidia-cert-ocsp-nonce-matches":true,"x-nvidia-cert-ocsp-response-valid":true,
                "x-nvidia-cert-expiration-date":"2028-01-01T00:00:00Z"});
        }
        (
            verifier,
            EncodingKey::from_ec_pem(key.serialize_pem().as_bytes()).unwrap(),
            payload,
        )
    }
    fn token(key: &EncodingKey, payload: &Value) -> String {
        let mut header = Header::new(Algorithm::ES384);
        header.kid = Some("synthetic-es384".into());
        jsonwebtoken::encode(&header, payload, key).unwrap()
    }
    #[test]
    fn signed_issuer_must_be_exact_string_and_freshness_uses_latest_clock_endpoint() {
        let (verifier, key, payload) = fixture();
        assert!(verifier
            .verify(&[token(&key, &payload)], &[7; 32], NOW, NOW + 5, 1)
            .is_ok());
        for issuer in [
            json!(["https://nras.attestation.nvidia.com"]),
            json!([
                "https://untrusted.invalid",
                "https://nras.attestation.nvidia.com"
            ]),
            json!("https://untrusted.invalid"),
        ] {
            let mut changed = payload.clone();
            changed["iss"] = issuer;
            assert!(verifier
                .verify(&[token(&key, &changed)], &[7; 32], NOW, NOW + 5, 1)
                .is_err());
        }
        let mut old = payload.clone();
        old["iat"] = json!(NOW - 55);
        assert!(verifier
            .verify(&[token(&key, &old)], &[7; 32], NOW, NOW + 5, 1)
            .is_ok());
        assert!(verifier
            .verify(&[token(&key, &old)], &[7; 32], NOW, NOW + 6, 1)
            .is_err());
        for field in ["iat", "nbf", "exp"] {
            let mut malformed = payload.clone();
            malformed[field] = json!("not-a-timestamp");
            assert!(verifier
                .verify(&[token(&key, &malformed)], &[7; 32], NOW, NOW + 5, 1)
                .is_err());
        }
    }
    #[test]
    fn signed_appraisal_cannot_default_missing_device_state_or_ignore_signature_and_nonce() {
        let (verifier, key, payload) = fixture();
        for field in [
            "secboot",
            "dbgstat",
            "x-nvidia-fixture-cc-on",
            "x-nvidia-fixture-devtools-off",
            "x-nvidia-gpu-driver-rim-signature-verified",
            "x-nvidia-gpu-attestation-report-cert-chain",
        ] {
            let mut changed = payload.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(verifier
                .verify(&[token(&key, &changed)], &[7; 32], NOW, NOW + 5, 1)
                .is_err());
        }
        let good = token(&key, &payload);
        assert!(verifier
            .verify(std::slice::from_ref(&good), &[8; 32], NOW, NOW + 5, 1)
            .is_err());
        assert!(verifier
            .verify(&[good.clone(), good], &[7; 32], NOW, NOW + 5, 2)
            .is_err());
        let mut invalid = token(&key, &payload).into_bytes();
        let offset = invalid.len() - 10;
        invalid[offset] = if invalid[offset] == b'A' { b'B' } else { b'A' };
        assert!(verifier
            .verify(
                &[String::from_utf8(invalid).unwrap()],
                &[7; 32],
                NOW,
                NOW + 5,
                1
            )
            .is_err());
    }
}
