//! Policy-owned resource ceilings. These values do not authorize any work.

use crate::{Error, Policy};
use std::time::Duration;
use teeport_foundation::limits::Limits;

#[derive(Clone)]
pub struct VerificationLimits {
    limits: Limits,
    fetch_timeout: Duration,
}

impl VerificationLimits {
    pub fn limits(&self) -> &Limits {
        &self.limits
    }
    pub fn fetch_timeout(&self) -> Duration {
        self.fetch_timeout
    }
    pub fn total_timeout(&self) -> Duration {
        Duration::from_millis(self.limits.verification_ms)
    }
}

impl Policy {
    /// Intersect shared local resource settings with the exact policy ceilings.
    /// A narrower policy is valid; it never requires widening local settings.
    pub fn verification_limits(&self, local: &Limits) -> Result<VerificationLimits, Error> {
        local.validate().map_err(|_| Error::Invalid)?;
        let approved = &self.data.limits;
        let mut limits = local.clone();
        limits.evidence_bytes = limits.evidence_bytes.min(approved.evidence_bytes);
        limits.collateral_bytes = limits
            .collateral_bytes
            .min(approved.collateral_object_bytes);
        limits.verification_ms = limits.verification_ms.min(
            approved
                .total_verification_seconds
                .checked_mul(1000)
                .ok_or(Error::Invalid)?,
        );
        limits.verification_fetches = limits.verification_fetches.min(approved.fetches);
        limits.safe_fetch_attempts = limits
            .safe_fetch_attempts
            .min(approved.safe_fetch_attempts)
            .min(limits.verification_fetches);
        limits.validate().map_err(|_| Error::Invalid)?;
        let fetch_timeout = Duration::from_secs(approved.fetch_seconds)
            .min(Duration::from_millis(limits.verification_ms));
        Ok(VerificationLimits {
            limits,
            fetch_timeout,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn shared_local_settings_intersect_policy_without_widening_or_rejecting_narrower_policy() {
        let mut value = crate::schema::tests::production_value();
        for (key, number) in [
            ("evidence_bytes", 1024),
            ("collateral_object_bytes", 2048),
            ("fetch_seconds", 1),
            ("total_verification_seconds", 2),
            ("fetches", 1),
            ("safe_fetch_attempts", 2),
        ] {
            value["limits"][key] = json!(number);
        }
        let policy = Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        let original = Limits::default();
        let effective = policy.verification_limits(&original).unwrap();
        assert_eq!(effective.limits().evidence_bytes, 1024);
        assert_eq!(effective.limits().collateral_bytes, 2048);
        assert_eq!(effective.limits().verification_fetches, 1);
        assert_eq!(effective.limits().safe_fetch_attempts, 1);
        assert_eq!(effective.fetch_timeout(), Duration::from_secs(1));
        assert_eq!(effective.total_timeout(), Duration::from_secs(2));
        assert_eq!(original, Limits::default());

        let mut local = original;
        local.evidence_bytes = 512;
        local.collateral_bytes = 1000;
        local.verification_ms = 500;
        local.verification_fetches = 1;
        local.safe_fetch_attempts = 1;
        let effective = policy.verification_limits(&local).unwrap();
        assert_eq!(effective.limits(), &local);
        assert_eq!(effective.total_timeout(), Duration::from_millis(500));
        assert_eq!(effective.fetch_timeout(), Duration::from_millis(500));
    }

    #[test]
    fn policy_resource_limits_remain_positive_and_preserve_strict_maxima() {
        let value = crate::schema::tests::production_value();
        let policy = Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        let local = Limits::default();
        let effective = policy.verification_limits(&local).unwrap();
        assert_eq!(effective.limits(), &local);
        assert_eq!(effective.fetch_timeout(), Duration::from_secs(20));
        assert_eq!(effective.total_timeout(), Duration::from_secs(30));
        for field in [
            "evidence_bytes",
            "collateral_object_bytes",
            "fetch_seconds",
            "total_verification_seconds",
            "fetches",
            "safe_fetch_attempts",
        ] {
            for number in [0, value["limits"][field].as_u64().unwrap() + 1] {
                let mut invalid = value.clone();
                invalid["limits"][field] = json!(number);
                assert!(
                    Policy::parse(&serde_json::to_vec(&invalid).unwrap()).is_err(),
                    "{field}"
                );
            }
        }
    }
}
