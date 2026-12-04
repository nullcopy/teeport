//! Whole-device local appraisal via the administrator-enrolled isolated socket.
use super::VerifiedGpu;
use crate::{Error, ImmutableArtifact};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use teeport_crypto::Challenge;
use teeport_foundation::{config::GpuHelper, policy::PolicyDigest};
use teeport_nvidia_broker::{AppraisalFindings, DigestPin, EnrolledBroker, Evidence};

/// Policy-authenticated package/deployment pins, not a security-state mapping.
/// The appraisal subpolicy is a separate artifact so there is no hash cycle.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalGpuManifest {
    schema: String,
    pub enrollment_sha256: PolicyDigest,
    pub launcher_sha256: PolicyDigest,
    pub worker_sha256: PolicyDigest,
    pub configuration_sha256: PolicyDigest,
    pub appraisal_policy_sha256: PolicyDigest,
    pub worker_socket: PathBuf,
}
impl LocalGpuManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let value = crate::parse_evidence_json(bytes)?;
        let record: Self = serde_json::from_value(value).map_err(|_| Error::ArtifactInvalid)?;
        let socket = record
            .worker_socket
            .to_str()
            .ok_or(Error::ArtifactInvalid)?;
        if record.schema != "teeport.gpu-worker-manifest.v1"
            || !socket.starts_with("/run/teeport-workers/")
            || socket.len() >= 108
            || !socket.ends_with(".sock")
            || !socket["/run/teeport-workers/".len()..]
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        {
            return Err(Error::ArtifactInvalid);
        }
        Ok(record)
    }
    pub fn check_package(&self, package: &GpuHelper) -> Result<(), Error> {
        if package.enrollment.sha256 != self.enrollment_sha256
            || package.launcher.sha256 != self.launcher_sha256
            || package.worker.sha256 != self.worker_sha256
            || package.configuration.sha256 != self.configuration_sha256
            || package.worker_socket != self.worker_socket
        {
            return Err(Error::ArtifactInvalid);
        }
        Ok(())
    }
}

/// Provenance retained only after complete authenticated local appraisal.
pub struct LocalGpuIdentity {
    helper: [u8; 32],
    config: [u8; 32],
    subpolicy: [u8; 32],
}
impl LocalGpuIdentity {
    pub fn helper_sha256(&self) -> [u8; 32] {
        self.helper
    }
    pub fn configuration_sha256(&self) -> [u8; 32] {
        self.config
    }
    pub fn appraisal_policy_sha256(&self) -> [u8; 32] {
        self.subpolicy
    }
}

pub struct LocalGpuVerifier {
    broker: EnrolledBroker,
    manifest: LocalGpuManifest,
    manifest_sha256: [u8; 32],
}
impl LocalGpuVerifier {
    pub fn check_package(package: &GpuHelper, manifest: &[u8]) -> Result<usize, Error> {
        let record = LocalGpuManifest::parse(manifest)?;
        record.check_package(package)?;
        for artifact in [&package.enrollment, &package.configuration] {
            ImmutableArtifact::load(&artifact.path, *artifact.sha256.as_bytes())?;
        }
        for artifact in [&package.launcher, &package.worker] {
            ImmutableArtifact::load_image(&artifact.path, *artifact.sha256.as_bytes())?;
        }
        EnrolledBroker::check_package(package, *record.appraisal_policy_sha256.as_bytes())
            .map_err(broker_error)
    }
    /// Manifest bytes must come from the selected policy's exact claim-mapping
    /// artifact. The enrollment supplies identities, never the provider response.
    pub fn new(package: &GpuHelper, manifest: &[u8]) -> Result<Self, Error> {
        let record = LocalGpuManifest::parse(manifest)?;
        Self::check_package(package, manifest)?;
        let broker = EnrolledBroker::new(
            &package.enrollment.path,
            DigestPin::new(*record.enrollment_sha256.as_bytes()).map_err(broker_error)?,
        )
        .map_err(broker_error)?;
        if broker.launcher_path() != package.launcher.path
            || broker.worker_path() != package.worker.path
            || broker.config_path() != package.configuration.path
            || broker.socket_path() != package.worker_socket
            || broker.helper_sha256() != *record.worker_sha256.as_bytes()
            || broker.config_sha256() != *record.configuration_sha256.as_bytes()
            || broker.policy_sha256() != *record.appraisal_policy_sha256.as_bytes()
        {
            return Err(Error::ArtifactInvalid);
        }
        Ok(Self {
            broker,
            manifest: record,
            manifest_sha256: Sha256::digest(manifest).into(),
        })
    }
    pub fn expected_device_count(&self) -> usize {
        self.broker.expected_device_count()
    }
    pub fn enrollment_sha256(&self) -> [u8; 32] {
        self.broker.enrollment_sha256()
    }
    pub fn manifest_sha256(&self) -> [u8; 32] {
        self.manifest_sha256
    }

    /// No credentials, transcript, key material, remote endpoint or caller-chosen
    /// device identities can enter the worker interface. Failure never tries NRAS.
    pub fn verify(
        &self,
        raw_reports: &str,
        challenge: Challenge,
        expected_count: usize,
        lease: Duration,
        cancelled: &AtomicBool,
    ) -> Result<VerifiedGpu, Error> {
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::RequiredClaimMissing);
        }
        if expected_count != self.broker.expected_device_count() {
            return Err(Error::RequiredClaimMissing);
        }
        let evidence = Evidence::new(raw_reports.to_owned()).map_err(broker_error)?;
        let findings = self
            .broker
            .appraise(&evidence, &challenge, lease, cancelled)
            .map_err(broker_error)?;
        self.finish(
            &findings,
            raw_reports.as_bytes(),
            challenge,
            expected_count,
            cancelled,
        )
    }

    // Neither diagnostics nor raw reply records can call this constructor.
    fn finish(
        &self,
        findings: &AppraisalFindings,
        evidence: &[u8],
        challenge: Challenge,
        expected_count: usize,
        cancelled: &AtomicBool,
    ) -> Result<VerifiedGpu, Error> {
        let complete = findings.complete().ok_or(Error::RequiredClaimMissing)?;
        let identities = complete.identities().map(str::to_owned).collect::<Vec<_>>();
        if cancelled.load(Ordering::Acquire)
            || complete.nonce() != challenge.0
            || complete.evidence_sha256() != Sha256::digest(evidence)[..]
            || complete.helper_sha256() != *self.manifest.worker_sha256.as_bytes()
            || complete.config_sha256() != *self.manifest.configuration_sha256.as_bytes()
            || complete.policy_sha256() != *self.manifest.appraisal_policy_sha256.as_bytes()
            || identities.len() != expected_count
            || identities
                .iter()
                .map(String::as_str)
                .collect::<std::collections::BTreeSet<_>>()
                != self.broker.expected_devices().collect()
        {
            return Err(Error::RequiredClaimMissing);
        }
        let validity = complete.validity();
        Ok(VerifiedGpu {
            nonce: challenge.0,
            identities,
            valid_from: validity.not_before(),
            valid_until: validity.not_after(),
            trust_sha256: self.broker.enrollment_sha256(),
            mapping_sha256: self.manifest_sha256,
            evidence_sha256: complete.evidence_sha256(),
            local: Some(LocalGpuIdentity {
                helper: complete.helper_sha256(),
                config: complete.config_sha256(),
                subpolicy: complete.policy_sha256(),
            }),
        })
    }
}
fn broker_error(error: teeport_nvidia_broker::Error) -> Error {
    use teeport_nvidia_broker::Error as B;
    match error {
        B::Configuration => Error::ArtifactInvalid,
        B::ResourceLimit => Error::ResourceLimit,
        B::Time => Error::TimeInvalid,
        B::Cancelled | B::InvalidResult => Error::RequiredClaimMissing,
        B::Unavailable => Error::ArtifactMissing,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn package_manifest_is_closed_and_pins_every_local_execution_input() {
        let value = serde_json::json!({"schema":"teeport.gpu-worker-manifest.v1",
            "enrollment_sha256":"1".repeat(64),"launcher_sha256":"2".repeat(64),
            "worker_sha256":"3".repeat(64),"configuration_sha256":"4".repeat(64),
            "appraisal_policy_sha256":"5".repeat(64),
            "worker_socket":"/run/teeport-workers/nvidia.sock"});
        let artifact = |pin: &str| teeport_foundation::config::PublicArtifact {
            path: "/nix/store/00000000000000000000000000000000-fixture/artifact".into(),
            sha256: pin.repeat(64).parse().unwrap(),
        };
        let package = GpuHelper {
            enrollment: artifact("1"),
            launcher: artifact("2"),
            worker: artifact("3"),
            configuration: artifact("4"),
            worker_socket: "/run/teeport-workers/nvidia.sock".into(),
        };
        let parse =
            |v: &serde_json::Value| LocalGpuManifest::parse(&serde_json::to_vec(v).unwrap());
        assert!(parse(&value).unwrap().check_package(&package).is_ok());
        for key in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(parse(&missing).is_err(), "{key}");
        }
        for field in [
            "enrollment_sha256",
            "launcher_sha256",
            "worker_sha256",
            "configuration_sha256",
        ] {
            let mut changed = value.clone();
            changed[field] = serde_json::json!("6".repeat(64));
            assert!(parse(&changed).unwrap().check_package(&package).is_err());
        }
        for socket in [
            "/tmp/gpu.sock",
            "/run/teeport-workers/../nvidia.sock",
            "/run/teeport-workers/nested/gpu.sock",
        ] {
            let mut changed = value.clone();
            changed["worker_socket"] = serde_json::json!(socket);
            assert!(parse(&changed).is_err());
        }
        let mut unknown = value.clone();
        unknown["allow_missing_gpu_state"] = serde_json::json!(true);
        assert!(parse(&unknown).is_err());
        let raw = serde_json::to_string(&value).unwrap();
        assert!(LocalGpuManifest::parse(
            format!(
                "{{\"schema\":\"teeport.gpu-worker-manifest.v1\",{}",
                &raw[1..]
            )
            .as_bytes()
        )
        .is_err());
    }
}
