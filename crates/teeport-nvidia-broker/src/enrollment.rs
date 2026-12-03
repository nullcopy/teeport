//! Policy-authenticated local appraisal enrollment. No provider self-enrollment.
use crate::{
    AdminPins, AppraisalFindings, Broker, DigestPin, Error, Evidence, ExpectedDevices, Mode,
    Purpose,
};
use serde::Deserialize;
use std::{
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::Duration,
};
use teeport_crypto::Challenge;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Enrollment {
    schema: String,
    sdk_revision: String,
    purpose: Purpose,
    launcher: PathBuf,
    worker: PathBuf,
    config: PathBuf,
    worker_sha256: String,
    config_sha256: String,
    policy_sha256: String,
    expected_devices: Vec<String>,
    worker_socket: PathBuf,
}
fn pin(value: &str) -> Result<DigestPin, Error> {
    if value.len() != 64
        || !value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(Error::Configuration);
    }
    DigestPin::new(
        hex::decode(value)
            .map_err(|_| Error::Configuration)?
            .try_into()
            .map_err(|_| Error::Configuration)?,
    )
}

/// Administrator-pinned immutable local-appraiser package and exact device set.
///
/// This does not approve a workload, state mapping, CPU attachment or route.
/// A caller must authenticate the manifest digest from its approved policy.
pub struct EnrolledBroker {
    broker: Broker,
    devices: ExpectedDevices,
    enrollment_sha256: [u8; 32],
}
impl EnrolledBroker {
    pub fn new(path: &Path, administrator_pin: DigestPin) -> Result<Self, Error> {
        let canonical = path.canonicalize().map_err(|_| Error::Configuration)?;
        let metadata = canonical.metadata().map_err(|_| Error::Configuration)?;
        if path != canonical
            || !path.starts_with("/nix/store")
            || !metadata.is_file()
            || metadata.uid() != 0
            || metadata.permissions().mode() & 0o222 != 0
        {
            return Err(Error::Configuration);
        }
        let bytes = crate::read_config(path)?;
        if crate::sha(&bytes) != administrator_pin.0 {
            return Err(Error::Configuration);
        }
        crate::strict(&bytes)?;
        let value: Enrollment = serde_json::from_slice(&bytes).map_err(|_| Error::Configuration)?;
        if value.schema != "teeport.nvidia.local-enrollment.v1"
            || value.sdk_revision != crate::SDK_REVISION
            || value.purpose != Purpose::Production
        {
            return Err(Error::Configuration);
        }
        let devices = ExpectedDevices::new(value.expected_devices)?;
        let broker = Broker::new_socket(
            value.launcher,
            value.worker,
            value.config,
            AdminPins {
                worker: pin(&value.worker_sha256)?,
                config: pin(&value.config_sha256)?,
                policy: pin(&value.policy_sha256)?,
                purpose: value.purpose,
            },
            value.worker_socket,
        )?;
        Ok(Self {
            broker,
            devices,
            enrollment_sha256: administrator_pin.0,
        })
    }
    pub fn enrollment_sha256(&self) -> [u8; 32] {
        self.enrollment_sha256
    }
    /// Administrator-enrolled count, not an observed/authenticated device count.
    pub fn expected_device_count(&self) -> usize {
        self.devices.0.len()
    }
    pub fn policy_sha256(&self) -> [u8; 32] {
        self.broker.pins.policy.0
    }
    /// Raw official supplied reports, not NRAS JWTs. The trusted challenge and
    /// production clock remain request-local; enrolled device IDs cannot change.
    pub fn appraise(
        &self,
        evidence: &Evidence,
        challenge: &Challenge,
        lease: Duration,
        cancelled: &AtomicBool,
    ) -> Result<AppraisalFindings, Error> {
        self.broker.appraise(
            evidence,
            challenge,
            &self.devices,
            Mode::GpuLocalV4,
            lease,
            cancelled,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrollment_never_selects_provider_paths_or_drops_approved_pins() {
        assert!(EnrolledBroker::new(
            Path::new("/tmp/mutable-enrollment.json"),
            DigestPin::new([1; 32]).unwrap()
        )
        .is_err());
        for value in ["", &"0".repeat(64), &"A".repeat(64), &"1".repeat(63)] {
            assert!(pin(value).is_err());
        }
        assert!(pin(&"a".repeat(64)).is_ok());
    }
}
