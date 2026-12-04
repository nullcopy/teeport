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
    launcher: PathBuf,
    worker: PathBuf,
    config: PathBuf,
    socket: PathBuf,
}
struct AppraisalReservation(teeport_helper::HelperSlot, bool);
impl Drop for AppraisalReservation {
    fn drop(&mut self) {
        if !self.1 {
            self.0.retain_on_uncertain_cleanup();
        }
    }
}
impl EnrolledBroker {
    pub fn new(path: &Path, administrator_pin: DigestPin) -> Result<Self, Error> {
        let value = load(path, administrator_pin)?;
        let devices = ExpectedDevices::new(value.expected_devices)?;
        let broker = Broker::new_socket(
            value.launcher.clone(),
            value.worker.clone(),
            value.config.clone(),
            AdminPins {
                worker: pin(&value.worker_sha256)?,
                config: pin(&value.config_sha256)?,
                policy: pin(&value.policy_sha256)?,
                purpose: value.purpose,
            },
            value.worker_socket.clone(),
        )?;
        Ok(Self {
            broker,
            devices,
            enrollment_sha256: administrator_pin.0,
            launcher: value.launcher,
            worker: value.worker,
            config: value.config,
            socket: value.worker_socket,
        })
    }
    /// Offline package validation. No socket connection or appraisal is performed.
    pub fn check_package(
        package: &teeport_foundation::config::GpuHelper,
        policy: [u8; 32],
    ) -> Result<usize, Error> {
        let value = load(
            &package.enrollment.path,
            DigestPin::new(*package.enrollment.sha256.as_bytes())?,
        )?;
        if value.launcher != package.launcher.path
            || value.worker != package.worker.path
            || value.config != package.configuration.path
            || value.worker_socket != package.worker_socket
            || pin(&value.worker_sha256)?.0 != *package.worker.sha256.as_bytes()
            || pin(&value.config_sha256)?.0 != *package.configuration.sha256.as_bytes()
            || pin(&value.policy_sha256)?.0 != policy
            || crate::hash_file(&package.launcher.path, 64 * 1024 * 1024)?
                != *package.launcher.sha256.as_bytes()
        {
            return Err(Error::Configuration);
        }
        let devices = ExpectedDevices::new(value.expected_devices)?;
        Broker::new(
            value.launcher,
            value.worker,
            value.config,
            AdminPins {
                worker: pin(&value.worker_sha256)?,
                config: pin(&value.config_sha256)?,
                policy: pin(&value.policy_sha256)?,
                purpose: value.purpose,
            },
        )?;
        Ok(devices.0.len())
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
    pub fn helper_sha256(&self) -> [u8; 32] {
        self.broker.pins.worker.0
    }
    pub fn config_sha256(&self) -> [u8; 32] {
        self.broker.pins.config.0
    }
    pub fn expected_devices(&self) -> impl Iterator<Item = &str> {
        self.devices.0.iter().map(String::as_str)
    }
    pub fn launcher_path(&self) -> &Path {
        &self.launcher
    }
    pub fn worker_path(&self) -> &Path {
        &self.worker
    }
    pub fn config_path(&self) -> &Path {
        &self.config
    }
    pub fn socket_path(&self) -> &Path {
        &self.socket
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
        let mut reservation = AppraisalReservation(
            teeport_helper::HelperSlot::acquire().map_err(|_| Error::Unavailable)?,
            false,
        );
        let result = self.broker.appraise(
            evidence,
            challenge,
            &self.devices,
            Mode::GpuLocalV4,
            lease,
            cancelled,
        );
        // Only a fully consumed successful exchange establishes cleanup here.
        // Transport errors/cancellation cannot replenish the shared budget.
        reservation.1 = result.is_ok();
        result
    }
}
fn load(path: &Path, administrator_pin: DigestPin) -> Result<Enrollment, Error> {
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
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn enrolled_appraisal_uses_the_shared_worker_reservation() {
        let reservation =
            AppraisalReservation(teeport_helper::HelperSlot::acquire().unwrap(), true);
        assert!(teeport_helper::HelperSlot::acquire().is_err());
        drop(reservation);
        assert!(teeport_helper::HelperSlot::acquire().is_ok());
    }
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
