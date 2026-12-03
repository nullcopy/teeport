//! Authenticated one-shot worker bridge. No raw-reply or diagnostic conversion
//! interface exists; claims originate only in the separately pinned real worker.
#![forbid(unsafe_code)]
use crate::{boot::MeasurementFindings, Error, ImmutableArtifact, VerifiedCpu};
use dcap_qvl::QuoteClaims;
use dstack_attest::attestation::AppInfo;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{path::PathBuf, sync::atomic::AtomicBool, time::Duration};
use teeport_helper::Runner;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Reply {
    pub schema: String,
    pub request_sha256: String,
    pub launcher_config_sha256: String,
    pub configuration_sha256: String,
    pub worker_sha256: String,
    pub collateral_sha256: String,
    pub utc_lower: u64,
    pub utc_upper: u64,
    pub claims: QuoteClaims,
    pub app_info: AppInfo,
}

/// Exact administrator-authenticated files; never selected by a request.
#[derive(Clone, Copy)]
pub struct WorkerPins {
    pub launcher: [u8; 32],
    pub worker: [u8; 32],
    pub launcher_config: [u8; 32],
    pub configuration: [u8; 32],
    pub collateral: [u8; 32],
}
pub struct BootBroker {
    runner: Runner,
    pins: WorkerPins,
}
impl BootBroker {
    pub fn identity(&self) -> &WorkerPins {
        &self.pins
    }
    pub fn new(
        launcher: PathBuf,
        worker: PathBuf,
        config: PathBuf,
        pins: WorkerPins,
    ) -> Result<Self, Error> {
        if [
            pins.launcher,
            pins.worker,
            pins.launcher_config,
            pins.configuration,
            pins.collateral,
        ]
        .contains(&[0; 32])
        {
            return Err(Error::ArtifactInvalid);
        }
        ImmutableArtifact::load_image(&launcher, pins.launcher)?;
        ImmutableArtifact::load_image(&worker, pins.worker)?;
        let launch = ImmutableArtifact::load(&config, pins.launcher_config)?;
        crate::worker::validate_for_broker(&launch.bytes, &pins)?;
        let runner = Runner::new(
            launcher,
            worker,
            config,
            teeport_helper::Limits {
                request_bytes: 8 * 1024 * 1024,
                reply_bytes: 1024 * 1024,
                time: Duration::from_secs(30),
            },
        )
        .map_err(|_| Error::ArtifactInvalid)?;
        Ok(Self { runner, pins })
    }

    /// Caller must reserve one bounded worker slot and retain cancellation until
    /// the child is killed/reaped. This operation never receives a credential.
    pub fn verify(
        &self,
        quote: &[u8],
        event_log: &str,
        vm_config: &str,
        interval: [u64; 2],
        context: [u8; 32],
        cancelled: &AtomicBool,
    ) -> Result<(VerifiedCpu, MeasurementFindings), Error> {
        if quote.len() > 64 * 1024
            || event_log.len() > 4 * 1024 * 1024
            || vm_config.len() > 64 * 1024
            || interval[0] > interval[1]
            || interval[1] - interval[0] > 62
        {
            return Err(Error::ResourceLimit);
        }
        let mut random = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut random)
            .map_err(|_| Error::ArtifactInvalid)?;
        let bytes = serde_json::to_vec(&serde_json::json!({
            "version":1,"profile":"teeport-offline-tdx-v1","operation":"full-boot",
            "request_id":hex::encode(random),"context_sha256":hex::encode(context),
            "quote_hex":hex::encode(quote),"event_log":event_log,"vm_config":vm_config,
            "time":{"basis":"caller-healthy-utc-v1","utc_lower":interval[0],"utc_upper":interval[1]}
        }))
        .map_err(|_| Error::ArtifactInvalid)?;
        let reply = self
            .runner
            .run_cancellable(&bytes, cancelled)
            .map_err(|_| Error::RequiredClaimMissing)?;
        crate::json::unique_members(&reply)?;
        let reply: Reply =
            serde_json::from_slice(&reply).map_err(|_| Error::RequiredClaimMissing)?;
        if reply.schema != "teeport.authenticated-boot.v1"
            || reply.request_sha256 != hex::encode(Sha256::digest(&bytes))
            || reply.launcher_config_sha256 != hex::encode(self.pins.launcher_config)
            || reply.configuration_sha256 != hex::encode(self.pins.configuration)
            || reply.worker_sha256 != hex::encode(self.pins.worker)
            || reply.collateral_sha256 != hex::encode(self.pins.collateral)
            || [reply.utc_lower, reply.utc_upper] != interval
        {
            return Err(Error::RequiredClaimMissing);
        }
        // There is no public constructor/deserializer for these authenticated
        // objects. The private pipe and pinned executable are the trust boundary,
        // not merely the JSON signature of these records.
        let quote_sha256: [u8; 32] = Sha256::digest(quote).into();
        let cpu = VerifiedCpu {
            claims: reply.claims,
            quote: quote.to_vec(),
            quote_sha256,
            appraisal_utc_interval: interval,
        };
        let measurements = MeasurementFindings {
            app_info: reply.app_info,
            quote_sha256,
            event_log_sha256: Sha256::digest(event_log.as_bytes()).into(),
            vm_config_sha256: Sha256::digest(vm_config.as_bytes()).into(),
            verifier_identity: Some(self.pins),
        };
        Ok((cpu, measurements))
    }
}
