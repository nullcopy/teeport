//! Private production boot-verification protocol, separate from diagnostics.
//! Only the immutable network-denied verifier worker can produce these findings.
use crate::{
    boot::{MeasurementFindings, OfflineBootVerifier, ProvisionedImage},
    Error, ImmutableArtifact, OfflineCpuVerifier, VerifiedCpu,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    io::{Read, Write},
    path::PathBuf,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use teeport_foundation::{
    clock::sample_clock,
    config::{PublicArtifact, RuntimeImage},
};
use teeport_helper::{Limits, Runner};

const SCHEMA: &str = "teeport.admission-worker.v1";
static ACTIVE: AtomicBool = AtomicBool::new(false);
struct Slot;
impl Drop for Slot {
    fn drop(&mut self) {
        ACTIVE.store(false, Ordering::Release);
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    worker_sha256: String,
    images: Vec<RuntimeImage>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    schema: String,
    configuration_sha256: String,
    worker_sha256: String,
    launcher_sha256: String,
    quote_hex: String,
    collateral_json: String,
    event_log: String,
    vm_config: String,
    utc_lower: u64,
    utc_upper: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply {
    schema: String,
    request_sha256: String,
    configuration_sha256: String,
    worker_sha256: String,
    launcher_sha256: String,
    collateral_sha256: String,
    quote_sha256: String,
    event_log_sha256: String,
    vm_config_sha256: String,
    utc_lower: u64,
    utc_upper: u64,
    app_info: serde_json::Value,
}

/// Exact administrator-selected executable/configuration identity.
pub struct BootBroker {
    runner: Runner,
    config: String,
    worker: String,
    launcher: String,
}
/// Identity retained only after a successful private worker exchange. It cannot
/// be deserialized or constructed from provider annotations.
pub struct InvocationIdentity {
    launcher: [u8; 32],
    worker: [u8; 32],
    configuration: [u8; 32],
    collateral: [u8; 32],
}
impl InvocationIdentity {
    pub fn launcher_sha256(&self) -> [u8; 32] {
        self.launcher
    }
    pub fn worker_sha256(&self) -> [u8; 32] {
        self.worker
    }
    pub fn configuration_sha256(&self) -> [u8; 32] {
        self.configuration
    }
    pub fn launcher_config_sha256(&self) -> [u8; 32] {
        self.configuration
    }
    pub fn collateral_sha256(&self) -> [u8; 32] {
        self.collateral
    }
}
impl BootBroker {
    pub fn new(
        launcher: &PublicArtifact,
        worker: &PublicArtifact,
        config: &PublicArtifact,
    ) -> Result<Self, Error> {
        for artifact in [launcher, worker, config] {
            ImmutableArtifact::load_image(&artifact.path, *artifact.sha256.as_bytes())?;
        }
        let bytes = ImmutableArtifact::load(&config.path, *config.sha256.as_bytes())?;
        let record: Config = serde_json::from_value(crate::parse_evidence_json(&bytes.bytes)?)
            .map_err(|_| Error::ArtifactInvalid)?;
        if record.schema != SCHEMA
            || record.worker_sha256 != hex::encode(worker.sha256.as_bytes())
            || record.images.is_empty()
            || record.images.len() > 16
        {
            return Err(Error::ArtifactInvalid);
        }
        let _ = provision_images(record.images)?;
        let runner = Runner::new(
            launcher.path.clone(),
            worker.path.clone(),
            config.path.clone(),
            Limits {
                request_bytes: 8 * 1024 * 1024,
                reply_bytes: 1024 * 1024,
                time: Duration::from_secs(20),
            },
        )
        .map_err(|_| Error::ArtifactInvalid)?;
        Ok(Self {
            runner,
            config: hex::encode(config.sha256.as_bytes()),
            worker: hex::encode(worker.sha256.as_bytes()),
            launcher: hex::encode(launcher.sha256.as_bytes()),
        })
    }
    pub fn worker_sha256(&self) -> Result<[u8; 32], Error> {
        digest(&self.worker)
    }
    pub fn launcher_sha256(&self) -> Result<[u8; 32], Error> {
        digest(&self.launcher)
    }
    pub fn configuration_sha256(&self) -> Result<[u8; 32], Error> {
        digest(&self.config)
    }
    pub fn verify(
        &self,
        cpu: &VerifiedCpu,
        collateral: &[u8],
        event_log: &[u8],
        vm_config: &str,
        cancelled: &AtomicBool,
    ) -> Result<MeasurementFindings, Error> {
        ACTIVE
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| Error::ResourceLimit)?;
        let _slot = Slot;
        if cancelled.load(Ordering::Acquire)
            || event_log.len() > 4 * 1024 * 1024
            || vm_config.len() > 65536
        {
            return Err(Error::ResourceLimit);
        }
        crate::parse_evidence_json(collateral)?;
        let before = sample_clock().map_err(|_| Error::TimeInvalid)?;
        let health = before.assess(None).map_err(|_| Error::TimeInvalid)?;
        let request = Request {
            schema: SCHEMA.into(),
            configuration_sha256: self.config.clone(),
            worker_sha256: self.worker.clone(),
            launcher_sha256: self.launcher.clone(),
            quote_hex: hex::encode(&cpu.quote),
            collateral_json: std::str::from_utf8(collateral)
                .map_err(|_| Error::ArtifactInvalid)?
                .to_owned(),
            event_log: std::str::from_utf8(event_log)
                .map_err(|_| Error::EventLogInvalid)?
                .to_owned(),
            vm_config: vm_config.to_owned(),
            utc_lower: health.earliest_utc().as_secs(),
            utc_upper: health
                .latest_utc()
                .as_secs()
                .checked_add(u64::from(health.latest_utc().subsec_nanos() != 0))
                .ok_or(Error::TimeInvalid)?,
        };
        let bytes = bounded_json(&request, 8 * 1024 * 1024)?;
        let reply = self
            .runner
            .run_cancellable(&bytes, cancelled)
            .map_err(|_| Error::MeasurementInvalid)?;
        let after = sample_clock().map_err(|_| Error::TimeInvalid)?;
        after
            .assess(Some(&before))
            .map_err(|_| Error::TimeInvalid)?;
        if cancelled.load(Ordering::Acquire) {
            return Err(Error::MeasurementInvalid);
        }
        let reply: Reply = serde_json::from_value(crate::parse_evidence_json(&reply)?)
            .map_err(|_| Error::MeasurementInvalid)?;
        if reply.schema != SCHEMA
            || reply.request_sha256 != hash(&bytes)
            || reply.configuration_sha256 != self.config
            || reply.worker_sha256 != self.worker
            || reply.launcher_sha256 != self.launcher
            || reply.collateral_sha256 != hash(collateral)
            || reply.quote_sha256 != hex::encode(cpu.quote_sha256())
            || reply.event_log_sha256 != hash(event_log)
            || reply.vm_config_sha256 != hash(vm_config.as_bytes())
            || reply.utc_lower != request.utc_lower
            || reply.utc_upper != request.utc_upper
        {
            return Err(Error::MeasurementInvalid);
        }
        MeasurementFindings::from_private_worker(
            &reply.app_info,
            cpu.quote_sha256(),
            Sha256::digest(event_log).into(),
            Sha256::digest(vm_config.as_bytes()).into(),
            InvocationIdentity {
                launcher: digest(&self.launcher)?,
                worker: digest(&self.worker)?,
                configuration: digest(&self.config)?,
                collateral: digest(&reply.collateral_sha256)?,
            },
            u64::from(
                serde_json::from_str::<dstack_types::VmConfig>(vm_config)
                    .map_err(|_| Error::MeasurementInvalid)?
                    .num_gpus,
            ),
        )
    }
}

fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn digest(s: &str) -> Result<[u8; 32], Error> {
    let b = hex::decode(s).map_err(|_| Error::ArtifactInvalid)?;
    b.try_into().map_err(|_| Error::ArtifactInvalid)
}
fn bounded_json(value: &impl Serialize, limit: usize) -> Result<Vec<u8>, Error> {
    struct Writer {
        bytes: Vec<u8>,
        limit: usize,
    }
    impl Write for Writer {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self
                .bytes
                .len()
                .checked_add(bytes.len())
                .is_none_or(|n| n > self.limit)
            {
                return Err(std::io::Error::other("resource_limit"));
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut writer = Writer {
        bytes: Vec::new(),
        limit,
    };
    serde_json::to_writer(&mut writer, value).map_err(|_| Error::ResourceLimit)?;
    Ok(writer.bytes)
}
fn frame(input: &mut impl Read) -> Result<Vec<u8>, Error> {
    let mut prefix = [0; 4];
    input
        .read_exact(&mut prefix)
        .map_err(|_| Error::ArtifactInvalid)?;
    let len = u32::from_be_bytes(prefix) as usize;
    if len == 0 || len > 8 * 1024 * 1024 {
        return Err(Error::ResourceLimit);
    }
    let mut bytes = vec![0; len];
    input
        .read_exact(&mut bytes)
        .map_err(|_| Error::ArtifactInvalid)?;
    let mut trailing = [0; 1];
    if input
        .read(&mut trailing)
        .map_err(|_| Error::ArtifactInvalid)?
        != 0
    {
        return Err(Error::ArtifactInvalid);
    }
    Ok(bytes)
}

pub fn run_worker() -> std::process::ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let run = || -> Result<(), Error> {
        teeport_helper::bound_boot_worker().map_err(|_| Error::ArtifactInvalid)?;
        if std::env::args_os().count() != 1 {
            return Err(Error::ArtifactInvalid);
        }
        let output =
            rustix::io::dup(rustix::stdio::stdout()).map_err(|_| Error::ArtifactInvalid)?;
        let null = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/null")
            .map_err(|_| Error::ArtifactInvalid)?;
        rustix::stdio::dup2_stdout(&null).map_err(|_| Error::ArtifactInvalid)?;
        rustix::stdio::dup2_stderr(&null).map_err(|_| Error::ArtifactInvalid)?;
        let mut output = std::fs::File::from(output);
        let path =
            PathBuf::from(std::env::var_os("TEEPORT_HELPER_CONFIG").ok_or(Error::ArtifactMissing)?);
        let canonical = path.canonicalize().map_err(|_| Error::ArtifactMissing)?;
        let mut bytes = Vec::new();
        std::fs::File::open(&canonical)
            .map_err(|_| Error::ArtifactMissing)?
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::ArtifactInvalid)?;
        if bytes.len() > 1_048_576 {
            return Err(Error::ResourceLimit);
        }
        let config_digest = Sha256::digest(&bytes).into();
        let bytes = ImmutableArtifact::load(&canonical, config_digest)?;
        let config: Config = serde_json::from_value(crate::parse_evidence_json(&bytes.bytes)?)
            .map_err(|_| Error::ArtifactInvalid)?;
        if config.schema != SCHEMA || config.images.is_empty() || config.images.len() > 16 {
            return Err(Error::ArtifactInvalid);
        }
        let worker = std::env::current_exe().map_err(|_| Error::ArtifactInvalid)?;
        ImmutableArtifact::load_image(&worker, digest(&config.worker_sha256)?)?;
        let request_bytes = frame(&mut std::io::stdin().lock())?;
        let request: Request = serde_json::from_value(crate::parse_evidence_json(&request_bytes)?)
            .map_err(|_| Error::ArtifactInvalid)?;
        if request.schema != SCHEMA
            || request.configuration_sha256 != hash(&bytes.bytes)
            || request.worker_sha256 != config.worker_sha256
            || request.utc_lower > request.utc_upper
            || request.utc_upper - request.utc_lower > 60
            || request.quote_hex.len() > 131072
            || request.event_log.len() > 4 * 1024 * 1024
            || request.vm_config.len() > 65536
        {
            return Err(Error::ArtifactInvalid);
        }
        let quote = hex::decode(&request.quote_hex).map_err(|_| Error::ArtifactInvalid)?;
        let collateral = request.collateral_json.as_bytes().to_vec();
        crate::parse_evidence_json(&collateral)?;
        let cpu = OfflineCpuVerifier::from_acquired(collateral.clone())?.verify(
            &quote,
            request.utc_lower,
            request.utc_upper,
        )?;
        let images = provision_images(config.images)?;
        use std::os::unix::fs::PermissionsExt;
        let scratch = tempfile::Builder::new()
            .prefix("teeport-admission-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in("/tmp")
            .map_err(|_| Error::ArtifactInvalid)?;
        std::env::set_current_dir(scratch.path()).map_err(|_| Error::ArtifactInvalid)?;
        let boot = OfflineBootVerifier::new(images, scratch.path().to_owned())?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .map_err(|_| Error::ArtifactInvalid)?;
        let findings = runtime.block_on(boot.verify(
            &cpu,
            request.event_log.as_bytes(),
            &request.vm_config,
        ))?;
        let reply = Reply {
            schema: SCHEMA.into(),
            request_sha256: hash(&request_bytes),
            configuration_sha256: request.configuration_sha256,
            worker_sha256: request.worker_sha256,
            launcher_sha256: request.launcher_sha256,
            collateral_sha256: hash(&collateral),
            quote_sha256: hex::encode(cpu.quote_sha256()),
            event_log_sha256: hash(request.event_log.as_bytes()),
            vm_config_sha256: hash(request.vm_config.as_bytes()),
            utc_lower: request.utc_lower,
            utc_upper: request.utc_upper,
            app_info: serde_json::to_value(findings.app_info())
                .map_err(|_| Error::ArtifactInvalid)?,
        };
        let bytes = bounded_json(&reply, 1024 * 1024)?;
        output
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .map_err(|_| Error::ArtifactInvalid)?;
        output
            .write_all(&bytes)
            .map_err(|_| Error::ArtifactInvalid)?;
        output.flush().map_err(|_| Error::ArtifactInvalid)
    };
    match std::panic::catch_unwind(run) {
        Ok(Ok(())) => std::process::ExitCode::SUCCESS,
        _ => std::process::ExitCode::FAILURE,
    }
}

fn provision_images(records: Vec<RuntimeImage>) -> Result<Vec<ProvisionedImage>, Error> {
    let mut images = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut total = 0usize;
    for image in records {
        if !seen.insert(*image.os_image_sha256.as_bytes()) || image.files.len() > 64 {
            return Err(Error::ResourceLimit);
        }
        let mut files = Vec::new();
        for f in image.files {
            let artifact =
                ImmutableArtifact::load_image(&f.artifact.path, *f.artifact.sha256.as_bytes())?;
            total = total
                .checked_add(artifact.bytes.len())
                .ok_or(Error::ResourceLimit)?;
            if total > 100 * 1024 * 1024 {
                return Err(Error::ResourceLimit);
            }
            files.push((f.name, artifact));
        }
        images.push(ProvisionedImage::new(
            *image.os_image_sha256.as_bytes(),
            files,
        )?);
    }
    Ok(images)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_protocol_cannot_accept_diagnostic_or_unbound_records() {
        for bytes in [
            br#"{"schema":"teeport-offline-tdx-v1"}"#.as_slice(),
            br#"{"schema":"teeport.admission-worker.v1","schema":"teeport.admission-worker.v1"}"#,
            br#"{} {}"#,
        ] {
            let parsed = crate::parse_evidence_json(bytes);
            assert!(
                parsed
                    .and_then(
                        |p| serde_json::from_value::<Reply>(p).map_err(|_| Error::ArtifactInvalid)
                    )
                    .is_err()
            );
        }
        assert!(bounded_json(&vec!["x".repeat(100)], 100).is_err());
        assert!(provision_images(Vec::new()).unwrap().is_empty());
    }
    #[test]
    fn request_frames_require_single_exact_bounded_message_and_eof() {
        let good = [0, 0, 0, 2, b'{', b'}'];
        assert_eq!(frame(&mut &good[..]).unwrap(), b"{}");
        for bytes in [
            &good[..0],
            &good[..3],
            &good[..5],
            &[0, 0, 0, 0],
            &[0xff, 0xff, 0xff, 0xff],
            &[0, 0, 0, 2, b'{', b'}', 0],
        ] {
            assert!(frame(&mut &bytes[..]).is_err());
        }
    }
}
