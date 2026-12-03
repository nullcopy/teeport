//! One-shot diagnostic protocol. No result is an admission capability.

use crate::{boot, Error, ImmutableArtifact, OfflineCpuVerifier, VerifiedCpu, MAX_OBJECT};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
};

const PROFILE: &str = "teeport-offline-tdx-v1";
const MAX_REPLY: usize = 1024 * 1024;
const MAX_CONFIG: usize = 1024 * 1024;
const MAX_QUOTE_HEX: usize = 128 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ArtifactRef {
    path: PathBuf,
    sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchConfig {
    version: u32,
    config: ArtifactRef,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageFile {
    name: String,
    artifact: ArtifactRef,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageConfig {
    os_image_sha256: String,
    files: Vec<ImageFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    version: u32,
    profile: String,
    worker_sha256: String,
    collateral: ArtifactRef,
    images: Vec<ImageConfig>,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
#[serde(rename_all = "kebab-case")]
enum Operation {
    CpuRuntime,
    FullBoot,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CallerTime {
    basis: TimeBasis,
    utc_lower: u64,
    utc_upper: u64,
}

#[derive(Deserialize, Serialize, Clone, Copy)]
enum TimeBasis {
    #[serde(rename = "caller-healthy-utc-v1")]
    CallerHealthyUtcV1,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    version: u32,
    profile: String,
    operation: Operation,
    request_id: String,
    context_sha256: String,
    quote_hex: String,
    event_log: String,
    vm_config: String,
    time: CallerTime,
}

#[derive(Serialize)]
struct CpuFields {
    claims_version: u16,
    quote_version: u16,
    tee_type: u32,
    td_attributes: String,
    xfam: String,
    mrtd: String,
    mr_config_id: String,
    mr_owner: String,
    mr_owner_config: String,
    rtmrs: [String; 4],
    report_data: String,
    tcb_status: String,
    platform_tcb_status: String,
    qe_tcb_status: String,
    advisory_ids: Vec<String>,
    latest_issue_date: u64,
    earliest_expiration_date: u64,
}

#[derive(Serialize)]
struct RuntimeFields {
    app_id: String,
    instance_id: String,
    compose_sha256: String,
    key_provider_name: String,
    key_provider_id: String,
}

#[derive(Serialize)]
#[serde(tag = "scope", rename_all = "kebab-case")]
enum Finding {
    CpuRuntime {
        cpu: CpuFields,
        runtime: RuntimeFields,
        os_image: NotVerified,
    },
    FullBootMeasurements {
        cpu: CpuFields,
        runtime: RuntimeFields,
        os_image_sha256: String,
        image_measurements: LegacyRecomputed,
        acpi_tables: LegacyRecomputed,
    },
}

#[derive(Serialize)]
enum NotVerified {
    #[serde(rename = "not-verified")]
    Value,
}
#[derive(Serialize)]
enum LegacyRecomputed {
    #[serde(rename = "legacy-recomputed")]
    Value,
}

/// A context-bound wire diagnostic, not a CPU proof or route capability.
/// It cannot be deserialized into a trusted result or converted to admission.
///
/// ```compile_fail
/// let _: teeport_attestation::worker::DiagnosticReply =
///     serde_json::from_str("{}").unwrap();
/// ```
#[derive(Serialize)]
pub struct DiagnosticReply {
    version: u32,
    profile: &'static str,
    purpose: &'static str,
    operation: Operation,
    request_id: String,
    context_sha256: String,
    request_sha256: String,
    launcher_config_sha256: String,
    configuration_sha256: String,
    worker_sha256: String,
    collateral_sha256: String,
    quote_sha256: String,
    event_log_sha256: String,
    vm_config_sha256: String,
    time_basis: TimeBasis,
    utc_lower: u64,
    utc_upper: u64,
    not_appraised: [&'static str; 7],
    finding: Finding,
}

struct Loaded {
    cpu: OfflineCpuVerifier,
    boot: boot::OfflineBootVerifier,
    launcher_sha: String,
    config_sha: String,
    worker_sha: String,
    collateral_sha: String,
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn digest(text: &str) -> Result<[u8; 32], Error> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(Error::ArtifactInvalid);
    }
    let mut bytes = [0; 32];
    hex::decode_to_slice(text, &mut bytes).map_err(|_| Error::ArtifactInvalid)?;
    Ok(bytes)
}

fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> Result<T, Error> {
    crate::json::unique_members(bytes)?;
    serde_json::from_slice(bytes).map_err(|_| Error::ArtifactInvalid)
}

fn store_bytes(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    if path.as_os_str().len() > 4096 || !path.is_absolute() {
        return Err(Error::ArtifactInvalid);
    }
    let canonical = path.canonicalize().map_err(|_| Error::ArtifactMissing)?;
    let metadata = canonical.metadata().map_err(|_| Error::ArtifactInvalid)?;
    if !canonical.starts_with("/nix/store")
        || !metadata.is_file()
        || metadata.uid() != 0
        || !metadata.permissions().readonly()
    {
        return Err(Error::ArtifactInvalid);
    }
    let mut bytes = Vec::new();
    File::open(canonical)
        .map_err(|_| Error::ArtifactMissing)?
        .take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::ArtifactInvalid)?;
    if bytes.len() > limit {
        return Err(Error::ResourceLimit);
    }
    Ok(bytes)
}

fn artifact(reference: &ArtifactRef, limit: usize) -> Result<ImmutableArtifact, Error> {
    if reference.path.as_os_str().len() > 4096 || !reference.path.is_absolute() {
        return Err(Error::ArtifactInvalid);
    }
    ImmutableArtifact::load_bounded(&reference.path, digest(&reference.sha256)?, limit)
}

fn load(path: &Path, executable: &Path, scratch_parent: PathBuf) -> Result<Loaded, Error> {
    let launch_bytes = store_bytes(path, 16 * 1024)?;
    let launch: LaunchConfig = parse(&launch_bytes)?;
    if launch.version != 1 {
        return Err(Error::FormatUnsupported);
    }
    let config_bytes = artifact(&launch.config, MAX_CONFIG)?;
    let config: Config = parse(&config_bytes.bytes)?;
    if config.version != 1 || config.profile != PROFILE || config.images.len() > 16 {
        return Err(Error::FormatUnsupported);
    }
    let worker_hash = digest(&config.worker_sha256)?;
    ImmutableArtifact::load_bounded(executable, worker_hash, 100 * 1024 * 1024)?;
    let scratch_metadata = scratch_parent
        .metadata()
        .map_err(|_| Error::ArtifactInvalid)?;
    if !scratch_parent.is_absolute()
        || !scratch_metadata.is_dir()
        || scratch_metadata.mode() & 0o077 != 0
    {
        return Err(Error::ArtifactInvalid);
    }
    let cpu = OfflineCpuVerifier::new(artifact(&config.collateral, MAX_OBJECT)?)?;
    let mut images = Vec::new();
    let mut total = 0usize;
    for image in config.images {
        if image.files.len() > 64 {
            return Err(Error::ResourceLimit);
        }
        let mut files = Vec::new();
        for file in image.files {
            let data = artifact(&file.artifact, 100 * 1024 * 1024)?;
            total = total
                .checked_add(data.bytes.len())
                .ok_or(Error::ResourceLimit)?;
            if total > 100 * 1024 * 1024 {
                return Err(Error::ResourceLimit);
            }
            files.push((file.name, data));
        }
        images.push(boot::ProvisionedImage::new(
            digest(&image.os_image_sha256)?,
            files,
        )?);
    }
    Ok(Loaded {
        cpu,
        boot: boot::OfflineBootVerifier::new(images, scratch_parent)?,
        launcher_sha: sha(&launch_bytes),
        config_sha: sha(&config_bytes.bytes),
        worker_sha: hex::encode(worker_hash),
        collateral_sha: config.collateral.sha256,
    })
}

pub(crate) fn validate_for_broker(
    bytes: &[u8],
    pins: &crate::broker::WorkerPins,
) -> Result<(), Error> {
    let launch: LaunchConfig = parse(bytes)?;
    if launch.version != 1 || launch.config.sha256 != hex::encode(pins.configuration) {
        return Err(Error::ArtifactInvalid);
    }
    let bytes = artifact(&launch.config, MAX_CONFIG)?;
    let config: Config = parse(&bytes.bytes)?;
    if config.version != 1
        || config.profile != PROFILE
        || config.images.len() > 16
        || config.worker_sha256 != hex::encode(pins.worker)
        || config.collateral.sha256 != hex::encode(pins.collateral)
    {
        return Err(Error::ArtifactInvalid);
    }
    OfflineCpuVerifier::new(artifact(&config.collateral, MAX_OBJECT)?)?;
    let mut total = 0usize;
    for image in config.images {
        if image.files.len() > 64 {
            return Err(Error::ResourceLimit);
        }
        let mut files = Vec::new();
        for file in image.files {
            let data = artifact(&file.artifact, 100 * 1024 * 1024)?;
            total = total
                .checked_add(data.bytes.len())
                .ok_or(Error::ResourceLimit)?;
            if total > 100 * 1024 * 1024 {
                return Err(Error::ResourceLimit);
            }
            files.push((file.name, data));
        }
        boot::ProvisionedImage::new(digest(&image.os_image_sha256)?, files)?;
    }
    Ok(())
}

fn frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, Error> {
    let mut header = [0; 4];
    reader
        .read_exact(&mut header)
        .map_err(|_| Error::ArtifactInvalid)?;
    let length = u32::from_be_bytes(header) as usize;
    if length == 0 || length > MAX_OBJECT {
        return Err(Error::ResourceLimit);
    }
    let mut payload = vec![0; length];
    reader
        .read_exact(&mut payload)
        .map_err(|_| Error::ArtifactInvalid)?;
    let mut extra = [0];
    if reader
        .read(&mut extra)
        .map_err(|_| Error::ArtifactInvalid)?
        != 0
    {
        return Err(Error::ArtifactInvalid);
    }
    Ok(payload)
}

fn request(bytes: &[u8]) -> Result<(Request, Vec<u8>), Error> {
    if bytes.len() > MAX_OBJECT {
        return Err(Error::ResourceLimit);
    }
    let request: Request = parse(bytes)?;
    if request.version != 1 || request.profile != PROFILE {
        return Err(Error::FormatUnsupported);
    }
    digest(&request.request_id)?;
    digest(&request.context_sha256)?;
    if request.quote_hex.is_empty()
        || request.quote_hex.len() > MAX_QUOTE_HEX
        || request.quote_hex.len() % 2 != 0
        || !request
            .quote_hex
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        || request.event_log.len() > 4 * 1024 * 1024
        || request.vm_config.len() > 64 * 1024
    {
        return Err(Error::ResourceLimit);
    }
    if request.time.utc_lower > request.time.utc_upper
        || request.time.utc_upper - request.time.utc_lower > 62
    {
        return Err(Error::TimeInvalid);
    }
    let quote = hex::decode(&request.quote_hex).map_err(|_| Error::QuoteInvalid)?;
    Ok((request, quote))
}

fn cpu_fields(cpu: &VerifiedCpu) -> Result<CpuFields, Error> {
    let claims = cpu.claims();
    let td = claims.report.as_td10().ok_or(Error::FormatUnsupported)?;
    Ok(CpuFields {
        claims_version: claims.claims_version,
        quote_version: claims.header.version,
        tee_type: claims.tee_type,
        td_attributes: hex::encode(td.td_attributes),
        xfam: hex::encode(td.xfam),
        mrtd: hex::encode(td.mr_td),
        mr_config_id: hex::encode(td.mr_config_id),
        mr_owner: hex::encode(td.mr_owner),
        mr_owner_config: hex::encode(td.mr_owner_config),
        rtmrs: [
            hex::encode(td.rt_mr0),
            hex::encode(td.rt_mr1),
            hex::encode(td.rt_mr2),
            hex::encode(td.rt_mr3),
        ],
        report_data: hex::encode(td.report_data),
        tcb_status: claims.tcb.status.to_string(),
        platform_tcb_status: claims.platform.tcb_level.tcb_status.to_string(),
        qe_tcb_status: claims.qe.tcb_level.tcb_status.to_string(),
        advisory_ids: claims.tcb.advisory_ids.clone(),
        latest_issue_date: claims.latest_issue_date,
        earliest_expiration_date: claims.earliest_expiration_date,
    })
}

async fn evaluate(loaded: &Loaded, bytes: &[u8]) -> Result<DiagnosticReply, Error> {
    let (request, quote) = request(bytes)?;
    let cpu = loaded
        .cpu
        .verify(&quote, request.time.utc_lower, request.time.utc_upper)?;
    let runtime =
        boot::verify_runtime_identity(&cpu, request.event_log.as_bytes(), &request.vm_config)?;
    let runtime = RuntimeFields {
        app_id: hex::encode(runtime.app_id()),
        instance_id: hex::encode(runtime.instance_id()),
        compose_sha256: hex::encode(runtime.compose_hash()),
        key_provider_name: runtime.key_provider().name.clone(),
        key_provider_id: runtime.key_provider().id.clone(),
    };
    let cpu_fields = cpu_fields(&cpu)?;
    let finding = match request.operation {
        Operation::CpuRuntime => Finding::CpuRuntime {
            cpu: cpu_fields,
            runtime,
            os_image: NotVerified::Value,
        },
        Operation::FullBoot => {
            let boot = loaded
                .boot
                .verify(&cpu, request.event_log.as_bytes(), &request.vm_config)
                .await?;
            Finding::FullBootMeasurements {
                cpu: cpu_fields,
                runtime,
                os_image_sha256: hex::encode(&boot.app_info().os_image_hash),
                image_measurements: LegacyRecomputed::Value,
                acpi_tables: LegacyRecomputed::Value,
            }
        }
    };
    Ok(DiagnosticReply {
        version: 1,
        profile: PROFILE,
        purpose: "diagnostic-only",
        operation: request.operation,
        request_id: request.request_id,
        context_sha256: request.context_sha256,
        request_sha256: sha(bytes),
        launcher_config_sha256: loaded.launcher_sha.clone(),
        configuration_sha256: loaded.config_sha.clone(),
        worker_sha256: loaded.worker_sha.clone(),
        collateral_sha256: loaded.collateral_sha.clone(),
        quote_sha256: hex::encode(cpu.quote_sha256()),
        event_log_sha256: sha(request.event_log.as_bytes()),
        vm_config_sha256: sha(request.vm_config.as_bytes()),
        time_basis: request.time.basis,
        utc_lower: request.time.utc_lower,
        utc_upper: request.time.utc_upper,
        not_appraised: [
            "clock-health",
            "key-nonce-binding",
            "workload-policy",
            "gpu-state",
            "cpu-gpu-binding",
            "serving-path",
            "admission",
        ],
        finding,
    })
}

fn quiet_output() -> Result<File, Error> {
    let output = rustix::io::dup(rustix::stdio::stdout()).map_err(|_| Error::ArtifactInvalid)?;
    let null = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .map_err(|_| Error::ArtifactInvalid)?;
    rustix::stdio::dup2_stdout(&null).map_err(|_| Error::ArtifactInvalid)?;
    rustix::stdio::dup2_stderr(&null).map_err(|_| Error::ArtifactInvalid)?;
    Ok(File::from(output))
}

fn execute(output: &mut File, admission: bool) -> Result<(), Error> {
    if std::env::args_os().count() != 1 {
        return Err(Error::ArtifactInvalid);
    }
    let path = std::env::var_os("TEEPORT_HELPER_CONFIG").ok_or(Error::ArtifactMissing)?;
    let scratch = tempfile::Builder::new()
        .prefix("teeport-worker-")
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in("/tmp")
        .map_err(|_| Error::ArtifactInvalid)?;
    std::env::set_current_dir(scratch.path()).map_err(|_| Error::ArtifactInvalid)?;
    let loaded = load(
        Path::new(&path),
        &std::env::current_exe().map_err(|_| Error::ArtifactInvalid)?,
        scratch.path().to_path_buf(),
    )?;
    let bytes = frame(&mut std::io::stdin().lock())?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .map_err(|_| Error::ArtifactInvalid)?;
    let reply = if admission {
        runtime.block_on(evaluate_admission(&loaded, &bytes))?
    } else {
        serde_json::to_vec(&runtime.block_on(evaluate(&loaded, &bytes))?)
            .map_err(|_| Error::ArtifactInvalid)?
    };
    if reply.len() > MAX_REPLY {
        return Err(Error::ResourceLimit);
    }
    output
        .write_all(&(reply.len() as u32).to_be_bytes())
        .map_err(|_| Error::ArtifactInvalid)?;
    output
        .write_all(&reply)
        .map_err(|_| Error::ArtifactInvalid)?;
    output.flush().map_err(|_| Error::ArtifactInvalid)
}

/// Run one request. Every failure is silent, nonzero exit with no diagnostic
/// payload. FD 1/2 are sinks during processing; only the final bounded frame is
/// written through a private duplicate of the inherited output descriptor.
pub fn run() -> ExitCode {
    run_mode(false)
}

/// Full independently verified CPU and complete replay/image findings for the
/// production policy owner. This executable still makes no admission decision.
pub fn run_admission() -> ExitCode {
    run_mode(true)
}

fn run_mode(admission: bool) -> ExitCode {
    std::panic::set_hook(Box::new(|_| {}));
    let result = std::panic::catch_unwind(|| {
        let mut output = quiet_output()?;
        execute(&mut output, admission)
    });
    match result {
        Ok(Ok(())) => ExitCode::SUCCESS,
        _ => ExitCode::FAILURE,
    }
}

async fn evaluate_admission(loaded: &Loaded, bytes: &[u8]) -> Result<Vec<u8>, Error> {
    let (request, quote) = request(bytes)?;
    if !matches!(request.operation, Operation::FullBoot) {
        return Err(Error::FormatUnsupported);
    }
    let cpu = loaded
        .cpu
        .verify(&quote, request.time.utc_lower, request.time.utc_upper)?;
    let measurements = loaded
        .boot
        .verify(&cpu, request.event_log.as_bytes(), &request.vm_config)
        .await?;
    serde_json::to_vec(&crate::broker::Reply {
        schema: "teeport.authenticated-boot.v1".into(),
        request_sha256: sha(bytes),
        launcher_config_sha256: loaded.launcher_sha.clone(),
        configuration_sha256: loaded.config_sha.clone(),
        worker_sha256: loaded.worker_sha.clone(),
        collateral_sha256: loaded.collateral_sha.clone(),
        utc_lower: request.time.utc_lower,
        utc_upper: request.time.utc_upper,
        claims: cpu.claims,
        app_info: measurements.app_info,
    })
    .map_err(|_| Error::ArtifactInvalid)
}

#[cfg(test)]
mod tests;
