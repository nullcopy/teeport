//! Private offline NVIDIA diagnostics and separately versioned GPU appraisal.
//! Diagnostics are never GPU verification. Neither interface admits a route.
//!
//! The production entry point always uses the immutable helper Runner and real
//! kernel-backed clock sampling. There is no public raw-reply parser or clock
//! injection interface.
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};
use teeport_crypto::Challenge;
use teeport_foundation::clock::{sample_clock, ClockHealth};
use teeport_helper::{Limits, Runner, MAX_REQUEST_BYTES};

mod appraisal;
mod enrollment;
mod socket;
pub use enrollment::EnrolledBroker;
mod protocol;
pub use appraisal::{
    AppraisalCode, AppraisalFindings, AppraisalValidity, AuthenticatedGpu, DeviceFindings,
    ReferenceCode, ReferenceFindings,
};
pub use protocol::{Check, Code, Mode, Purpose, Status};
use protocol::{Context, RawFindings, Time};

const SDK_REVISION: &str = "14ac893d93b2a9e233bbade7971d51750ffeadd8";
const PROFILE: &str = "legacy-confidential-v1";
const MAX_REPLY: usize = 65536;
const MAX_UTC: u64 = 4_102_444_800;
const MAX_CERT_UTC: u64 = 253_402_300_799;
const PROCESSING_BUDGET: Duration = Duration::from_secs(10);

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum Error {
    #[error("policy_invalid")]
    Configuration,
    #[error("resource_limit")]
    ResourceLimit,
    #[error("time_untrusted")]
    Time,
    #[error("cancelled")]
    Cancelled,
    #[error("verifier_unavailable")]
    Unavailable,
    #[error("verifier_result_invalid")]
    InvalidResult,
}

/// Administrator-authenticated exact-byte fingerprint; never a trust-on-first-use.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct DigestPin([u8; 32]);
impl DigestPin {
    pub fn new(bytes: [u8; 32]) -> Result<Self, Error> {
        if bytes == [0; 32] {
            return Err(Error::Configuration);
        }
        Ok(Self(bytes))
    }
    fn text(self) -> String {
        hex::encode(self.0)
    }
}

pub struct AdminPins {
    pub worker: DigestPin,
    pub config: DigestPin,
    pub policy: DigestPin,
    pub purpose: Purpose,
}

/// Private supplied evidence, not an authenticated artifact. No Debug/serialization.
///
/// ```compile_fail
/// let evidence = teeport_nvidia_broker::Evidence::new("[]".into()).unwrap();
/// println!("{evidence:?}");
/// ```
pub struct Evidence(String);
impl Evidence {
    pub fn new(exact_json_string: String) -> Result<Self, Error> {
        if exact_json_string.is_empty() || exact_json_string.len() > MAX_REQUEST_BYTES {
            return Err(Error::ResourceLimit);
        }
        Ok(Self(exact_json_string))
    }
}

/// Expected identities from approved caller policy, NOT proof of GPU attachment.
/// Input ordering is retained in the exact request and reply context.
pub struct ExpectedDevices(Vec<String>);
impl ExpectedDevices {
    pub fn new(identities: Vec<String>) -> Result<Self, Error> {
        if identities.is_empty()
            || identities.len() > 8
            || identities.iter().enumerate().any(|(n, identity)| {
                identity.is_empty()
                    || identity.len() > 128
                    || !identity.bytes().all(|b| (0x21..=0x7e).contains(&b))
                    || identities[..n].contains(identity)
            })
        {
            return Err(Error::Configuration);
        }
        Ok(Self(identities))
    }
}

/// Strictly scoped report-chain interval, not whole-GPU validity.
pub struct ReportChainValidity {
    not_before: u64,
    not_after: u64,
}
impl ReportChainValidity {
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
}

/// Only the real Runner path constructs diagnostics. They carry no authority.
///
/// ```compile_fail
/// let _: teeport_nvidia_broker::DiagnosticFindings =
///     serde_json::from_slice(b"{}").unwrap();
/// ```
///
/// ```compile_fail
/// teeport_nvidia_broker::DiagnosticFindings::from_bytes(b"{}");
/// ```
pub struct DiagnosticFindings {
    raw: RawFindings,
}
impl DiagnosticFindings {
    pub fn request_id(&self) -> &str {
        &self.raw.context.request_id
    }
    pub fn appraised_at_unix_seconds(&self) -> u64 {
        self.raw.appraised_at_unix_seconds
    }
    pub fn code(&self) -> Code {
        self.raw.code
    }
    pub fn status(&self, check: Check) -> Status {
        self.raw.checks.get(check)
    }
    pub fn full_local_verification_attempted(&self) -> bool {
        self.raw.full_local_verification_attempted
    }
    pub fn offline_ocsp_calls(&self) -> u64 {
        self.raw.offline_ocsp_calls
    }
    pub fn offline_rim_calls(&self) -> u64 {
        self.raw.offline_rim_calls
    }
    pub fn report_chain_validity(&self) -> Option<ReportChainValidity> {
        self.raw
            .report_chain_validity
            .as_ref()
            .map(|v| ReportChainValidity {
                not_before: v.not_before,
                not_after: v.not_after,
            })
    }
}

pub struct Broker {
    runner: Runner,
    pins: AdminPins,
    socket: Option<socket::SocketClient>,
}
impl Broker {
    /// Runner validates canonical immutable Nix paths. Their contents must match
    /// separately authenticated pins; no environment configuration is read.
    pub fn new(
        launcher: PathBuf,
        worker: PathBuf,
        config: PathBuf,
        pins: AdminPins,
    ) -> Result<Self, Error> {
        let runner = Runner::new(
            launcher,
            worker.clone(),
            config.clone(),
            Limits {
                request_bytes: MAX_REQUEST_BYTES,
                reply_bytes: MAX_REPLY,
                time: PROCESSING_BUDGET,
            },
        )
        .map_err(|_| Error::Configuration)?;
        if hash_file(&worker, 64 * 1024 * 1024)? != pins.worker.0 {
            return Err(Error::Configuration);
        }
        let config_bytes = read_config(&config)?;
        if sha(&config_bytes) != pins.config.0 {
            return Err(Error::Configuration);
        }
        strict(&config_bytes)?;
        let identity: ConfigIdentity =
            serde_json::from_slice(&config_bytes).map_err(|_| Error::Configuration)?;
        if identity.schema != "teeport.nvidia.config.v1"
            || identity.sdk_revision != SDK_REVISION
            || identity.policy_sha256 != pins.policy.text()
            || identity.purpose != pins.purpose
            || identity.nras_keys.len() > 16
            || identity.rims.len() > 16
            || identity
                .ocsp_cache
                .as_ref()
                .is_some_and(|cache| !cache.valid())
        {
            return Err(Error::Configuration);
        }
        Ok(Self {
            runner,
            pins,
            socket: None,
        })
    }

    /// Use a root-configured isolated socket unit, bound by deployment to these
    /// exact immutable launcher/worker/config inputs. The unit must enforce a
    /// <=10s worker wall deadline and <=2s kill/reap grace. This is a transport
    /// primitive; its socket transport shares the schema/admission helper slot.
    pub fn new_socket(
        launcher: PathBuf,
        worker: PathBuf,
        config: PathBuf,
        pins: AdminPins,
        socket: PathBuf,
    ) -> Result<Self, Error> {
        let mut broker = Self::new(launcher, worker, config, pins)?;
        broker.socket = Some(socket::SocketClient::new(socket)?);
        Ok(broker)
    }

    /// Synchronous bounded one-shot diagnostics; caller must retain this call
    /// until Runner has killed/reaped a cancelled child. The cancellation flag
    /// is request-local and must stay set once cancellation has been requested.
    pub fn diagnose(
        &self,
        evidence: &Evidence,
        challenge: &Challenge,
        devices: &ExpectedDevices,
        mode: Mode,
        lease: Duration,
        cancelled: &AtomicBool,
    ) -> Result<DiagnosticFindings, Error> {
        let (reply, context, latest) =
            self.exchange(evidence, challenge, devices, mode, lease, cancelled, false)?;
        let findings = parse_reply(&reply, &context, self.pins.purpose)?;
        if findings.raw.appraised_at_unix_seconds > latest {
            return Err(Error::Time);
        }
        check_cancelled(cancelled)?;
        Ok(findings)
    }

    /// Partial authenticated per-device predicates, never full GPU state,
    /// diagnostic promotion or admission. The current protocol rejects CC-On,
    /// DevTools-off and whole-GPU completion; missing requirements must deny.
    pub fn appraise(
        &self,
        evidence: &Evidence,
        challenge: &Challenge,
        devices: &ExpectedDevices,
        mode: Mode,
        lease: Duration,
        cancelled: &AtomicBool,
    ) -> Result<AppraisalFindings, Error> {
        if mode != Mode::GpuLocalV4 {
            return Err(Error::Configuration);
        }
        let (reply, context, latest) =
            self.exchange(evidence, challenge, devices, mode, lease, cancelled, true)?;
        let findings = appraisal::parse(&reply, &context, self.pins.purpose, latest)?;
        check_cancelled(cancelled)?;
        Ok(findings)
    }

    #[allow(clippy::too_many_arguments)]
    fn exchange(
        &self,
        evidence: &Evidence,
        challenge: &Challenge,
        devices: &ExpectedDevices,
        mode: Mode,
        lease: Duration,
        cancelled: &AtomicBool,
        appraisal: bool,
    ) -> Result<(Vec<u8>, Context, u64), Error> {
        check_cancelled(cancelled)?;
        // Parent worker admission must precede this synchronous call. There is
        // no broker queue. Bound/escape large evidence before starting the clock
        // processing window; only small context sealing and hashing remain.
        let mut parts = prepare_parts(&self.pins, evidence, challenge, devices, mode)?;
        if appraisal {
            parts.fields.schema = "teeport.nvidia.appraisal-request.v2";
        }
        check_cancelled(cancelled)?;
        let before = sample_clock().map_err(|_| Error::Time)?;
        let health = before.assess(None).map_err(|_| Error::Time)?;
        let time = time_interval(&health, lease)?;
        let prepared = parts.seal(time)?;
        check_cancelled(cancelled)?;
        let launch = sample_clock().map_err(|_| Error::Time)?;
        let launch_health = launch.assess(Some(&before)).map_err(|_| Error::Time)?;
        check_end_time(&launch_health, &prepared.context.time, lease)?;
        let reply = if let Some(socket) = &self.socket {
            socket.run(&prepared.bytes, cancelled)?
        } else {
            self.runner
                .run_cancellable(&prepared.bytes, cancelled)
                .map_err(|e| {
                    if e == teeport_helper::Error::Cancelled {
                        Error::Cancelled
                    } else {
                        Error::Unavailable
                    }
                })?
        };
        check_cancelled(cancelled)?;
        // Parse inside the processing envelope before accepting the release
        // clock sample. The public wrappers do not expose raw protocol bytes.
        if appraisal {
            appraisal::parse(
                &reply,
                &prepared.context,
                self.pins.purpose,
                prepared.context.time.upper,
            )?;
        } else {
            parse_reply(&reply, &prepared.context, self.pins.purpose)?;
        }
        check_cancelled(cancelled)?;
        let after = sample_clock().map_err(|_| Error::Time)?;
        let end = after.assess(Some(&launch)).map_err(|_| Error::Time)?;
        after.assess(Some(&before)).map_err(|_| Error::Time)?;
        check_end_time(&end, &prepared.context.time, lease)?;
        check_cancelled(cancelled)?;
        Ok((reply, prepared.context, end.latest_utc().as_secs()))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigIdentity {
    schema: String,
    purpose: Purpose,
    sdk_revision: String,
    policy_sha256: String,
    nras_keys: Vec<serde_json::Value>,
    rims: Vec<serde_json::Value>,
    #[serde(default, deserialize_with = "present_ocsp_cache")]
    ocsp_cache: Option<OcspCacheReference>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OcspCacheReference {
    path: PathBuf,
    sha256: String,
}
impl OcspCacheReference {
    fn valid(&self) -> bool {
        self.path.is_absolute()
            && self.path.starts_with("/nix/store")
            && self.path.as_os_str().len() <= 4096
            && self.path.components().all(|part| {
                matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
            && self.sha256.len() == 64
            && self
                .sha256
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
            && self.sha256 != "0".repeat(64)
    }
}
fn present_ocsp_cache<'de, D>(decoder: D) -> Result<Option<OcspCacheReference>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    OcspCacheReference::deserialize(decoder).map(Some)
}

fn check_cancelled(flag: &AtomicBool) -> Result<(), Error> {
    if flag.load(Ordering::Acquire) {
        Err(Error::Cancelled)
    } else {
        Ok(())
    }
}
fn ceil_seconds(value: Duration) -> Result<u64, Error> {
    value
        .as_secs()
        .checked_add(u64::from(value.subsec_nanos() != 0))
        .ok_or(Error::Time)
}
fn time_interval(health: &ClockHealth, lease: Duration) -> Result<Time, Error> {
    if lease.is_zero() || lease > Duration::from_secs(180) || lease.subsec_nanos() != 0 {
        return Err(Error::Time);
    }
    let lower = health.earliest_utc().as_secs();
    // This is an explicit future processing envelope, not an increase in the
    // kernel's estimated UTC uncertainty.
    let upper = ceil_seconds(
        health
            .latest_utc()
            .checked_add(PROCESSING_BUDGET)
            .ok_or(Error::Time)?,
    )?;
    let lease_end = upper.checked_add(ceil_seconds(lease)?).ok_or(Error::Time)?;
    if upper.checked_sub(lower).ok_or(Error::Time)? > 60 || lease_end > MAX_UTC {
        return Err(Error::Time);
    }
    Ok(Time {
        lower,
        upper,
        lease_end,
    })
}
fn check_end_time(health: &ClockHealth, time: &Time, lease: Duration) -> Result<(), Error> {
    if health.earliest_utc() < Duration::from_secs(time.lower)
        || health.latest_utc() > Duration::from_secs(time.upper)
        || health.latest_utc().checked_add(lease).ok_or(Error::Time)?
            > Duration::from_secs(time.lease_end)
    {
        return Err(Error::Time);
    }
    Ok(())
}

#[derive(Serialize)]
struct RequestContext<'a> {
    #[serde(flatten)]
    fields: &'a RequestFields,
    time: &'a Time,
}
#[derive(Serialize)]
struct RequestFields {
    schema: &'static str,
    request_id: String,
    evidence_sha256: String,
    nonce: String,
    expected_devices: Vec<String>,
    policy_sha256: String,
    helper_sha256: String,
    profile: &'static str,
    mode: Mode,
}
struct Prepared {
    bytes: Vec<u8>,
    context: Context,
}
struct RequestParts {
    writer: LimitedWriter,
    fields: RequestFields,
    config_sha256: String,
}
fn prepare_parts(
    pins: &AdminPins,
    evidence: &Evidence,
    challenge: &Challenge,
    devices: &ExpectedDevices,
    mode: Mode,
) -> Result<RequestParts, Error> {
    let mut id = [0u8; 16];
    OsRng
        .try_fill_bytes(&mut id)
        .map_err(|_| Error::Unavailable)?;
    let fields = RequestFields {
        schema: "teeport.nvidia.request.v1",
        request_id: hex::encode(id),
        evidence_sha256: hex::encode(sha(evidence.0.as_bytes())),
        nonce: hex::encode(challenge.0),
        expected_devices: devices.0.clone(),
        policy_sha256: pins.policy.text(),
        helper_sha256: pins.worker.text(),
        profile: PROFILE,
        mode,
    };
    let mut writer = LimitedWriter(Vec::new());
    writer
        .write_all(b"{\"evidence\":")
        .map_err(|_| Error::ResourceLimit)?;
    serde_json::to_writer(&mut writer, &evidence.0).map_err(|_| Error::ResourceLimit)?;
    writer.write_all(b",").map_err(|_| Error::ResourceLimit)?;
    Ok(RequestParts {
        writer,
        fields,
        config_sha256: pins.config.text(),
    })
}
impl RequestParts {
    fn seal(mut self, time: Time) -> Result<Prepared, Error> {
        let context_bytes = serde_json::to_vec(&RequestContext {
            fields: &self.fields,
            time: &time,
        })
        .map_err(|_| Error::ResourceLimit)?;
        // Both fragments are emitted by serde. Remove only the small context's
        // opening object delimiter; its closing delimiter closes the full request.
        self.writer
            .write_all(&context_bytes[1..])
            .map_err(|_| Error::ResourceLimit)?;
        let bytes = self.writer.0;
        let request = self.fields;
        let context = Context {
            schema: request.schema.to_owned(),
            request_id: request.request_id,
            evidence_sha256: request.evidence_sha256,
            nonce: request.nonce,
            expected_devices: request.expected_devices,
            policy_sha256: request.policy_sha256,
            helper_sha256: request.helper_sha256,
            profile: PROFILE.to_owned(),
            mode: request.mode,
            time,
            request_sha256: hex::encode(sha(&bytes)),
            config_sha256: self.config_sha256,
        };
        Ok(Prepared { bytes, context })
    }
}
#[cfg(test)]
fn prepare(
    pins: &AdminPins,
    evidence: &Evidence,
    challenge: &Challenge,
    devices: &ExpectedDevices,
    mode: Mode,
    time: Time,
) -> Result<Prepared, Error> {
    prepare_parts(pins, evidence, challenge, devices, mode)?.seal(time)
}
struct LimitedWriter(Vec<u8>);
impl Write for LimitedWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if bytes.len() > MAX_REQUEST_BYTES - self.0.len() {
            return Err(std::io::Error::other("resource_limit"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn strict(bytes: &[u8]) -> Result<(), Error> {
    teeport_schema::parse(
        bytes,
        teeport_schema::JsonLimits {
            bytes: MAX_REPLY,
            depth: 8,
            nodes: 2048,
            string_bytes: 8192,
            container_entries: 128,
            ..teeport_schema::JsonLimits::argument()
        },
    )
    .map(|_| ())
    .map_err(|_| Error::InvalidResult)
}
fn parse_reply(
    bytes: &[u8],
    expected: &Context,
    purpose: Purpose,
) -> Result<DiagnosticFindings, Error> {
    strict(bytes)?;
    let raw: RawFindings = serde_json::from_slice(bytes).map_err(|_| Error::InvalidResult)?;
    protocol::validate(&raw, expected, purpose)?;
    Ok(DiagnosticFindings { raw })
}
fn sha(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn hash_file(path: &Path, max: usize) -> Result<[u8; 32], Error> {
    let mut file = File::open(path).map_err(|_| Error::Configuration)?;
    let mut hash = Sha256::new();
    let mut size = 0usize;
    let mut buffer = [0u8; 8192];
    loop {
        let count = file.read(&mut buffer).map_err(|_| Error::Configuration)?;
        if count == 0 {
            break;
        }
        size = size
            .checked_add(count)
            .filter(|n| *n <= max)
            .ok_or(Error::ResourceLimit)?;
        hash.update(&buffer[..count]);
    }
    if size == 0 {
        return Err(Error::Configuration);
    }
    Ok(hash.finalize().into())
}
fn read_config(path: &Path) -> Result<Vec<u8>, Error> {
    let file = File::open(path).map_err(|_| Error::Configuration)?;
    let mut bytes = Vec::new();
    file.take((MAX_REPLY + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Configuration)?;
    if bytes.is_empty() || bytes.len() > MAX_REPLY {
        return Err(Error::ResourceLimit);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod worker_tests;
