use crate::{Error, MAX_CERT_UTC, SDK_REVISION};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
pub enum Mode {
    #[serde(rename = "gpu-local-v4")]
    GpuLocalV4,
    #[serde(rename = "nras-device-v4")]
    NrasDeviceV4,
}
#[derive(Clone, Copy, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    Production,
    Qualification,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Pass,
    Unknown,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Check {
    Signature,
    Chain,
    Nonce,
    DeviceSet,
    Revocation,
    Rim,
    SecureBoot,
    DebugDisabled,
    CcOn,
    DevtoolsDisabled,
    Time,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    AlgorithmUnsupported,
    ChainUntrusted,
    CollateralExpired,
    EvidenceMalformed,
    FormatUnsupported,
    GpuStateUnacceptable,
    NonceMismatch,
    PolicyInvalid,
    ResourceLimit,
    Revoked,
    SignatureInvalid,
    TimeUntrusted,
    VerifierResultInvalid,
    VerifierUnavailable,
}
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Time {
    pub lower: u64,
    pub upper: u64,
    pub lease_end: u64,
}
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Context {
    pub schema: String,
    pub request_id: String,
    pub evidence_sha256: String,
    pub nonce: String,
    pub expected_devices: Vec<String>,
    pub policy_sha256: String,
    pub helper_sha256: String,
    pub profile: String,
    pub mode: Mode,
    pub time: Time,
    pub request_sha256: String,
    pub config_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Checks {
    signature: Status,
    chain: Status,
    nonce: Status,
    device_set: Status,
    revocation: Status,
    rim: Status,
    secure_boot: Status,
    debug_disabled: Status,
    cc_on: Status,
    devtools_disabled: Status,
    time: Status,
}
impl Checks {
    pub(crate) fn get(&self, check: Check) -> Status {
        match check {
            Check::Signature => self.signature,
            Check::Chain => self.chain,
            Check::Nonce => self.nonce,
            Check::DeviceSet => self.device_set,
            Check::Revocation => self.revocation,
            Check::Rim => self.rim,
            Check::SecureBoot => self.secure_boot,
            Check::DebugDisabled => self.debug_disabled,
            Check::CcOn => self.cc_on,
            Check::DevtoolsDisabled => self.devtools_disabled,
            Check::Time => self.time,
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ChainValidity {
    pub not_before: u64,
    pub not_after: u64,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawFindings {
    pub schema: String,
    pub context: Context,
    pub purpose: Purpose,
    pub sdk_revision: String,
    pub checks: Checks,
    pub code: Code,
    pub offline_ocsp_calls: u64,
    pub offline_rim_calls: u64,
    pub full_local_verification_attempted: bool,
    pub appraised_at_unix_seconds: u64,
    // Require the field even when null (Option alone treats missing as None).
    #[serde(deserialize_with = "required_nullable")]
    pub report_chain_validity: Option<ChainValidity>,
    pub gpu_requirements_established: bool,
    pub cpu_gpu_relationship: Status,
    pub runtime_execution: Status,
    pub admission: bool,
}
fn required_nullable<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<ChainValidity>, D::Error> {
    Option::deserialize(d)
}
pub(crate) fn validate(
    raw: &RawFindings,
    expected: &Context,
    purpose: Purpose,
) -> Result<(), Error> {
    let bad = || Error::InvalidResult;
    if raw.schema != "teeport.nvidia.findings.v1"
        || &raw.context != expected
        || raw.purpose != purpose
        || raw.sdk_revision != SDK_REVISION
        || raw.admission
        || raw.gpu_requirements_established
        || raw.cpu_gpu_relationship != Status::Unknown
        || raw.runtime_execution != Status::Unknown
        || raw.offline_ocsp_calls > 128
        || raw.offline_rim_calls > 128
        || raw.appraised_at_unix_seconds < expected.time.lower
        || raw.appraised_at_unix_seconds > expected.time.upper
    {
        return Err(bad());
    }
    // These properties have no established mapping/appraisal in this profile.
    if [
        Check::Revocation,
        Check::Rim,
        Check::SecureBoot,
        Check::DebugDisabled,
        Check::CcOn,
        Check::DevtoolsDisabled,
    ]
    .iter()
    .any(|c| raw.checks.get(*c) != Status::Unknown)
    {
        return Err(bad());
    }
    if raw.context.mode == Mode::NrasDeviceV4
        && (raw.checks.chain != Status::Unknown
            || raw.full_local_verification_attempted
            || raw.offline_ocsp_calls != 0
            || raw.offline_rim_calls != 0)
    {
        return Err(bad());
    }
    let core = [raw.checks.signature, raw.checks.nonce, raw.checks.time];
    if !core.iter().all(|v| *v == core[0])
        || (raw.checks.chain == Status::Pass && core[0] != Status::Pass)
        || (raw.checks.device_set == Status::Pass && core[0] != Status::Pass)
        || (raw.context.mode == Mode::GpuLocalV4
            && core[0] == Status::Pass
            && raw.checks.chain != Status::Pass)
    {
        return Err(bad());
    }
    if raw.full_local_verification_attempted {
        if raw.context.mode != Mode::GpuLocalV4
            || raw.checks.chain != Status::Pass
            || raw.checks.device_set != Status::Pass
        {
            return Err(bad());
        }
    } else if raw.offline_ocsp_calls != 0 || raw.offline_rim_calls != 0 {
        return Err(bad());
    }
    match (&raw.report_chain_validity, raw.checks.chain) {
        (Some(v), Status::Pass)
            if v.not_before < v.not_after
                && v.not_before <= expected.time.lower
                && v.not_after > expected.time.upper
                && v.not_after > expected.time.lease_end
                && v.not_after <= MAX_CERT_UTC => {}
        (None, Status::Unknown) => {}
        _ => return Err(bad()),
    }
    Ok(())
}
