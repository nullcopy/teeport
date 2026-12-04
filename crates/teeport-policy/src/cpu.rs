//! Match-only findings from authenticated CPU/replay objects and installed policy.
//! No method establishes challenge freshness, live time, request liveness,
//! hardware execution, key custody, GPU relationships or inference permission.
#![forbid(unsafe_code)]

use crate::{
    profiles::Measurement,
    schema::{Route, Workload},
    InstalledPolicy, PolicyDigest,
};
use sha2::{Digest, Sha256};
use teeport_attestation::{boot::MeasurementFindings, VerifiedCpu};
use teeport_crypto::{CanonicalPublicKey, Challenge, LegacyBinding, SpkiSha256};
use teeport_foundation::config::Identifier;
use teeport_runtime::ContextId;

#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
pub enum CpuPolicyError {
    #[error("route_unapproved")]
    RouteUnapproved,
    #[error("workload_unapproved")]
    WorkloadUnapproved,
    #[error("policy_invalid")]
    PolicyInvalid,
    #[error("format_unsupported")]
    FormatUnsupported,
    #[error("key_binding_mismatch")]
    KeyBindingMismatch,
    #[error("binding_missing")]
    EvidenceMismatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuBindingLayout {
    AddressNonceV1,
    AddressSpkiNonceV2,
}

/// Unestablished requirements, never authenticated by the comparison itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CpuPolicyGap {
    ChallengeFreshness,
    CurrentClockAndFloor,
    ArtifactAndLeaseValidity,
    RequestLivenessAndCredentialScope,
    WorkloadMeasurements,
    ContainerImageEnforcement,
    KeyCustody,
    KmsRootAuthentication,
    GpuDeviceCountAndState,
    CpuGpuRelationship,
    ConfidentialServingPath,
    VerifierExecutionIdentity,
    AttestedTlsChannel,
}
const BINDING_GAPS: &[CpuPolicyGap] = &[
    CpuPolicyGap::ChallengeFreshness,
    CpuPolicyGap::CurrentClockAndFloor,
    CpuPolicyGap::ArtifactAndLeaseValidity,
    CpuPolicyGap::RequestLivenessAndCredentialScope,
    CpuPolicyGap::WorkloadMeasurements,
    CpuPolicyGap::ContainerImageEnforcement,
    CpuPolicyGap::KeyCustody,
    CpuPolicyGap::KmsRootAuthentication,
    CpuPolicyGap::GpuDeviceCountAndState,
    CpuPolicyGap::CpuGpuRelationship,
    CpuPolicyGap::ConfidentialServingPath,
    CpuPolicyGap::VerifierExecutionIdentity,
];
const POLICY_GAPS: &[CpuPolicyGap] = &[
    CpuPolicyGap::ChallengeFreshness,
    CpuPolicyGap::CurrentClockAndFloor,
    CpuPolicyGap::ArtifactAndLeaseValidity,
    CpuPolicyGap::RequestLivenessAndCredentialScope,
    CpuPolicyGap::ContainerImageEnforcement,
    CpuPolicyGap::KeyCustody,
    CpuPolicyGap::KmsRootAuthentication,
    CpuPolicyGap::GpuDeviceCountAndState,
    CpuPolicyGap::CpuGpuRelationship,
    CpuPolicyGap::ConfidentialServingPath,
    CpuPolicyGap::VerifierExecutionIdentity,
];

/// Exact REPORTDATA comparison under a policy-selected layout, not freshness.
/// The QVL interval is the interval supplied by its caller, not host-clock proof.
///
/// ```compile_fail
/// let _: teeport_policy::CpuBindingFindings = serde_json::from_str("{}").unwrap();
/// ```
/// ```compile_fail
/// fn log(value: &teeport_policy::CpuBindingFindings) { println!("{value:?}"); }
/// ```
/// ```compile_fail
/// fn duplicate(value: teeport_policy::CpuBindingFindings) { let copy = value.clone(); }
/// ```
/// ```compile_fail
/// fn serialize(value: &teeport_policy::CpuBindingFindings) { serde_json::to_string(value).unwrap(); }
/// ```
pub struct CpuBindingFindings {
    context: ContextId,
    route: Identifier,
    policy_sha256: PolicyDigest,
    epoch: u64,
    matched: BindingMatch,
}
struct BindingMatch {
    quote_sha256: [u8; 32],
    key_sha256: [u8; 32],
    challenge: Challenge,
    spki: Option<SpkiSha256>,
    layout: CpuBindingLayout,
    appraisal_utc_interval: [u64; 2],
}
impl CpuBindingFindings {
    pub fn policy_sha256(&self) -> PolicyDigest {
        self.policy_sha256
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn route_id(&self) -> &str {
        self.route.as_str()
    }
    pub fn quote_sha256(&self) -> [u8; 32] {
        self.matched.quote_sha256
    }
    pub fn key_sha256(&self) -> [u8; 32] {
        self.matched.key_sha256
    }
    pub fn layout(&self) -> CpuBindingLayout {
        self.matched.layout
    }
    pub fn cpu_appraisal_utc_interval(&self) -> [u64; 2] {
        self.matched.appraisal_utc_interval
    }
    /// Identifier/key/challenge equality does not authenticate a credential,
    /// establish freshness, or check that this request remains live.
    pub fn matches_request(
        &self,
        context: &ContextId,
        key: &CanonicalPublicKey,
        challenge: Challenge,
        spki: Option<SpkiSha256>,
    ) -> bool {
        self.context == *context
            && self.matched.key_sha256 == Sha256::digest(key.as_bytes())[..]
            && self.matched.challenge == challenge
            && self.matched.spki == spki
    }
    pub fn remaining_requirements(&self) -> impl Iterator<Item = CpuPolicyGap> + '_ {
        BINDING_GAPS
            .iter()
            .copied()
            .chain((self.matched.spki.is_some()).then_some(CpuPolicyGap::AttestedTlsChannel))
    }
}

/// Matched CPU, replay-derived identity and independently selected references.
/// This type cannot authorize inference or establish the remaining requirements.
///
/// ```compile_fail
/// let _: teeport_policy::CpuPolicyFindings = serde_json::from_str("{}").unwrap();
/// ```
/// ```compile_fail
/// fn log(value: &teeport_policy::CpuPolicyFindings) { println!("{value:?}"); }
/// ```
/// ```compile_fail
/// fn duplicate(value: teeport_policy::CpuPolicyFindings) { let copy = value.clone(); }
/// ```
/// ```compile_fail
/// fn serialize(value: &teeport_policy::CpuPolicyFindings) { serde_json::to_string(value).unwrap(); }
/// ```
pub struct CpuPolicyFindings {
    binding: CpuBindingFindings,
    workload: Identifier,
    workload_approval_sha256: PolicyDigest,
    policy_approval_sha256: PolicyDigest,
    measurement_profile_sha256: PolicyDigest,
    replay_verifier_sha256: PolicyDigest,
    event_log_sha256: [u8; 32],
    vm_config_sha256: [u8; 32],
    required_gpu_count: u64,
    required_kms_roots: Vec<PolicyDigest>,
}
impl CpuPolicyFindings {
    pub fn binding(&self) -> &CpuBindingFindings {
        &self.binding
    }
    pub fn workload_id(&self) -> &str {
        self.workload.as_str()
    }
    pub fn workload_approval_sha256(&self) -> PolicyDigest {
        self.workload_approval_sha256
    }
    pub fn policy_approval_sha256(&self) -> PolicyDigest {
        self.policy_approval_sha256
    }
    pub fn measurement_profile_sha256(&self) -> PolicyDigest {
        self.measurement_profile_sha256
    }
    /// Expected reviewed artifact identity, not proof of a running helper's bytes.
    pub fn expected_replay_verifier_sha256(&self) -> PolicyDigest {
        self.replay_verifier_sha256
    }
    pub fn event_log_sha256(&self) -> [u8; 32] {
        self.event_log_sha256
    }
    pub fn vm_config_sha256(&self) -> [u8; 32] {
        self.vm_config_sha256
    }
    /// Reviewed local CPU VM topology matched against complete boot findings.
    /// This is not the declared serving count or CPU-GPU attachment evidence.
    pub fn required_gpu_count(&self) -> u64 {
        self.required_gpu_count
    }
    /// Required trust pins, not authentication of any KMS/root/key custody.
    pub fn required_kms_root_sha256s(&self) -> &[PolicyDigest] {
        &self.required_kms_roots
    }
    pub fn remaining_requirements(&self) -> impl Iterator<Item = CpuPolicyGap> + '_ {
        POLICY_GAPS.iter().copied().chain(
            (self.binding.matched.spki.is_some()).then_some(CpuPolicyGap::AttestedTlsChannel),
        )
    }
}

impl InstalledPolicy {
    /// Matches all 64 authenticated REPORTDATA bytes. Supplied challenges/SPKI
    /// values are expectations, not evidence of generation, freshness or TLS.
    /// This does not recheck current time/floor and never returns a route handle.
    pub fn match_cpu_binding(
        &self,
        route_id: &str,
        context: &ContextId,
        cpu: &VerifiedCpu,
        key: &CanonicalPublicKey,
        challenge: Challenge,
        spki: Option<SpkiSha256>,
    ) -> Result<CpuBindingFindings, CpuPolicyError> {
        let route = self.cpu_route(route_id)?;
        let matched = binding_match(cpu, &route.binding, key, challenge, spki)?;
        Ok(CpuBindingFindings {
            context: context.clone(),
            route: route.id.clone(),
            policy_sha256: self.digest(),
            epoch: self.policy().epoch(),
            matched,
        })
    }

    /// Requires actual authenticated CPU and complete replay/image findings.
    /// Profiles come only from this installed snapshot, never supplied JSON.
    pub fn match_cpu_policy(
        &self,
        route_id: &str,
        workload_id: &str,
        cpu: &VerifiedCpu,
        measurements: &MeasurementFindings,
        binding: CpuBindingFindings,
    ) -> Result<CpuPolicyFindings, CpuPolicyError> {
        let route = self.cpu_route(route_id)?;
        compare_selection(
            self.digest(),
            self.policy().epoch(),
            &route.id,
            binding.policy_sha256,
            binding.epoch,
            &binding.route,
        )?;
        compare_evidence_identity(
            binding.quote_sha256(),
            cpu.quote_sha256(),
            measurements.quote_sha256(),
        )?;
        if binding.cpu_appraisal_utc_interval() != cpu.appraisal_utc_interval() {
            return Err(CpuPolicyError::EvidenceMismatch);
        }
        let workload = workload_for(self.policy(), route, workload_id)?;
        let profile = self
            .measurement_profile(workload.measurement_profile_sha256)
            .map_err(|_| CpuPolicyError::PolicyInvalid)?;
        let replay = self
            .policy()
            .data
            .verifier_profiles
            .iter()
            .find(|v| v.id == route.measured_boot_verifier_id)
            .ok_or(CpuPolicyError::PolicyInvalid)?;
        if replay.artifact_sha256 != profile.os_event_replay {
            return Err(CpuPolicyError::PolicyInvalid);
        }
        let report = cpu
            .claims()
            .report
            .as_td10()
            .ok_or(CpuPolicyError::FormatUnsupported)?;
        compare_quote(
            &profile,
            &QuoteMeasurements {
                version: cpu.claims().header.version,
                mrtd: &report.mr_td,
                rtmrs: [
                    &report.rt_mr0,
                    &report.rt_mr1,
                    &report.rt_mr2,
                    &report.rt_mr3,
                ],
                attributes: &report.td_attributes,
            },
        )?;
        let app = measurements.app_info();
        if profile.expected_gpu_count != measurements.local_gpu_count() {
            return Err(CpuPolicyError::WorkloadUnapproved);
        }
        compare_boot(
            &profile,
            workload,
            &BootMeasurements {
                vm_config: measurements.vm_config_sha256(),
                os_image: &app.os_image_hash,
                compose: &app.compose_hash,
                mr_system: app.mr_system,
                mr_aggregated: app.mr_aggregated,
                key_provider_info: &app.key_provider_info,
            },
        )?;
        Ok(CpuPolicyFindings {
            binding,
            workload: workload.id.clone(),
            workload_approval_sha256: workload.approval_sha256,
            policy_approval_sha256: self
                .policy()
                .approval_digest()
                .map_err(|_| CpuPolicyError::PolicyInvalid)?,
            measurement_profile_sha256: workload.measurement_profile_sha256,
            replay_verifier_sha256: replay.artifact_sha256,
            event_log_sha256: measurements.event_log_sha256(),
            vm_config_sha256: measurements.vm_config_sha256(),
            required_gpu_count: profile.expected_gpu_count,
            required_kms_roots: profile.allowed_kms_roots,
        })
    }
    fn cpu_route(&self, id: &str) -> Result<&Route, CpuPolicyError> {
        route_for(self.policy(), id)
    }
}

fn route_for<'a>(policy: &'a crate::Policy, id: &str) -> Result<&'a Route, CpuPolicyError> {
    policy
        .data
        .routes
        .iter()
        .find(|r| r.id.as_str() == id)
        .ok_or(CpuPolicyError::RouteUnapproved)
}
fn workload_for<'a>(
    policy: &'a crate::Policy,
    route: &Route,
    id: &str,
) -> Result<&'a Workload, CpuPolicyError> {
    policy
        .data
        .workloads
        .iter()
        .find(|w| w.id.as_str() == id && route.workload_ids.contains(&w.id))
        .ok_or(CpuPolicyError::WorkloadUnapproved)
}
fn compare_selection(
    expected: PolicyDigest,
    epoch: u64,
    route: &Identifier,
    actual: PolicyDigest,
    actual_epoch: u64,
    actual_route: &Identifier,
) -> Result<(), CpuPolicyError> {
    if expected != actual || epoch != actual_epoch || route != actual_route {
        return Err(CpuPolicyError::PolicyInvalid);
    }
    Ok(())
}

fn selected_binding(
    layout: &str,
    spki: Option<SpkiSha256>,
) -> Result<(LegacyBinding, CpuBindingLayout), CpuPolicyError> {
    match (layout, spki) {
        ("legacy-address-nonce-v1", None) => Ok((
            LegacyBinding::AddressNonceV1,
            CpuBindingLayout::AddressNonceV1,
        )),
        ("legacy-address-spki-nonce-v2", Some(spki_sha256)) => Ok((
            LegacyBinding::AddressSpkiNonceV2 { spki_sha256 },
            CpuBindingLayout::AddressSpkiNonceV2,
        )),
        _ => Err(CpuPolicyError::FormatUnsupported),
    }
}
fn binding_match(
    cpu: &VerifiedCpu,
    selected: &str,
    key: &CanonicalPublicKey,
    challenge: Challenge,
    spki: Option<SpkiSha256>,
) -> Result<BindingMatch, CpuPolicyError> {
    let report = cpu
        .claims()
        .report
        .as_td10()
        .ok_or(CpuPolicyError::FormatUnsupported)?;
    if cpu.claims().header.version != 4 {
        return Err(CpuPolicyError::FormatUnsupported);
    }
    let (binding, layout) = selected_binding(selected, spki)?;
    compare_report_data(
        &report.report_data,
        binding.expected_report_data(key, challenge).as_bytes(),
    )?;
    Ok(BindingMatch {
        quote_sha256: cpu.quote_sha256(),
        key_sha256: Sha256::digest(key.as_bytes()).into(),
        challenge,
        spki,
        layout,
        appraisal_utc_interval: cpu.appraisal_utc_interval(),
    })
}
fn compare_report_data(actual: &[u8; 64], expected: &[u8; 64]) -> Result<(), CpuPolicyError> {
    if actual != expected {
        return Err(CpuPolicyError::KeyBindingMismatch);
    }
    Ok(())
}
fn compare_evidence_identity(
    binding: [u8; 32],
    cpu: [u8; 32],
    replay: [u8; 32],
) -> Result<(), CpuPolicyError> {
    if binding != cpu || cpu != replay {
        return Err(CpuPolicyError::EvidenceMismatch);
    }
    Ok(())
}
// These are borrowed comparison inputs, not authenticated claim constructors.
// Only the public matching methods assemble findings from the private verifier types.
struct QuoteMeasurements<'a> {
    version: u16,
    mrtd: &'a [u8; 48],
    rtmrs: [&'a [u8; 48]; 4],
    attributes: &'a [u8; 8],
}
struct BootMeasurements<'a> {
    vm_config: [u8; 32],
    os_image: &'a [u8],
    compose: &'a [u8],
    mr_system: [u8; 32],
    mr_aggregated: [u8; 32],
    key_provider_info: &'a [u8],
}
fn fixed_hex<const N: usize>(value: &str) -> Result<[u8; N], CpuPolicyError> {
    let mut decoded = [0; N];
    hex::decode_to_slice(value, &mut decoded).map_err(|_| CpuPolicyError::PolicyInvalid)?;
    Ok(decoded)
}
fn compare_quote(
    reference: &Measurement,
    actual: &QuoteMeasurements<'_>,
) -> Result<(), CpuPolicyError> {
    if reference.quote_format != "tdx-v4" || actual.version != 4 {
        return Err(CpuPolicyError::FormatUnsupported);
    }
    if fixed_hex::<48>(&reference.mrtd)? != *actual.mrtd
        || fixed_hex::<8>(&reference.td_attributes)? != *actual.attributes
    {
        return Err(CpuPolicyError::WorkloadUnapproved);
    }
    for (expected, actual) in reference.rtmrs.iter().zip(actual.rtmrs) {
        if fixed_hex::<48>(expected)? != *actual {
            return Err(CpuPolicyError::WorkloadUnapproved);
        }
    }
    Ok(())
}
fn compare_boot(
    reference: &Measurement,
    workload: &Workload,
    actual: &BootMeasurements<'_>,
) -> Result<(), CpuPolicyError> {
    if reference.vm_config_sha256.as_bytes() != &actual.vm_config
        || workload.os_image_sha256.as_bytes() != actual.os_image
        || workload.compose_sha256.as_bytes() != actual.compose
        || reference.mr_system.as_bytes() != &actual.mr_system
        || reference.mr_aggregated.as_bytes() != &actual.mr_aggregated
        || reference.key_provider_info_sha256.as_bytes()
            != &Sha256::digest(actual.key_provider_info)[..]
    {
        return Err(CpuPolicyError::WorkloadUnapproved);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
