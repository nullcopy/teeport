//! Versioned authenticated appraisal. No public parser or diagnostic conversion.
use crate::{
    protocol::{ChainValidity, Checks, Context},
    strict, Check, Code, Error, Mode, Purpose, Status, MAX_CERT_UTC, SDK_REVISION,
};
use serde::Deserialize;
use std::collections::BTreeSet;

const REQUIRED: [Check; 11] = [
    Check::Signature,
    Check::Chain,
    Check::Nonce,
    Check::DeviceSet,
    Check::Revocation,
    Check::Rim,
    Check::SecureBoot,
    Check::DebugDisabled,
    Check::CcOn,
    Check::DevtoolsDisabled,
    Check::Time,
];
fn name(check: Check) -> &'static str {
    match check {
        Check::Signature => "signature",
        Check::Chain => "chain",
        Check::Nonce => "nonce",
        Check::DeviceSet => "device_set",
        Check::Revocation => "revocation",
        Check::Rim => "rim",
        Check::SecureBoot => "secure_boot",
        Check::DebugDisabled => "debug_disabled",
        Check::CcOn => "cc_on",
        Check::DevtoolsDisabled => "devtools_disabled",
        Check::Time => "time",
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AppraisalCode {
    OcspMissing,
    RimMissing,
    CcDevtoolsMappingMissing,
    #[serde(untagged)]
    Failure(Code),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    id: String,
    #[serde(deserialize_with = "required_nullable")]
    sha256: Option<String>,
    signature: Status,
    chain: Status,
    time: Status,
    code: ReferenceCode,
}
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum ReferenceCode {
    Verified,
    RimMissing,
    #[serde(untagged)]
    Failure(Code),
}
/// A signature/path-qualified reference document is not a measurement match.
pub struct ReferenceFindings<'a>(&'a Reference);
impl ReferenceFindings<'_> {
    pub fn code(&self) -> ReferenceCode {
        self.0.code
    }
    pub fn id(&self) -> &str {
        &self.0.id
    }
    pub fn sha256(&self) -> Option<&str> {
        self.0.sha256.as_deref()
    }
    pub fn signature(&self) -> Status {
        self.0.signature
    }
    pub fn chain(&self) -> Status {
        self.0.chain
    }
    pub fn time(&self) -> Status {
        self.0.time
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Device {
    identity: String,
    checks: Checks,
    code: AppraisalCode,
    missing_predicates: Vec<String>,
    references: Vec<Reference>,
    #[serde(deserialize_with = "required_nullable")]
    validity: Option<ChainValidity>,
    offline_ocsp_calls: u64,
    offline_rim_calls: u64,
}
fn required_nullable<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    decoder: D,
) -> Result<Option<T>, D::Error> {
    Option::deserialize(decoder)
}
pub struct DeviceFindings<'a>(&'a Device);
/// Intersection of device/RIM/responder paths and applicable revocation objects.
pub struct AppraisalValidity {
    not_before: u64,
    not_after: u64,
}
impl AppraisalValidity {
    pub fn not_before(&self) -> u64 {
        self.not_before
    }
    pub fn not_after(&self) -> u64 {
        self.not_after
    }
}
impl DeviceFindings<'_> {
    pub fn identity(&self) -> &str {
        &self.0.identity
    }
    pub fn status(&self, check: Check) -> Status {
        self.0.checks.get(check)
    }
    pub fn code(&self) -> AppraisalCode {
        self.0.code
    }
    pub fn missing_predicates(&self) -> impl Iterator<Item = &str> {
        self.0.missing_predicates.iter().map(String::as_str)
    }
    pub fn missing_checks(&self) -> impl Iterator<Item = Check> + '_ {
        REQUIRED
            .into_iter()
            .filter(|c| self.0.checks.get(*c) != Status::Pass)
    }
    pub fn references(&self) -> impl Iterator<Item = ReferenceFindings<'_>> {
        self.0.references.iter().map(ReferenceFindings)
    }
    pub fn validity(&self) -> Option<AppraisalValidity> {
        self.0.validity.as_ref().map(|v| AppraisalValidity {
            not_before: v.not_before,
            not_after: v.not_after,
        })
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    schema: String,
    context: Context,
    purpose: Purpose,
    sdk_revision: String,
    devices: Vec<Device>,
    appraised_at_unix_seconds: u64,
    gpu_requirements_established: bool,
    cpu_gpu_relationship: Status,
    runtime_execution: Status,
    admission: bool,
}

/// Partial authenticated predicates from the immutable worker exchange.
/// This protocol cannot establish full GPU security state.
///
/// ```compile_fail
/// let _: teeport_nvidia_broker::AppraisalFindings = serde_json::from_str("{}").unwrap();
/// ```
pub struct AppraisalFindings {
    raw: Raw,
}
impl AppraisalFindings {
    pub fn devices(&self) -> impl Iterator<Item = DeviceFindings<'_>> {
        self.raw.devices.iter().map(DeviceFindings)
    }
    /// Always `None` for replies accepted by this protocol revision: CC-On,
    /// DevTools-off and whole-GPU completion claims are explicitly rejected.
    /// Full state requires independently approved official semantics and a
    /// reviewed protocol revision, not configuration-only approval.
    pub fn complete(&self) -> Option<AuthenticatedGpu<'_>> {
        if self.raw.purpose == Purpose::Production && self.raw.gpu_requirements_established {
            Some(AuthenticatedGpu(self))
        } else {
            None
        }
    }
}

/// Reserved whole-device handle, unconstructible in this protocol revision.
/// Never CPU attachment or route admission.
///
/// ```compile_fail
/// teeport_nvidia_broker::AuthenticatedGpu::new();
/// ```
pub struct AuthenticatedGpu<'a>(&'a AppraisalFindings);
impl AuthenticatedGpu<'_> {
    pub fn nonce(&self) -> [u8; 32] {
        hex::decode(&self.0.raw.context.nonce)
            .unwrap()
            .try_into()
            .unwrap()
    }
    pub fn evidence_sha256(&self) -> [u8; 32] {
        hex::decode(&self.0.raw.context.evidence_sha256)
            .unwrap()
            .try_into()
            .unwrap()
    }
    pub fn config_sha256(&self) -> [u8; 32] {
        hex::decode(&self.0.raw.context.config_sha256)
            .unwrap()
            .try_into()
            .unwrap()
    }
    pub fn policy_sha256(&self) -> [u8; 32] {
        hex::decode(&self.0.raw.context.policy_sha256)
            .unwrap()
            .try_into()
            .unwrap()
    }
    pub fn helper_sha256(&self) -> [u8; 32] {
        hex::decode(&self.0.raw.context.helper_sha256)
            .unwrap()
            .try_into()
            .unwrap()
    }
    pub fn validity(&self) -> AppraisalValidity {
        // The private parser requires every device's validity for completion.
        AppraisalValidity {
            not_before: self
                .0
                .raw
                .devices
                .iter()
                .filter_map(|d| d.validity.as_ref())
                .map(|v| v.not_before)
                .max()
                .unwrap(),
            not_after: self
                .0
                .raw
                .devices
                .iter()
                .filter_map(|d| d.validity.as_ref())
                .map(|v| v.not_after)
                .min()
                .unwrap(),
        }
    }
    pub fn identities(&self) -> impl Iterator<Item = &str> {
        self.0.raw.devices.iter().map(|d| d.identity.as_str())
    }
}
fn valid(v: &ChainValidity, context: &Context) -> bool {
    v.not_before <= context.time.lower
        && v.not_before < v.not_after
        && v.not_after > context.time.lease_end
        && v.not_after <= MAX_CERT_UTC
}
pub(crate) fn parse(
    bytes: &[u8],
    context: &Context,
    purpose: Purpose,
    latest: u64,
) -> Result<AppraisalFindings, Error> {
    strict(bytes)?;
    let raw: Raw = serde_json::from_slice(bytes).map_err(|_| Error::InvalidResult)?;
    if raw.schema != "teeport.nvidia.appraisal.v2"
        || &raw.context != context
        || context.schema != "teeport.nvidia.appraisal-request.v2"
        || context.mode != Mode::GpuLocalV4
        || raw.purpose != purpose
        || raw.sdk_revision != SDK_REVISION
        || raw.admission
        || raw.cpu_gpu_relationship != Status::Unknown
        || raw.runtime_execution != Status::Unknown
        || raw.appraised_at_unix_seconds < context.time.lower
        || raw.appraised_at_unix_seconds > context.time.upper
        || raw.appraised_at_unix_seconds > latest
        || raw.devices.len() != context.expected_devices.len()
    {
        return Err(Error::InvalidResult);
    }
    let expected: BTreeSet<_> = context
        .expected_devices
        .iter()
        .map(String::as_str)
        .collect();
    let mut seen = BTreeSet::new();
    for device in &raw.devices {
        let pass = |check| device.checks.get(check) == Status::Pass;
        let missing: BTreeSet<_> = REQUIRED
            .iter()
            .filter(|c| !pass(**c))
            .map(|c| name(*c))
            .collect();
        let reported: BTreeSet<_> = device
            .missing_predicates
            .iter()
            .map(String::as_str)
            .collect();
        if !expected.contains(device.identity.as_str()) || !seen.insert(device.identity.as_str()) ||
            missing != reported || reported.len() != device.missing_predicates.len() ||
            device.offline_ocsp_calls > 64 || device.offline_rim_calls > 64 ||
            device.references.len() > 2 ||
            // No reviewed independent signed mappings exist in this protocol revision.
            pass(Check::CcOn) || pass(Check::DevtoolsDisabled) ||
            raw.gpu_requirements_established
        {
            return Err(Error::InvalidResult);
        }
        let core = [
            Check::Signature,
            Check::Chain,
            Check::Nonce,
            Check::DeviceSet,
        ];
        if core.iter().any(|c| pass(*c)) && !core.iter().all(|c| pass(*c)) {
            return Err(Error::InvalidResult);
        }
        let full = [
            Check::Revocation,
            Check::Rim,
            Check::SecureBoot,
            Check::DebugDisabled,
            Check::Time,
        ];
        if full.iter().any(|c| pass(*c))
            && (!full.iter().all(|c| pass(*c))
                || !core.iter().all(|c| pass(*c))
                || device.offline_ocsp_calls == 0
                || device.offline_rim_calls != 2)
        {
            return Err(Error::InvalidResult);
        }
        match &device.validity {
            Some(v) if pass(Check::Rim) && valid(v, context) => {}
            None if !pass(Check::Rim) => {}
            _ => return Err(Error::InvalidResult),
        }
        let mut ids = BTreeSet::new();
        for reference in &device.references {
            if reference.id.is_empty()
                || reference.id.len() > 256
                || !ids.insert(reference.id.as_str())
                || reference.sha256.as_ref().is_some_and(|s| {
                    s.len() != 64
                        || !s
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                || (reference.signature == Status::Pass && reference.sha256.is_none())
                || (reference.chain == Status::Pass && reference.signature != Status::Pass)
                || (reference.time == Status::Pass && reference.chain != Status::Pass)
                || (reference.code == ReferenceCode::Verified) != (reference.time == Status::Pass)
            {
                return Err(Error::InvalidResult);
            }
        }
        if pass(Check::Rim)
            && (device.references.len() != 2
                || device
                    .references
                    .iter()
                    .any(|r| r.code != ReferenceCode::Verified))
        {
            return Err(Error::InvalidResult);
        }
        if device.code == AppraisalCode::CcDevtoolsMappingMissing
            && (!full.iter().all(|c| pass(*c))
                || missing != BTreeSet::from(["cc_on", "devtools_disabled"]))
        {
            return Err(Error::InvalidResult);
        }
    }
    Ok(AppraisalFindings { raw })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::Time;
    use serde_json::{json, Value};
    fn context() -> Context {
        Context {
            schema: "teeport.nvidia.appraisal-request.v2".into(),
            request_id: "1".repeat(32),
            evidence_sha256: "2".repeat(64),
            nonce: "3".repeat(64),
            expected_devices: vec!["a".into()],
            policy_sha256: "4".repeat(64),
            helper_sha256: "5".repeat(64),
            profile: crate::PROFILE.into(),
            mode: Mode::GpuLocalV4,
            time: Time {
                lower: 100,
                upper: 102,
                lease_end: 282,
            },
            request_sha256: "6".repeat(64),
            config_sha256: "7".repeat(64),
        }
    }
    // Fabricated worker records exercise the protocol boundary, not evidence.
    fn reply(context: &Context) -> Value {
        let mut checks = serde_json::Map::new();
        for check in REQUIRED {
            checks.insert(name(check).into(), json!("pass"));
        }
        checks.insert("cc_on".into(), json!("unknown"));
        checks.insert("devtools_disabled".into(), json!("unknown"));
        json!({
            "schema":"teeport.nvidia.appraisal.v2", "context":context,
            "purpose":"production", "sdk_revision":SDK_REVISION,
            "appraised_at_unix_seconds":101, "gpu_requirements_established":false,
            "cpu_gpu_relationship":"unknown", "runtime_execution":"unknown", "admission":false,
            "devices":[{
                "identity":"a", "checks":checks, "code":"cc_devtools_mapping_missing",
                "missing_predicates":["cc_on","devtools_disabled"],
                "references":[
                    {"id":"driver","sha256":"a".repeat(64),"signature":"pass","chain":"pass","time":"pass","code":"verified"},
                    {"id":"vbios","sha256":"b".repeat(64),"signature":"pass","chain":"pass","time":"pass","code":"verified"}
                ],
                "validity":{"not_before":100,"not_after":283},
                "offline_ocsp_calls":7,"offline_rim_calls":2
            }]
        })
    }
    fn parse_value(value: &Value, context: &Context) -> Result<AppraisalFindings, Error> {
        parse(
            &serde_json::to_vec(value).unwrap(),
            context,
            Purpose::Production,
            102,
        )
    }
    #[test]
    fn authenticated_partial_state_is_not_complete_or_diagnostics() {
        let context = context();
        let value = reply(&context);
        let parsed = parse_value(&value, &context).unwrap();
        assert!(parsed.complete().is_none());
        let device = parsed.devices().next().unwrap();
        assert_eq!(device.status(Check::SecureBoot), Status::Pass);
        assert_eq!(device.status(Check::CcOn), Status::Unknown);
        assert_eq!(device.validity().unwrap().not_after(), 283);
        assert_eq!(
            device.missing_predicates().collect::<Vec<_>>(),
            ["cc_on", "devtools_disabled"]
        );
        assert_eq!(device.references().count(), 2);
        assert!(crate::parse_reply(
            &serde_json::to_vec(&value).unwrap(),
            &context,
            Purpose::Production
        )
        .is_err());
    }
    #[test]
    fn invented_completion_context_coverage_and_lifetime_are_rejected() {
        let context = context();
        let good = reply(&context);
        for (pointer, bad) in [
            ("/schema", json!("teeport.nvidia.findings.v1")),
            ("/purpose", json!("qualification")),
            ("/context/nonce", json!("8".repeat(64))),
            ("/gpu_requirements_established", json!(true)),
            ("/admission", json!(true)),
            ("/cpu_gpu_relationship", json!("pass")),
            ("/runtime_execution", json!("pass")),
            ("/devices/0/checks/cc_on", json!("pass")),
            ("/devices/0/checks/devtools_disabled", json!("pass")),
            ("/devices/0/checks/revocation", json!("unknown")),
            ("/devices/0/checks/rim", json!("unknown")),
            ("/devices/0/offline_ocsp_calls", json!(0)),
            ("/devices/0/offline_rim_calls", json!(1)),
            ("/devices/0/identity", json!("foreign")),
            ("/devices/0/missing_predicates", json!(["cc_on"])),
            (
                "/devices/0/missing_predicates",
                json!(["cc_on", "cc_on", "devtools_disabled"]),
            ),
            ("/devices/0/validity/not_before", json!(101)),
            ("/devices/0/validity/not_after", json!(282)),
            ("/devices/0/references/0/code", json!("rim_missing")),
            ("/devices/0/references/0/signature", json!("unknown")),
            ("/devices/0/references/0/sha256", Value::Null),
            ("/devices/0/references/0/id", json!("vbios")),
            ("/appraised_at_unix_seconds", json!(103)),
        ] {
            let mut value = good.clone();
            *value.pointer_mut(pointer).unwrap() = bad;
            assert!(parse_value(&value, &context).is_err(), "{pointer}");
        }
        let mut duplicate = good.clone();
        let device = duplicate["devices"][0].clone();
        duplicate["devices"].as_array_mut().unwrap().push(device);
        assert!(parse_value(&duplicate, &context).is_err());
    }
    #[test]
    fn required_unknowns_and_reference_denials_are_closed() {
        let context = context();
        let mut value = reply(&context);
        for check in [
            Check::Revocation,
            Check::Rim,
            Check::SecureBoot,
            Check::DebugDisabled,
            Check::Time,
        ] {
            value["devices"][0]["checks"][name(check)] = json!("unknown");
        }
        value["devices"][0]["code"] = json!("rim_missing");
        value["devices"][0]["missing_predicates"] = json!([
            "cc_on",
            "debug_disabled",
            "devtools_disabled",
            "revocation",
            "rim",
            "secure_boot",
            "time"
        ]);
        value["devices"][0]["references"][0] = json!({
            "id":"driver","sha256":null,"signature":"unknown","chain":"unknown","time":"unknown","code":"rim_missing"
        });
        value["devices"][0]["validity"] = Value::Null;
        value["devices"][0]["offline_ocsp_calls"] = json!(0);
        value["devices"][0]["offline_rim_calls"] = json!(0);
        assert!(parse_value(&value, &context).unwrap().complete().is_none());
        value["devices"][0]
            .as_object_mut()
            .unwrap()
            .remove("validity");
        assert!(parse_value(&value, &context).is_err());
    }
}
