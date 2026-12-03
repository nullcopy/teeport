//! Digest-addressed approval data, not evidence that a workload obeys it.
use crate::{
    decode,
    schema::{unique, Role},
    Error, Policy, PolicyDigest,
};
use serde::Deserialize;
use teeport_foundation::config::Identifier;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ProfileKind {
    Measurement,
    KeyCustody,
    ServingPath,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Measurement {
    schema: String,
    id: Identifier,
    tee: String,
    pub(crate) quote_format: String,
    pub(crate) mrtd: String,
    pub(crate) rtmrs: [String; 4],
    pub(crate) td_attributes: String,
    pub(crate) os_event_replay: PolicyDigest,
    pub(crate) vm_config_sha256: PolicyDigest,
    pub(crate) mr_system: PolicyDigest,
    pub(crate) mr_aggregated: PolicyDigest,
    pub(crate) key_provider_info_sha256: PolicyDigest,
    pub(crate) expected_gpu_count: u64,
    #[serde(default)]
    gpu_identity_binding: Option<String>,
    system_ready_event: String,
    #[serde(default)]
    pub(crate) allowed_kms_roots: Vec<PolicyDigest>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Custody {
    schema: String,
    id: Identifier,
    key_provider_sha256: PolicyDigest,
    key_release_policy_sha256: PolicyDigest,
    maximum_key_lifetime_seconds: u64,
    tls_key_custody_sha256: PolicyDigest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ObservedCustody {
    schema: String,
    id: Identifier,
    custody_review_sha256: PolicyDigest,
    pub(crate) maximum_observed_key_use_seconds: u64,
    pub(crate) allowed_kms_roots: Vec<PolicyDigest>,
}
pub(crate) fn observed_custody(bytes: &[u8]) -> Result<ObservedCustody, Error> {
    let p: ObservedCustody = decode(bytes)?;
    let _ = &p.id;
    unique(&p.allowed_kms_roots, false)?;
    if p.schema != "teeport.key-custody-profile.v2"
        || !(1..=3600).contains(&p.maximum_observed_key_use_seconds)
        || p.allowed_kms_roots.len() > 256
    {
        return Err(Error::Invalid);
    }
    Ok(p)
}
fn is_observed_custody(bytes: &[u8]) -> Result<bool, Error> {
    let p: serde_json::Value = decode(bytes)?;
    Ok(p["schema"] == "teeport.key-custody-profile.v2")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Serving {
    schema: String,
    id: Identifier,
    routing_review_sha256: PolicyDigest,
    protected_cpu_gpu_channel_sha256: PolicyDigest,
    plaintext_hops: Vec<Hop>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Hop {
    id: Identifier,
    workload_id: Identifier,
    execution: Execution,
    worker_network_id: Option<Identifier>,
    identity_enforcement_sha256: PolicyDigest,
    protected_forwarding_sha256: PolicyDigest,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Execution {
    SameCvm,
    AttestedWorker,
}

fn hex_nonzero(s: &str, length: usize) -> bool {
    s.len() == length
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && s.bytes().any(|b| b != b'0')
}

/// Offline closed-profile validation; does not authenticate the supplied bytes.
pub fn validate_profile(kind: ProfileKind, bytes: &[u8]) -> Result<(), Error> {
    checked(kind, bytes, None)
}

pub(crate) fn measurement(bytes: &[u8]) -> Result<Measurement, Error> {
    checked(ProfileKind::Measurement, bytes, None)?;
    decode(bytes)
}
pub(crate) fn checked(
    kind: ProfileKind,
    bytes: &[u8],
    policy: Option<&Policy>,
) -> Result<(), Error> {
    match kind {
        ProfileKind::Measurement => {
            let fields: serde_json::Value = decode(bytes)?;
            let limited = match fields["schema"].as_str() {
                Some("teeport.measurement.cpu-replay.v1") => true,
                Some("teeport.measurement.v1") => false,
                _ => return Err(Error::Invalid),
            };
            let p: Measurement = decode(bytes)?;
            let _ = (&p.id, p.os_event_replay);
            unique(&p.allowed_kms_roots, !limited)?;
            if (!limited && p.schema != "teeport.measurement.v1")
                || policy.is_some_and(|policy| {
                    limited != (policy.profile() == "legacy-operator-trusted-route-v1")
                })
                || p.tee != "tdx"
                || !["tdx-v4", "tdx-v5"].contains(&p.quote_format.as_str())
                || !hex_nonzero(&p.mrtd, 96)
                || p.rtmrs.iter().any(|r| !hex_nonzero(r, 96))
                || p.td_attributes != "0000000000000000"
                || !(u64::from(!limited)..=256).contains(&p.expected_gpu_count)
                || (!limited
                    && p.gpu_identity_binding.as_deref()
                        != Some("replayed-pre-system-ready-device-evidence"))
                || (limited
                    && (fields.get("gpu_identity_binding").is_some()
                        || fields.get("allowed_kms_roots").is_some()))
                || p.system_ready_event != "system-ready"
            {
                return Err(Error::Invalid);
            }
        }
        ProfileKind::KeyCustody => {
            if is_observed_custody(bytes)? {
                observed_custody(bytes)?;
                if policy.is_some_and(|p| p.profile() != "legacy-operator-trusted-route-v1") {
                    return Err(Error::Invalid);
                }
                return Ok(());
            }
            let p: Custody = decode(bytes)?;
            let _ = (
                &p.id,
                p.key_provider_sha256,
                p.key_release_policy_sha256,
                p.tls_key_custody_sha256,
            );
            if p.schema != "teeport.key-custody.v1"
                || !(1..=3600).contains(&p.maximum_key_lifetime_seconds)
            {
                return Err(Error::Invalid);
            }
        }
        ProfileKind::ServingPath => {
            let p: Serving = decode(bytes)?;
            if p.schema != "teeport.serving-path.v1" {
                return Err(Error::Invalid);
            }
            let _ = (
                &p.id,
                p.routing_review_sha256,
                p.protected_cpu_gpu_channel_sha256,
            );
            unique(
                &p.plaintext_hops.iter().map(|h| &h.id).collect::<Vec<_>>(),
                true,
            )?;
            for h in &p.plaintext_hops {
                let _ = (h.identity_enforcement_sha256, h.protected_forwarding_sha256);
                match h.execution {
                    Execution::SameCvm if h.worker_network_id.is_some() => {
                        return Err(Error::Invalid)
                    }
                    Execution::AttestedWorker if h.worker_network_id.is_none() => {
                        return Err(Error::Invalid)
                    }
                    _ => {}
                }
                if let Some(policy) = policy {
                    if !policy.data.workloads.iter().any(|w| w.id == h.workload_id) {
                        return Err(Error::Invalid);
                    }
                    if let Some(id) = &h.worker_network_id {
                        if !policy
                            .data
                            .network_profiles
                            .iter()
                            .any(|n| &n.id == id && n.role == Role::Worker)
                        {
                            return Err(Error::Invalid);
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// References inside an approval profile are immutable local artifacts too.
pub(crate) fn references(
    kind: ProfileKind,
    bytes: &[u8],
) -> Result<Vec<(crate::ArtifactKind, PolicyDigest)>, Error> {
    use crate::ArtifactKind as A;
    Ok(match kind {
        ProfileKind::Measurement => {
            let p: Measurement = decode(bytes)?;
            let mut refs = vec![(A::Verifier, p.os_event_replay)];
            refs.extend(p.allowed_kms_roots.into_iter().map(|d| (A::TrustBundle, d)));
            refs
        }
        ProfileKind::KeyCustody => {
            if is_observed_custody(bytes)? {
                let p = observed_custody(bytes)?;
                let mut refs = vec![(A::Approval, p.custody_review_sha256)];
                refs.extend(p.allowed_kms_roots.into_iter().map(|d| (A::TrustBundle, d)));
                return Ok(refs);
            }
            let p: Custody = decode(bytes)?;
            vec![
                (A::Approval, p.key_provider_sha256),
                (A::Approval, p.key_release_policy_sha256),
                (A::Approval, p.tls_key_custody_sha256),
            ]
        }
        ProfileKind::ServingPath => {
            let p: Serving = decode(bytes)?;
            let mut refs = vec![
                (A::Approval, p.routing_review_sha256),
                (A::Approval, p.protected_cpu_gpu_channel_sha256),
            ];
            for h in p.plaintext_hops {
                refs.extend([
                    (A::Approval, h.identity_enforcement_sha256),
                    (A::Approval, h.protected_forwarding_sha256),
                ]);
            }
            refs
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use serde_json::{json, Value};
    fn digest() -> String {
        "1".repeat(64)
    }
    pub(crate) fn values() -> [(ProfileKind, Value); 3] {
        [
            (
                ProfileKind::Measurement,
                json!({
                    "schema":"teeport.measurement.v1","id":"measurement","tee":"tdx","quote_format":"tdx-v4",
                    "mrtd":"1".repeat(96),"rtmrs":["1".repeat(96),"2".repeat(96),"3".repeat(96),"4".repeat(96)],
                    "td_attributes":"0000000000000000","os_event_replay":digest(),
                    "vm_config_sha256":"2".repeat(64),"mr_system":"3".repeat(64),
                    "mr_aggregated":"4".repeat(64),
                    "key_provider_info_sha256":"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                    "expected_gpu_count":1,
                    "gpu_identity_binding":"replayed-pre-system-ready-device-evidence",
                    "system_ready_event":"system-ready","allowed_kms_roots":[digest()]
                }),
            ),
            (
                ProfileKind::KeyCustody,
                json!({
                    "schema":"teeport.key-custody.v1","id":"custody","key_provider_sha256":digest(),
                    "key_release_policy_sha256":digest(),"maximum_key_lifetime_seconds":180,
                    "tls_key_custody_sha256":digest()
                }),
            ),
            (
                ProfileKind::ServingPath,
                json!({
                    "schema":"teeport.serving-path.v1","id":"serving","routing_review_sha256":digest(),
                    "protected_cpu_gpu_channel_sha256":digest(),"plaintext_hops":[{
                        "id":"gateway","workload_id":"workload","execution":"same_cvm","worker_network_id":null,
                        "identity_enforcement_sha256":digest(),"protected_forwarding_sha256":digest()
                    }]
                }),
            ),
        ]
    }
    pub(crate) fn bytes(kind: ProfileKind) -> Vec<u8> {
        serde_json::to_vec(&values().into_iter().find(|(k, _)| *k == kind).unwrap().1).unwrap()
    }
    #[test]
    fn profiles_are_closed_at_all_levels_and_nonzero() {
        for (kind, p) in values() {
            assert!(validate_profile(kind, &serde_json::to_vec(&p).unwrap()).is_ok());
            for key in p.as_object().unwrap().keys() {
                let mut missing = p.clone();
                missing.as_object_mut().unwrap().remove(key);
                assert!(
                    validate_profile(kind, &serde_json::to_vec(&missing).unwrap()).is_err(),
                    "{key}"
                );
            }
            let mut unknown = p.clone();
            unknown["unknown"] = json!(true);
            assert!(validate_profile(kind, &serde_json::to_vec(&unknown).unwrap()).is_err());
            let raw = serde_json::to_string(&p).unwrap();
            let duplicate = format!("{{\"id\":\"duplicate\",{}", &raw[1..]);
            assert!(validate_profile(kind, duplicate.as_bytes()).is_err());
            let zeroed = raw.replace(&digest(), &"0".repeat(64));
            assert!(validate_profile(kind, zeroed.as_bytes()).is_err());
            let mut wrong_schema = p.clone();
            wrong_schema["schema"] = json!("other");
            assert!(validate_profile(kind, &serde_json::to_vec(&wrong_schema).unwrap()).is_err());
        }
        let (kind, mut serving) = values()[2].clone();
        serving["plaintext_hops"][0]["unknown"] = json!(true);
        assert!(validate_profile(kind, &serde_json::to_vec(&serving).unwrap()).is_err());
        let raw = String::from_utf8(bytes(kind)).unwrap().replace(
            "\"id\":\"gateway\"",
            "\"id\":\"gateway\",\"\\u0069d\":\"gateway\"",
        );
        assert!(validate_profile(kind, raw.as_bytes()).is_err());
    }
    #[test]
    fn measurement_and_path_cannot_weaken_required_scope() {
        let (kind, p) = values()[0].clone();
        for (key, value) in [
            ("expected_gpu_count", json!(0)),
            ("mrtd", json!("*")),
            ("allowed_kms_roots", json!([])),
            ("gpu_identity_binding", json!("same_nonce")),
            ("td_attributes", json!("0000000000000001")),
            ("system_ready_event", json!("application-ready")),
        ] {
            let mut p = p.clone();
            p[key] = value;
            assert!(validate_profile(kind, &serde_json::to_vec(&p).unwrap()).is_err());
        }
        let p = crate::schema::tests::production();
        let (kind, mut s) = values()[2].clone();
        s["plaintext_hops"][0]["workload_id"] = json!("missing");
        assert!(checked(kind, &serde_json::to_vec(&s).unwrap(), Some(&p)).is_err());
        s["plaintext_hops"][0]["workload_id"] = json!("workload");
        s["plaintext_hops"][0]["execution"] = json!("attested_worker");
        s["plaintext_hops"][0]["worker_network_id"] = json!("venice");
        assert!(checked(kind, &serde_json::to_vec(&s).unwrap(), Some(&p)).is_err());
    }
    #[test]
    fn observed_custody_is_closed_limited_only_and_keeps_independent_approval() {
        let value = json!({"schema":"teeport.key-custody-profile.v2","id":"custody",
            "custody_review_sha256":digest(),"maximum_observed_key_use_seconds":300,
            "allowed_kms_roots":[]});
        let bytes = |p: &Value| serde_json::to_vec(p).unwrap();
        assert!(validate_profile(ProfileKind::KeyCustody, &bytes(&value)).is_ok());
        let strict = crate::schema::tests::production();
        assert!(checked(ProfileKind::KeyCustody, &bytes(&value), Some(&strict)).is_err());
        let limited = crate::schema::tests::limited_value();
        let limited = Policy::parse(&bytes(&limited)).unwrap();
        assert!(checked(ProfileKind::KeyCustody, &bytes(&value), Some(&limited)).is_ok());
        let refs = references(ProfileKind::KeyCustody, &bytes(&value)).unwrap();
        assert_eq!(refs.len(), 1);
        assert!(refs[0].0 == crate::ArtifactKind::Approval);
        for key in value.as_object().unwrap().keys() {
            let mut changed = value.clone();
            changed.as_object_mut().unwrap().remove(key);
            assert!(validate_profile(ProfileKind::KeyCustody, &bytes(&changed)).is_err());
        }
        for (field, replacement) in [
            ("maximum_observed_key_use_seconds", json!(0)),
            ("maximum_observed_key_use_seconds", json!(3601)),
            ("maximum_observed_key_use_seconds", json!(u64::MAX)),
            ("maximum_observed_key_use_seconds", json!(1.5)),
            ("custody_review_sha256", json!("0".repeat(64))),
            ("maximum_key_lifetime_seconds", json!(300)),
            ("allowed_kms_roots", json!([digest(), digest()])),
        ] {
            let mut changed = value.clone();
            changed[field] = replacement;
            assert!(
                validate_profile(ProfileKind::KeyCustody, &bytes(&changed)).is_err(),
                "{field}"
            );
        }
        let raw = serde_json::to_string(&value).unwrap();
        let duplicate = format!("{{\"id\":\"duplicate\",{}", &raw[1..]);
        assert!(validate_profile(ProfileKind::KeyCustody, duplicate.as_bytes()).is_err());
        assert!(observed_custody(&self::bytes(ProfileKind::KeyCustody)).is_err());
    }
    #[test]
    fn cpu_replay_profile_preserves_exact_measurements_without_inventing_attachment_or_kms() {
        let mut value = values()[0].1.clone();
        value["schema"] = json!("teeport.measurement.cpu-replay.v1");
        value["expected_gpu_count"] = json!(0);
        value
            .as_object_mut()
            .unwrap()
            .remove("gpu_identity_binding");
        value.as_object_mut().unwrap().remove("allowed_kms_roots");
        let bytes = |p: &Value| serde_json::to_vec(p).unwrap();
        let limited = Policy::parse(&bytes(&crate::schema::tests::limited_value())).unwrap();
        let strict = crate::schema::tests::production();
        assert!(checked(ProfileKind::Measurement, &bytes(&value), Some(&limited)).is_ok());
        assert!(checked(ProfileKind::Measurement, &bytes(&value), Some(&strict)).is_err());
        assert!(checked(
            ProfileKind::Measurement,
            &self::bytes(ProfileKind::Measurement),
            Some(&limited)
        )
        .is_err());
        let refs = references(ProfileKind::Measurement, &bytes(&value)).unwrap();
        assert_eq!(refs.len(), 1);
        assert!(refs[0].0 == crate::ArtifactKind::Verifier);
        for key in value.as_object().unwrap().keys() {
            let mut changed = value.clone();
            changed.as_object_mut().unwrap().remove(key);
            assert!(
                validate_profile(ProfileKind::Measurement, &bytes(&changed)).is_err(),
                "{key}"
            );
        }
        for (key, replacement) in [
            ("gpu_identity_binding", json!(null)),
            (
                "gpu_identity_binding",
                json!("replayed-pre-system-ready-device-evidence"),
            ),
            ("allowed_kms_roots", json!([])),
            ("expected_gpu_count", json!(257)),
            ("expected_gpu_count", json!(-1)),
            ("expected_gpu_count", json!(0.5)),
            ("os_event_replay", json!("0".repeat(64))),
            ("td_attributes", json!("0000000000000001")),
        ] {
            let mut changed = value.clone();
            changed[key] = replacement;
            assert!(
                validate_profile(ProfileKind::Measurement, &bytes(&changed)).is_err(),
                "{key}"
            );
        }
    }
}
