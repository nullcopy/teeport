//! Administrator-selected GPU adapter and exact package identities.
use crate::{Error, Policy, PolicyDigest};

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum GpuAdapter {
    SignedNras,
    LocalNvat,
}
pub struct GpuVerifierSpec {
    pub adapter: GpuAdapter,
    pub artifact_sha256: PolicyDigest,
    pub trust_sha256: PolicyDigest,
    pub mapping_sha256: PolicyDigest,
    pub declared_serving_gpu_count: Option<usize>,
}
impl Policy {
    pub fn gpu_verifier_spec(&self, route: &str) -> Result<GpuVerifierSpec, Error> {
        let route = self
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == route)
            .ok_or(Error::Invalid)?;
        let verifier = self
            .data
            .verifier_profiles
            .iter()
            .find(|v| v.id == route.gpu_verifier_id)
            .ok_or(Error::Invalid)?;
        let adapter = match verifier.format_version.as_str() {
            "nvat-local-v2" => GpuAdapter::LocalNvat,
            "v1" | "nras-es384-v1" => GpuAdapter::SignedNras,
            _ => return Err(Error::Invalid),
        };
        Ok(GpuVerifierSpec {
            adapter,
            artifact_sha256: verifier.artifact_sha256,
            trust_sha256: verifier.trust_bundle_sha256,
            mapping_sha256: verifier.claim_mapping_sha256,
            declared_serving_gpu_count: route
                .serving_devices
                .as_ref()
                .map(|d| d.gpu_count as usize),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn local_adapter_is_explicit_offline_and_never_a_new_assurance_profile() {
        let mut value = crate::schema::tests::limited_value();
        value["verifier_profiles"][2]["format_version"] = json!("nvat-local-v2");
        value["verifier_profiles"][2]["ipc_version"] = json!("appraisal-v2");
        value["verifier_profiles"][2]["network_ids"] = json!([]);
        let parse = |v: &serde_json::Value| Policy::parse(&serde_json::to_vec(v).unwrap());
        let policy = parse(&value).unwrap();
        let spec = policy.gpu_verifier_spec("route").unwrap();
        assert!(spec.adapter == GpuAdapter::LocalNvat);
        assert_eq!(spec.declared_serving_gpu_count, Some(4));
        for (path, replacement) in [
            ("/verifier_profiles/2/network_ids", json!(["nvidia"])),
            ("/verifier_profiles/2/ipc_version", json!("v1")),
            ("/profile", json!("legacy-operator-assumed-route-v1")),
            ("/workloads/0/approval_sha256", json!("0".repeat(64))),
            (
                "/workloads/0/key_custody_profile_sha256",
                json!("0".repeat(64)),
            ),
        ] {
            let mut changed = value.clone();
            *changed.pointer_mut(path).unwrap() = replacement;
            assert!(parse(&changed).is_err(), "{path}");
        }
        value["verifier_profiles"][2]["format_version"] = json!("unreviewed-adapter");
        assert!(parse(&value).unwrap().gpu_verifier_spec("route").is_err());
        assert!(
            crate::schema::tests::production()
                .gpu_verifier_spec("route")
                .unwrap()
                .adapter
                == GpuAdapter::SignedNras
        );
    }
}
