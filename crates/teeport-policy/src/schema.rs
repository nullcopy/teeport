use crate::{decode, timestamp::Timestamp, Error, PolicyDigest};
use serde::Deserialize;
use std::{collections::HashSet, time::Duration};
use teeport_foundation::{
    clock::ClockHealth,
    config::{Identifier, Protocol, ReviewedRouteLimits},
};

pub const ASSUMED_UNKNOWN_PROPERTIES: [&str; 10] = [
    "gpu_state",
    "cpu_gpu_relationship",
    "confidential_serving_path",
    "container_image_enforcement",
    "key_custody",
    "kms_root_authentication",
    "exact_weights",
    "per_request_gpu_execution",
    "post_observation_runtime_continuity",
    "legacy_authenticated_exchange",
];

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub enum Purpose {
    Production,
    DesignFixture,
}

pub struct Policy {
    pub(crate) data: Document,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    schema: String,
    pub(crate) profile: String,
    epoch: u64,
    purpose: Purpose,
    pub(crate) not_before: Timestamp,
    pub(crate) expires_at: Timestamp,
    provenance: Provenance,
    pub(crate) limits: Limits,
    intel: Intel,
    gpu: Gpu,
    pub(crate) network_profiles: Vec<Network>,
    pub(crate) verifier_profiles: Vec<Verifier>,
    pub(crate) workloads: Vec<Workload>,
    pub(crate) routes: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    approval_sha256: FixtureDigest,
    reviewers: Vec<Identifier>,
}

/// Zero is representable only for fixture provenance, not trust/profile records.
#[derive(Deserialize)]
#[serde(transparent)]
struct FixtureDigest(String);

macro_rules! limits {
    ($($name:ident: $max:literal),+ $(,)?) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        pub(crate) struct Limits { $(pub(crate) $name: u64,)+ }
        impl Limits {
            fn validate(&self) -> Result<(), Error> {
                if $(self.$name == 0 || self.$name > $max)||+ { Err(Error::Invalid) }
                else { Ok(()) }
            }
        }
    }
}
limits! {
    challenge_seconds: 60, admission_seconds: 60, execution_seconds: 180,
    collateral_cache_seconds: 3600, clock_uncertainty_seconds: 30,
    evidence_bytes: 8388608, collateral_object_bytes: 8388608,
    evidence_cache_entries: 64, collateral_cache_entries: 256,
    fetch_seconds: 20, total_verification_seconds: 30, fetches: 16,
    safe_fetch_attempts: 2,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Intel {
    tee: String,
    tcb_statuses: Vec<String>,
    debug: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Gpu {
    required: bool,
    cc_modes: Vec<String>,
    secure_boot: bool,
    debug: bool,
    devtools: bool,
    minimum_relationship_scope: String,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Role {
    Venice,
    Collateral,
    Nvidia,
    Worker,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Network {
    pub(crate) id: Identifier,
    pub(crate) role: Role,
    pub(crate) origin: String,
    pub(crate) paths: Vec<PathTemplate>,
    pub(crate) trust_bundle_sha256: PolicyDigest,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PathTemplate {
    pub(crate) path: String,
    pub(crate) substitutions: Vec<Substitution>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Substitution {
    name: Identifier,
    kind: SubstitutionKind,
    max_bytes: u64,
}
#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum SubstitutionKind {
    LowerHex,
    Identifier,
    Decimal,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum VerifierKind {
    IntelLocal,
    MeasuredBootHelper,
    NvidiaHelper,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Verifier {
    pub(crate) id: Identifier,
    pub(crate) kind: VerifierKind,
    pub(crate) artifact_sha256: PolicyDigest,
    format_version: Identifier,
    pub(crate) trust_bundle_sha256: PolicyDigest,
    pub(crate) claim_mapping_sha256: PolicyDigest,
    network_ids: Vec<Identifier>,
    pub(crate) executable: Option<String>,
    ipc_version: Option<Identifier>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Workload {
    pub(crate) id: Identifier,
    pub(crate) approval_sha256: PolicyDigest,
    source_revision: Identifier,
    pub(crate) os_image_sha256: PolicyDigest,
    pub(crate) compose_sha256: PolicyDigest,
    pub(crate) container_image_sha256s: Vec<PolicyDigest>,
    pub(crate) measurement_profile_sha256: PolicyDigest,
    pub(crate) key_custody_profile_sha256: Option<PolicyDigest>,
    pub(crate) serving_path_profile_sha256: Option<PolicyDigest>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Route {
    pub(crate) id: Identifier,
    pub(crate) model: String,
    pub(crate) protocol: String,
    pub(crate) binding: String,
    pub(crate) network_id: Identifier,
    pub(crate) workload_ids: Vec<Identifier>,
    pub(crate) intel_verifier_id: Identifier,
    pub(crate) measured_boot_verifier_id: Identifier,
    gpu_verifier_id: Option<Identifier>,
    credential_scope: String,
    pub(crate) required_properties: Vec<String>,
    pub(crate) permitted_unknown_properties: Vec<String>,
    pub(crate) token_limits: Option<TokenLimits>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TokenLimits {
    pub(crate) context_tokens: u64,
    pub(crate) input_tokens: u64,
    pub(crate) output_tokens: u64,
    token_estimator: Identifier,
}

pub(crate) fn unique<T: Eq + std::hash::Hash>(items: &[T], nonempty: bool) -> Result<(), Error> {
    if items.len() > 256
        || (nonempty && items.is_empty())
        || items.iter().collect::<HashSet<_>>().len() != items.len()
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub(crate) fn identifier(value: &str, max: usize) -> bool {
    !value.is_empty()
        && value.len() <= max
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub(crate) fn store_path(value: &str) -> bool {
    let Some(rest) = value.strip_prefix("/nix/store/") else {
        return false;
    };
    let mut parts = rest.split('/');
    let Some(package) = parts.next() else {
        return false;
    };
    let Some((hash, name)) = package.split_once('-') else {
        return false;
    };
    hash.len() == 32
        && hash
            .bytes()
            .all(|b| b"0123456789abcdfghijklmnpqrsvwxyz".contains(&b))
        && identifier(name, 211)
        && parts.clone().next().is_some()
        && parts.all(|s| identifier(s, 255) && s != "." && s != "..")
}

impl Policy {
    pub fn reviewed_route_limits(&self) -> Vec<ReviewedRouteLimits> {
        self.data
            .routes
            .iter()
            .filter_map(|route| {
                route
                    .token_limits
                    .as_ref()
                    .map(|limits| ReviewedRouteLimits {
                        policy_route: route.id.clone(),
                        protocol: Protocol::VeniceLegacy,
                        context_tokens: limits.context_tokens,
                        input_tokens: limits.input_tokens,
                        output_tokens: limits.output_tokens,
                    })
            })
            .collect()
    }
    /// Selected mapping and executable pins for offline package matching.
    pub fn worker_mappings(
        &self,
        route_id: &str,
    ) -> Result<Vec<(PolicyDigest, PolicyDigest)>, Error> {
        let route = self
            .data
            .routes
            .iter()
            .find(|route| route.id.as_str() == route_id)
            .ok_or(Error::Invalid)?;
        [&route.intel_verifier_id, &route.measured_boot_verifier_id]
            .iter()
            .map(|id| {
                let verifier = self
                    .data
                    .verifier_profiles
                    .iter()
                    .find(|verifier| &verifier.id == *id)
                    .ok_or(Error::Invalid)?;
                Ok((verifier.claim_mapping_sha256, verifier.artifact_sha256))
            })
            .collect()
    }
    /// Parses a closed policy for offline validation, never for authorization.
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let data: Document = decode(bytes)?;
        data.validate()?;
        Ok(Self { data })
    }
    pub fn epoch(&self) -> u64 {
        self.data.epoch
    }
    pub fn profile(&self) -> &str {
        &self.data.profile
    }
    pub fn purpose(&self) -> Purpose {
        self.data.purpose
    }
    pub fn route_ids(&self) -> impl Iterator<Item = &str> {
        self.data.routes.iter().map(|r| r.id.as_str())
    }
    pub fn check_time(&self, health: &ClockHealth) -> Result<(), Error> {
        if health.uncertainty() > Duration::from_secs(self.data.limits.clock_uncertainty_seconds) {
            return Err(Error::TimeUntrusted);
        }
        if !health.fits_validity(self.data.not_before.0, self.data.expires_at.0) {
            return Err(Error::Expired);
        }
        Ok(())
    }
    pub(crate) fn approval_digest(&self) -> Result<PolicyDigest, Error> {
        self.data.approval_digest()
    }
}
impl Document {
    fn approval_digest(&self) -> Result<PolicyDigest, Error> {
        self.provenance
            .approval_sha256
            .0
            .parse()
            .map_err(Into::into)
    }
    fn validate(&self) -> Result<(), Error> {
        if self.schema != "teeport.policy.v1"
            || !["legacy-confidential-v1", "legacy-route-assumed-v1"]
                .contains(&self.profile.as_str())
            || self.epoch == 0
            || self.expires_at <= self.not_before
            || self.expires_at.0 - self.not_before.0 > Duration::from_secs(31 * 86400)
        {
            return Err(Error::Invalid);
        }
        let production = self.purpose == Purpose::Production;
        let digest = &self.provenance.approval_sha256.0;
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || (production && self.approval_digest().is_err())
        {
            return Err(Error::Invalid);
        }
        unique(&self.provenance.reviewers, true)?;
        self.limits.validate()?;
        if self.intel.tee != "tdx"
            || self.intel.tcb_statuses != ["UpToDate"]
            || self.intel.debug
            || self.gpu.required != (self.profile == "legacy-confidential-v1")
            || self.gpu.cc_modes != ["on"]
            || !self.gpu.secure_boot
            || self.gpu.debug
            || self.gpu.devtools
            || self.gpu.minimum_relationship_scope
                != if self.profile == "legacy-confidential-v1" {
                    "boot_bound"
                } else {
                    "unknown"
                }
        {
            return Err(Error::Invalid);
        }
        unique(
            &self
                .network_profiles
                .iter()
                .map(|x| &x.id)
                .collect::<Vec<_>>(),
            production,
        )?;
        unique(
            &self
                .verifier_profiles
                .iter()
                .map(|x| &x.id)
                .collect::<Vec<_>>(),
            production,
        )?;
        unique(
            &self.workloads.iter().map(|x| &x.id).collect::<Vec<_>>(),
            production,
        )?;
        unique(
            &self.routes.iter().map(|x| &x.id).collect::<Vec<_>>(),
            production,
        )?;
        for n in &self.network_profiles {
            n.validate()?;
        }
        for v in &self.verifier_profiles {
            let _ = &v.format_version;
            unique(&v.network_ids, false)?;
            let helper = v.kind != VerifierKind::IntelLocal;
            if helper != v.executable.is_some()
                || helper != v.ipc_version.is_some()
                || v.executable.as_ref().is_some_and(|p| !store_path(p))
                || (v.kind == VerifierKind::MeasuredBootHelper && !v.network_ids.is_empty())
            {
                return Err(Error::Invalid);
            }
            for id in &v.network_ids {
                let n = self
                    .network_profiles
                    .iter()
                    .find(|n| &n.id == id)
                    .ok_or(Error::Invalid)?;
                let role = match v.kind {
                    VerifierKind::IntelLocal => Role::Collateral,
                    VerifierKind::NvidiaHelper => Role::Nvidia,
                    VerifierKind::MeasuredBootHelper => return Err(Error::Invalid),
                };
                if n.role != role {
                    return Err(Error::Invalid);
                }
            }
        }
        for w in &self.workloads {
            if self.profile == "legacy-confidential-v1"
                && (w.key_custody_profile_sha256.is_none()
                    || w.serving_path_profile_sha256.is_none())
            {
                return Err(Error::Invalid);
            }
            let revision = w.source_revision.as_str();
            if !matches!(revision.len(), 40 | 64)
                || !revision
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                || revision.bytes().all(|b| b == b'0')
            {
                return Err(Error::Invalid);
            }
            unique(&w.container_image_sha256s, true)?;
        }
        for r in &self.routes {
            if let Some(limits) = &r.token_limits {
                if limits.context_tokens == 0
                    || limits.input_tokens == 0
                    || limits.output_tokens == 0
                    || limits.input_tokens > limits.context_tokens
                    || limits.output_tokens > limits.context_tokens
                    || limits.token_estimator.as_str() != "utf8-bytes-v1"
                {
                    return Err(Error::Invalid);
                }
            } else if self.profile == "legacy-route-assumed-v1" {
                return Err(Error::Invalid);
            }
            if !identifier(&r.model, 256)
                || r.protocol != "venice-legacy"
                || !["legacy-address-nonce-v1", "legacy-address-spki-nonce-v2"]
                    .contains(&r.binding.as_str())
                || r.credential_scope != "request-key"
                || !self
                    .network_profiles
                    .iter()
                    .any(|n| n.id == r.network_id && n.role == Role::Venice)
            {
                return Err(Error::Invalid);
            }
            unique(&r.workload_ids, true)?;
            for id in &r.workload_ids {
                if !self.workloads.iter().any(|w| &w.id == id) {
                    return Err(Error::Invalid);
                }
            }
            for (id, kind) in [
                (&r.intel_verifier_id, VerifierKind::IntelLocal),
                (
                    &r.measured_boot_verifier_id,
                    VerifierKind::MeasuredBootHelper,
                ),
            ] {
                if !self
                    .verifier_profiles
                    .iter()
                    .any(|v| &v.id == id && v.kind == kind)
                {
                    return Err(Error::Invalid);
                }
            }
            if let Some(gpu) = &r.gpu_verifier_id {
                if !self
                    .verifier_profiles
                    .iter()
                    .any(|v| &v.id == gpu && v.kind == VerifierKind::NvidiaHelper)
                {
                    return Err(Error::Invalid);
                }
            } else if self.profile == "legacy-confidential-v1" {
                return Err(Error::Invalid);
            }
            unique(&r.required_properties, true)?;
            unique(&r.permitted_unknown_properties, false)?;
            const REQUIRED: [&str; 6] = [
                "cpu",
                "key_nonce",
                "workload",
                "gpu_state",
                "cpu_gpu_relationship",
                "confidential_serving_path",
            ];
            const UNKNOWN: [&str; 4] = [
                "exact_weights",
                "per_request_gpu_execution",
                "post_observation_runtime_continuity",
                "legacy_authenticated_exchange",
            ];
            let assumed = self.profile == "legacy-route-assumed-v1";
            let required: &[&str] = if assumed { &REQUIRED[..3] } else { &REQUIRED };
            let unknown: &[&str] = if assumed {
                &ASSUMED_UNKNOWN_PROPERTIES
            } else {
                &UNKNOWN
            };
            if r.required_properties.len() != required.len()
                || r.required_properties
                    .iter()
                    .any(|p| !required.contains(&p.as_str()))
                || r.permitted_unknown_properties
                    .iter()
                    .any(|p| !unknown.contains(&p.as_str()))
                || (assumed
                    && ASSUMED_UNKNOWN_PROPERTIES.iter().any(|property| {
                        !r.permitted_unknown_properties.iter().any(|p| p == property)
                    }))
            {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
}

impl Network {
    fn validate(&self) -> Result<(), Error> {
        let host = self.origin.strip_prefix("https://").ok_or(Error::Invalid)?;
        let host = host.strip_suffix(":443").unwrap_or(host);
        // Canonical DNS hosts only. IP policy belongs to the connection layer.
        if host.len() > 253
            || !host.contains('.')
            || host.split('.').any(|label| {
                label.is_empty()
                    || label.len() > 63
                    || label.starts_with('-')
                    || label.ends_with('-')
                    || !label
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
            || self.paths.is_empty()
            || self.paths.len() > 256
        {
            return Err(Error::Invalid);
        }
        unique(
            &self.paths.iter().map(|p| &p.path).collect::<Vec<_>>(),
            true,
        )?;
        for p in &self.paths {
            p.validate()?;
        }
        Ok(())
    }
}
impl PathTemplate {
    fn validate(&self) -> Result<(), Error> {
        if !self.path.starts_with('/') || self.path.starts_with("//") || self.path.len() > 2048 {
            return Err(Error::Invalid);
        }
        unique(
            &self
                .substitutions
                .iter()
                .map(|s| &s.name)
                .collect::<Vec<_>>(),
            false,
        )?;
        let mut used = HashSet::new();
        for part in self.path[1..].split('/') {
            if let Some(name) = part.strip_prefix('{').and_then(|p| p.strip_suffix('}')) {
                let sub = self
                    .substitutions
                    .iter()
                    .find(|s| s.name.as_str() == name)
                    .ok_or(Error::Invalid)?;
                let max = match sub.kind {
                    SubstitutionKind::LowerHex => 128,
                    SubstitutionKind::Identifier => 256,
                    SubstitutionKind::Decimal => 20,
                };
                if sub.max_bytes == 0 || sub.max_bytes > max || !used.insert(name) {
                    return Err(Error::Invalid);
                }
            } else if part.is_empty()
                || part == "."
                || part == ".."
                || !part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
            {
                return Err(Error::Invalid);
            }
        }
        if used.len() != self.substitutions.len() {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod tests;
