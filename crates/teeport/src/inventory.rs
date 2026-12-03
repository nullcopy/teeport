use serde::Deserialize;
use std::{path::PathBuf, sync::Arc};
use teeport_attestation::broker::{BootBroker, WorkerPins};
use teeport_foundation::config::Config;
use teeport_policy::{read_public, ArtifactReference, InstalledPolicy, Policy, PolicyDigest};
use teeport_schema::SchemaWorker;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedFile {
    pub path: PathBuf,
    pub sha256: PolicyDigest,
}
impl PinnedFile {
    pub fn bytes(&self, maximum: usize) -> Result<Vec<u8>, &'static str> {
        let bytes = read_public(&self.path, maximum).map_err(|_| "artifact_untrusted")?;
        self.sha256
            .verify_bytes(&bytes)
            .map_err(|_| "artifact_digest_mismatch")?;
        Ok(bytes)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImageFile {
    name: String,
    artifact: PinnedFile,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Image {
    os_image_sha256: PolicyDigest,
    files: Vec<ImageFile>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AttestationHelper {
    launcher: PinnedFile,
    worker: PinnedFile,
    launcher_config: PinnedFile,
    configuration: PinnedFile,
}

/// Credential-free, exact-byte pinned runtime closure. No discovery or inference
/// input can select these files, helpers, approval references or trust anchors.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inventory {
    schema: String,
    schema_launcher: PinnedFile,
    schema_worker: PinnedFile,
    cpu_collateral: PinnedFile,
    attestation_helper: AttestationHelper,
    images: Vec<Image>,
    pub artifacts: Vec<ArtifactReference>,
}

pub struct Verifiers {
    pub schema: SchemaWorker,
    pub boot: BootBroker,
}

impl Inventory {
    pub fn load(config: &Config) -> Result<Self, &'static str> {
        let reference = config.runtime.as_ref().ok_or("runtime_inventory_missing")?;
        let bytes =
            read_public(&reference.file, 1024 * 1024).map_err(|_| "runtime_inventory_untrusted")?;
        reference
            .sha256
            .verify_bytes(&bytes)
            .map_err(|_| "runtime_inventory_digest_mismatch")?;
        let inventory: Self =
            serde_json::from_slice(&bytes).map_err(|_| "runtime_inventory_invalid")?;
        if inventory.schema != "teeport.runtime.v1"
            || inventory.images.len() > 16
            || inventory.artifacts.len() > 256
        {
            return Err("runtime_inventory_invalid");
        }
        Ok(inventory)
    }

    pub fn check(&self, config: &Config) -> Result<Policy, &'static str> {
        config.validate().map_err(|_| "config_invalid")?;
        // One shared slot prevents simultaneous attestation and schema helpers.
        // Replace the foundation's 256 MiB schema slot with the 1 GiB boot slot.
        let headroom = config
            .memory_headroom_bytes
            .checked_add(768 * 1024 * 1024)
            .ok_or("runtime_memory_budget")?;
        config
            .limits
            .validate_memory(config.memory_budget_bytes, headroom)
            .map_err(|_| "runtime_memory_budget")?;
        self.schema_launcher.bytes(64 * 1024 * 1024)?;
        self.schema_worker.bytes(64 * 1024 * 1024)?;
        self.cpu_collateral.bytes(8 * 1024 * 1024)?;
        self.attestation_helper.launcher.bytes(64 * 1024 * 1024)?;
        self.attestation_helper.worker.bytes(64 * 1024 * 1024)?;
        self.attestation_helper.launcher_config.bytes(1024 * 1024)?;
        self.attestation_helper.configuration.bytes(1024 * 1024)?;
        let mut total = 0usize;
        for image in &self.images {
            let _expected_image = image.os_image_sha256;
            if image.files.len() > 64 {
                return Err("runtime_inventory_invalid");
            }
            let mut names = std::collections::HashSet::new();
            for file in &image.files {
                if file.name.is_empty()
                    || file.name.len() > 128
                    || file.name == "."
                    || file.name == ".."
                    || !file
                        .name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
                    || !names.insert(&file.name)
                {
                    return Err("runtime_inventory_invalid");
                }
                let bytes = file.artifact.bytes(100 * 1024 * 1024)?;
                total = total.checked_add(bytes.len()).ok_or("resource_limit")?;
                if total > 100 * 1024 * 1024 {
                    return Err("resource_limit");
                }
            }
        }
        let policy = InstalledPolicy::check_files(
            &config.policy_file,
            config.policy_sha256,
            &self.artifacts,
        )
        .map_err(|_| "policy_invalid")?;
        if !config.routes.is_empty() && policy.profile() != "legacy-route-assumed-v1" {
            return Err("profile_unsupported");
        }
        let estimator = "utf8-bytes-v1"
            .parse()
            .map_err(|_| "config_route_invalid")?;
        config
            .validate_route_references(&policy.reviewed_route_limits(), &[estimator])
            .map_err(|_| "config_route_invalid")?;
        for route in &config.routes {
            if !policy
                .route_ids()
                .any(|id| id == route.policy_route.as_str())
                || route.token_estimator.as_str() != "utf8-bytes-v1"
            {
                return Err("config_route_invalid");
            }
        }
        let verifiers = self.verifiers()?;
        for route in &config.routes {
            for (mapping, worker) in policy
                .worker_mappings(route.policy_route.as_str())
                .map_err(|_| "worker_manifest_invalid")?
            {
                if *worker.as_bytes() != verifiers.boot.identity().worker {
                    return Err("worker_manifest_invalid");
                }
                let reference = self
                    .artifacts
                    .iter()
                    .find(|reference| {
                        reference.kind == teeport_policy::ArtifactKind::ClaimMapping
                            && reference.sha256 == mapping
                    })
                    .ok_or("worker_manifest_missing")?;
                let bytes = read_public(&reference.path, 1024 * 1024)
                    .map_err(|_| "worker_manifest_invalid")?;
                mapping
                    .verify_bytes(&bytes)
                    .map_err(|_| "worker_manifest_invalid")?;
                teeport_policy::check_worker_manifest(&bytes, verifiers.boot.identity())
                    .map_err(|_| "worker_manifest_invalid")?;
            }
        }
        Ok(policy)
    }

    pub fn verifiers(&self) -> Result<Arc<Verifiers>, &'static str> {
        let schema = SchemaWorker::new(
            self.schema_launcher.path.clone(),
            self.schema_worker.path.clone(),
        )
        .map_err(|_| "schema_worker_invalid")?;
        let helper = &self.attestation_helper;
        let boot = BootBroker::new(
            helper.launcher.path.clone(),
            helper.worker.path.clone(),
            helper.launcher_config.path.clone(),
            WorkerPins {
                launcher: *helper.launcher.sha256.as_bytes(),
                worker: *helper.worker.sha256.as_bytes(),
                launcher_config: *helper.launcher_config.sha256.as_bytes(),
                configuration: *helper.configuration.sha256.as_bytes(),
                collateral: *self.cpu_collateral.sha256.as_bytes(),
            },
        )
        .map_err(|_| "attestation_worker_invalid")?;
        Ok(Arc::new(Verifiers { schema, boot }))
    }

    pub fn trust_bundle(&self, pin: PolicyDigest) -> Result<Vec<u8>, &'static str> {
        let reference = self
            .artifacts
            .iter()
            .find(|reference| {
                reference.kind == teeport_policy::ArtifactKind::TrustBundle
                    && reference.sha256 == pin
            })
            .ok_or("trust_bundle_missing")?;
        let bytes =
            read_public(&reference.path, 1024 * 1024).map_err(|_| "trust_bundle_invalid")?;
        pin.verify_bytes(&bytes)
            .map_err(|_| "trust_bundle_invalid")?;
        teeport_acquisition::tls_roots(&bytes).map_err(|_| "trust_bundle_invalid")?;
        Ok(bytes)
    }
}
