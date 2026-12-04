use crate::cli::Failure;
use std::path::Path;
use teeport_attestation::{boot::ProvisionedImage, ImmutableArtifact};
use teeport_foundation::config::{ArtifactKind as K, Config, PublicArtifact};
use teeport_policy::{ArtifactKind as A, ArtifactReference, InstalledPolicy, Policy};
use teeport_schema::SchemaWorker;

pub(crate) fn read_config(path: &Path) -> Result<Config, Failure> {
    let bytes = InstalledPolicy::read_public(path, teeport_foundation::config::MAX_CONFIG_BYTES)
        .map_err(|_| Failure::Config)?;
    Config::parse(&bytes).map_err(|_| Failure::Config)
}
pub(crate) fn inventory(config: &Config) -> Vec<ArtifactReference> {
    config
        .runtime
        .as_ref()
        .map(|r| {
            r.artifacts
                .iter()
                .map(|a| ArtifactReference {
                    kind: match a.kind {
                        K::Approval => A::Approval,
                        K::TrustBundle => A::TrustBundle,
                        K::Verifier => A::Verifier,
                        K::ClaimMapping => A::ClaimMapping,
                        K::MeasurementProfile => A::MeasurementProfile,
                        K::KeyCustodyProfile => A::KeyCustodyProfile,
                        K::ServingPathProfile => A::ServingPathProfile,
                    },
                    sha256: a.sha256,
                    path: a.path.clone(),
                })
                .collect()
        })
        .unwrap_or_default()
}
pub(crate) fn public(a: &PublicArtifact, max: usize) -> Result<Vec<u8>, Failure> {
    if !a.path.starts_with("/nix/store") {
        return Err(Failure::Config);
    }
    let bytes = InstalledPolicy::read_public(&a.path, max).map_err(|_| Failure::Config)?;
    a.sha256
        .verify_artifact_bytes(&bytes, max)
        .map_err(|_| Failure::Config)?;
    Ok(bytes)
}
pub(crate) fn check(config: &Config) -> Result<Policy, Failure> {
    validate_runtime_memory(config)?;
    let bytes = InstalledPolicy::read_public(&config.policy_file, 1_048_576)
        .map_err(|_| Failure::Config)?;
    config
        .policy_sha256
        .verify_bytes(&bytes)
        .map_err(|_| Failure::Config)?;
    let policy = Policy::parse(&bytes).map_err(|_| Failure::Config)?;
    let verification = policy
        .verification_limits(&config.limits)
        .map_err(|_| Failure::Config)?;
    validate_routes(config, &policy)?;
    if let Some(runtime) = &config.runtime {
        if runtime.gpu_helpers.len() > 16
            || runtime.gpu_helpers.iter().enumerate().any(|(n, helper)| {
                runtime.gpu_helpers[..n].iter().any(|old| {
                    old.enrollment.sha256 == helper.enrollment.sha256
                        || old.worker_socket == helper.worker_socket
                })
            })
        {
            return Err(Failure::Config);
        }
        InstalledPolicy::validate_offline(&policy, &inventory(config))
            .map_err(|_| Failure::Config)?;
        public(&runtime.schema_launcher, 64 * 1024 * 1024)?;
        public(&runtime.schema_worker, 64 * 1024 * 1024)?;
        SchemaWorker::new(
            runtime.schema_launcher.path.clone(),
            runtime.schema_worker.path.clone(),
        )
        .map_err(|_| Failure::Config)?;
        let _ = images(config)?;
        if !config.routes.is_empty() {
            let _ = boot_broker(config)?;
            let collateral = runtime.intel_collateral.as_ref().ok_or(Failure::Config)?;
            let bytes = public(collateral, verification.limits().collateral_bytes as usize)?;
            teeport_attestation::OfflineCpuVerifier::from_acquired(bytes)
                .map_err(|_| Failure::Config)?;
            for route in &config.routes {
                let gpu = policy
                    .gpu_verifier_spec(route.policy_route.as_str())
                    .map_err(|_| Failure::Config)?;
                if gpu.adapter == teeport_policy::GpuAdapter::LocalNvat {
                    let helper = gpu_package(config, &gpu)?;
                    let manifest = gpu_manifest(config, &gpu)?;
                    let count = teeport_attestation::gpu::LocalGpuVerifier::check_package(
                        helper, &manifest,
                    )
                    .map_err(|_| Failure::Config)?;
                    if gpu
                        .declared_serving_gpu_count
                        .is_some_and(|required| count != required)
                    {
                        return Err(Failure::Config);
                    }
                }
                for digest in policy
                    .worker_manifest_digests(route.policy_route.as_str())
                    .map_err(|_| Failure::Config)?
                {
                    let reference = runtime
                        .artifacts
                        .iter()
                        .find(|a| a.kind == K::ClaimMapping && a.sha256 == digest)
                        .ok_or(Failure::Config)?;
                    let bytes = public(
                        &PublicArtifact {
                            path: reference.path.clone(),
                            sha256: digest,
                        },
                        1_048_576,
                    )?;
                    let manifest = teeport_policy::WorkerManifest::parse(&bytes)
                        .map_err(|_| Failure::Config)?;
                    let launcher = runtime
                        .admission_launcher
                        .as_ref()
                        .ok_or(Failure::Config)?
                        .sha256;
                    let worker = runtime
                        .admission_worker
                        .as_ref()
                        .ok_or(Failure::Config)?
                        .sha256;
                    let configuration = runtime
                        .admission_config
                        .as_ref()
                        .ok_or(Failure::Config)?
                        .sha256;
                    manifest
                        .check_static(launcher, worker, configuration, Some(collateral.sha256))
                        .map_err(|_| Failure::Config)?;
                }
            }
        }
    } else if !config.routes.is_empty() {
        return Err(Failure::Config);
    }
    Ok(policy)
}

pub(crate) fn validate_routes(config: &Config, policy: &Policy) -> Result<(), Failure> {
    config
        .validate_route_references(
            &policy.reviewed_route_limits(),
            &[teeport_foundation::tokens::TOKEN_ESTIMATOR
                .parse()
                .map_err(|_| Failure::Config)?],
        )
        .map_err(|_| Failure::Config)
}

fn required_memory(
    limits: &teeport_foundation::limits::Limits,
    headroom: u64,
    full_runtime: bool,
) -> Result<u64, Failure> {
    let base = limits
        .memory_reservation()
        .map_err(|_| Failure::RuntimeMemory)?
        .total_bytes;
    base.checked_add(headroom)
        .and_then(|n| n.checked_add(if full_runtime { 768 * 1024 * 1024 } else { 0 }))
        .ok_or(Failure::RuntimeMemory)
}
fn validate_runtime_memory(config: &Config) -> Result<(), Failure> {
    if required_memory(
        &config.limits,
        config.memory_headroom_bytes,
        config.runtime.is_some(),
    )? > config.memory_budget_bytes
    {
        return Err(Failure::RuntimeMemory);
    }
    Ok(())
}

pub(crate) fn schema(config: &Config) -> Result<SchemaWorker, Failure> {
    let r = config.runtime.as_ref().ok_or(Failure::Config)?;
    public(&r.schema_launcher, 64 * 1024 * 1024)?;
    public(&r.schema_worker, 64 * 1024 * 1024)?;
    SchemaWorker::new(r.schema_launcher.path.clone(), r.schema_worker.path.clone())
        .map_err(|_| Failure::Config)
}
pub(crate) fn images(config: &Config) -> Result<Vec<ProvisionedImage>, Failure> {
    let Some(r) = &config.runtime else {
        return Ok(Vec::new());
    };
    if r.images.len() > 16 {
        return Err(Failure::Config);
    }
    let mut total = 0usize;
    let mut images = Vec::new();
    for image in &r.images {
        let mut files = Vec::new();
        for file in &image.files {
            let bytes = public(&file.artifact, 64 * 1024 * 1024)?;
            total = total.checked_add(bytes.len()).ok_or(Failure::Config)?;
            if total > 100 * 1024 * 1024 {
                return Err(Failure::Config);
            }
            // ImmutableArtifact retains the checked store file for read-only
            // official measurement verification; evidence never selects paths.
            let artifact = ImmutableArtifact::load_image(
                &file.artifact.path,
                *file.artifact.sha256.as_bytes(),
            )
            .map_err(|_| Failure::Config)?;
            files.push((file.name.clone(), artifact));
        }
        images.push(
            ProvisionedImage::new(*image.os_image_sha256.as_bytes(), files)
                .map_err(|_| Failure::Config)?,
        );
    }
    Ok(images)
}
pub(crate) fn boot_broker(
    config: &Config,
) -> Result<teeport_attestation::broker::BootBroker, Failure> {
    let r = config.runtime.as_ref().ok_or(Failure::Config)?;
    teeport_attestation::broker::BootBroker::new(
        r.admission_launcher.as_ref().ok_or(Failure::Config)?,
        r.admission_worker.as_ref().ok_or(Failure::Config)?,
        r.admission_config.as_ref().ok_or(Failure::Config)?,
    )
    .map_err(|_| Failure::Config)
}

pub(crate) fn gpu_package<'a>(
    config: &'a Config,
    spec: &teeport_policy::GpuVerifierSpec,
) -> Result<&'a teeport_foundation::config::GpuHelper, Failure> {
    let helpers = &config.runtime.as_ref().ok_or(Failure::Config)?.gpu_helpers;
    let mut matching = helpers
        .iter()
        .filter(|h| h.enrollment.sha256 == spec.trust_sha256);
    let helper = matching.next().ok_or(Failure::Config)?;
    if matching.next().is_some() || helper.worker.sha256 != spec.artifact_sha256 {
        return Err(Failure::Config);
    }
    Ok(helper)
}
pub(crate) fn gpu_manifest(
    config: &Config,
    spec: &teeport_policy::GpuVerifierSpec,
) -> Result<Vec<u8>, Failure> {
    let runtime = config.runtime.as_ref().ok_or(Failure::Config)?;
    let reference = runtime
        .artifacts
        .iter()
        .find(|a| a.kind == K::ClaimMapping && a.sha256 == spec.mapping_sha256)
        .ok_or(Failure::Config)?;
    public(
        &PublicArtifact {
            path: reference.path.clone(),
            sha256: reference.sha256,
        },
        1_048_576,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn runtime_memory_accounts_shared_one_gib_helper_without_weakening_schema_defaults() {
        let limits = teeport_foundation::limits::Limits::default();
        let headroom = 536_870_912;
        let base = required_memory(&limits, headroom, false).unwrap();
        let full = required_memory(&limits, headroom, true).unwrap();
        assert_eq!(full - base, 768 * 1024 * 1024);
        assert!(base <= 2_147_483_648);
        assert!(full > 2_147_483_648 && full <= 3_221_225_472);
        assert!(required_memory(&limits, u64::MAX, true).is_err());
        for (budget, valid) in [(full - 1, false), (full, true), (3_221_225_472, true)] {
            let source=format!("schema_version=1\npolicy_file=\"/etc/fixture-policy.json\"\npolicy_sha256=\"{}\"\nmemory_budget_bytes={budget}\n[runtime]\nschema_version=1\nartifacts=[]\nschema_launcher={{path=\"/nix/store/00000000000000000000000000000000-fixture/bin/launcher\",sha256=\"{}\"}}\nschema_worker={{path=\"/nix/store/00000000000000000000000000000000-fixture/bin/worker\",sha256=\"{}\"}}\n",
                "1".repeat(64),"2".repeat(64),"3".repeat(64));
            let config = Config::parse(source.as_bytes()).unwrap();
            assert_eq!(validate_runtime_memory(&config).is_ok(), valid);
        }
        let mut reduced = limits;
        reduced.concurrent_requests = 1;
        reduced.queue_requests = 0;
        assert!(required_memory(&reduced, headroom, true).unwrap() < full);
    }
}
