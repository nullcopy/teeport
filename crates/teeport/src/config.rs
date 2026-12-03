use crate::cli::Failure;
use std::path::{Path, PathBuf};
use teeport_attestation::{
    boot::{OfflineBootVerifier, ProvisionedImage},
    ImmutableArtifact,
};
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
    a.sha256.verify_bytes(&bytes).map_err(|_| Failure::Config)?;
    Ok(bytes)
}
pub(crate) fn check(config: &Config) -> Result<Policy, Failure> {
    let bytes = InstalledPolicy::read_public(&config.policy_file, 1_048_576)
        .map_err(|_| Failure::Config)?;
    config
        .policy_sha256
        .verify_bytes(&bytes)
        .map_err(|_| Failure::Config)?;
    let policy = Policy::parse(&bytes).map_err(|_| Failure::Config)?;
    for route in &config.routes {
        if route.token_estimator.as_str() != "utf8-bytes-v1"
            || !policy
                .route_ids()
                .any(|id| id == route.policy_route.as_str())
        {
            return Err(Failure::Config);
        }
    }
    if let Some(runtime) = &config.runtime {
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
    } else if !config.routes.is_empty() {
        return Err(Failure::Config);
    }
    Ok(policy)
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
pub(crate) fn boot(config: &Config) -> Result<OfflineBootVerifier, Failure> {
    // PrivateTmp places this public-image-only scratch outside persistent state.
    let scratch = PathBuf::from("/tmp/teeport-image-verification");
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    match std::fs::create_dir(&scratch) {
        Ok(()) => std::fs::set_permissions(&scratch, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| Failure::Config)?,
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(_) => return Err(Failure::Config),
    }
    let meta = std::fs::symlink_metadata(&scratch).map_err(|_| Failure::Config)?;
    if !meta.is_dir() || meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o700 {
        return Err(Failure::Config);
    }
    OfflineBootVerifier::new(images(config)?, scratch).map_err(|_| Failure::Config)
}
