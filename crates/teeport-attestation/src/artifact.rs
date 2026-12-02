use crate::{Error, MAX_OBJECT};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read, os::unix::fs::MetadataExt, path::Path};

/// Exact bytes loaded from an administrator-selected immutable store file.
///
/// Paths and expected digests belong to trusted launcher configuration, never
/// evidence or IPC requests. Loading snapshots the checked bytes in memory.
pub struct ImmutableArtifact {
    pub(crate) bytes: Vec<u8>,
    pub(crate) store_path: Option<std::path::PathBuf>,
}

impl ImmutableArtifact {
    pub fn load(path: &Path, expected_sha256: [u8; 32]) -> Result<Self, Error> {
        Self::load_bounded(path, expected_sha256, MAX_OBJECT)
    }

    /// Image material has the upstream 100 MiB image bound, not the smaller
    /// evidence/collateral-object bound. The image inventory also bounds its sum.
    #[cfg(feature = "measured-boot")]
    pub fn load_image(path: &Path, expected_sha256: [u8; 32]) -> Result<Self, Error> {
        Self::load_bounded(path, expected_sha256, 100 * 1024 * 1024)
    }

    pub(crate) fn load_bounded(
        path: &Path,
        expected_sha256: [u8; 32],
        limit: usize,
    ) -> Result<Self, Error> {
        let canonical = path.canonicalize().map_err(|_| Error::ArtifactMissing)?;
        let metadata = canonical.metadata().map_err(|_| Error::ArtifactInvalid)?;
        if !canonical.starts_with("/nix/store")
            || canonical == Path::new("/nix/store")
            || !metadata.is_file()
            || metadata.uid() != 0
            || !metadata.permissions().readonly()
        {
            return Err(Error::ArtifactInvalid);
        }
        let mut bytes = Vec::new();
        File::open(&canonical)
            .map_err(|_| Error::ArtifactMissing)?
            .take((limit + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| Error::ArtifactInvalid)?;
        let mut artifact = Self::checked_bounded(bytes, expected_sha256, limit)?;
        artifact.store_path = Some(canonical);
        Ok(artifact)
    }

    #[cfg(test)]
    pub(crate) fn checked(bytes: Vec<u8>, expected: [u8; 32]) -> Result<Self, Error> {
        Self::checked_bounded(bytes, expected, MAX_OBJECT)
    }

    fn checked_bounded(bytes: Vec<u8>, expected: [u8; 32], limit: usize) -> Result<Self, Error> {
        if bytes.len() > limit {
            return Err(Error::ResourceLimit);
        }
        if Sha256::digest(&bytes)[..] != expected {
            return Err(Error::ArtifactInvalid);
        }
        Ok(Self {
            bytes,
            store_path: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_digest_and_bounds_are_mandatory() {
        let bytes = b"immutable".to_vec();
        let digest = Sha256::digest(&bytes).into();
        assert!(ImmutableArtifact::checked(bytes.clone(), digest).is_ok());
        assert!(matches!(
            ImmutableArtifact::checked(bytes, [0; 32]),
            Err(Error::ArtifactInvalid)
        ));
        assert!(matches!(
            ImmutableArtifact::checked(vec![0; MAX_OBJECT + 1], [0; 32]),
            Err(Error::ResourceLimit)
        ));
    }

    #[test]
    fn absent_and_non_store_files_fail_closed() {
        assert!(ImmutableArtifact::load(Path::new("/no-such-artifact"), [0; 32]).is_err());
        assert!(ImmutableArtifact::load(Path::new("/etc/passwd"), [0; 32]).is_err());
    }
}
