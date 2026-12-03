use crate::{profiles, schema::store_path, Error, Policy, PolicyDigest, ProfileKind, Purpose};
use sha2::{Digest, Sha256};
use std::{
    collections::HashSet,
    ffi::CString,
    fs::File,
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::{Component, Path, PathBuf},
};
use teeport_foundation::{
    clock::{sample_clock, ClockSample},
    policy::PolicyFloorRecord,
};

const MAX_LOCAL_ARTIFACT_BYTES: usize = 64 * 1024 * 1024;
const MAX_INVENTORY_BYTES: usize = 256 * 1024 * 1024;
type ProfileSnapshots = Vec<(ProfileKind, PolicyDigest, Vec<u8>)>;
type ClaimMappings = Vec<(PolicyDigest, Vec<u8>)>;

#[derive(Clone, Copy, Eq, Hash, PartialEq, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ArtifactKind {
    Approval,
    TrustBundle,
    Verifier,
    ClaimMapping,
    MeasurementProfile,
    KeyCustodyProfile,
    ServingPathProfile,
}

/// Administrator-selected files in the immutable closure. Evidence cannot
/// provide this inventory. Every reference is checked against exact file bytes.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactReference {
    pub kind: ArtifactKind,
    pub sha256: PolicyDigest,
    pub path: PathBuf,
}

/// An administrator-owned, exact-byte policy snapshot, not admission.
/// The current floor and clock must be checked again at each boundary.
pub struct InstalledPolicy {
    policy: Policy,
    digest: PolicyDigest,
    floor_path: PathBuf,
    clock: ClockSample,
    // Exact checked profile bytes are retained, never reopened by an evidence
    // supplied path or replaced by an unpinned profile at appraisal time.
    profiles: ProfileSnapshots,
    claim_mappings: ClaimMappings,
}

impl InstalledPolicy {
    /// Offline authenticated distribution validation; it cannot construct an
    /// installed policy or a route and does not require healthy running clocks.
    pub fn check_files(
        policy_path: &Path,
        expected: PolicyDigest,
        artifacts: &[ArtifactReference],
    ) -> Result<Policy, Error> {
        let bytes = read_trusted(
            policy_path,
            false,
            teeport_foundation::policy::MAX_POLICY_BYTES,
        )?;
        let policy = production_snapshot(&bytes, expected)?;
        validate_inventory(&policy, artifacts, |reference| {
            if !reference.path.to_str().is_some_and(store_path) {
                return Err(Error::FileUntrusted);
            }
            read_trusted(&reference.path, false, MAX_LOCAL_ARTIFACT_BYTES)
        })?;
        Ok(policy)
    }
    /// Loads files without DNS, credentials, verification or inference. No
    /// in-memory floor record or config boolean can satisfy ownership checks.
    pub fn load(
        policy_path: &Path,
        expected: PolicyDigest,
        floor_path: &Path,
        artifacts: &[ArtifactReference],
    ) -> Result<Self, Error> {
        let bytes = read_trusted(
            policy_path,
            false,
            teeport_foundation::policy::MAX_POLICY_BYTES,
        )?;
        let policy = production_snapshot(&bytes, expected)?;
        check_floor(floor_path, &policy, expected)?;
        let (profiles, claim_mappings) = validate_inventory(&policy, artifacts, |r| {
            if !r.path.to_str().is_some_and(store_path) {
                return Err(Error::FileUntrusted);
            }
            let bytes = read_trusted(&r.path, false, MAX_LOCAL_ARTIFACT_BYTES)?;
            Ok(bytes)
        })?;
        let clock = sample_clock().map_err(|_| Error::TimeUntrusted)?;
        policy.check_time(&clock.assess(None).map_err(|_| Error::TimeUntrusted)?)?;
        Ok(Self {
            policy,
            digest: expected,
            floor_path: floor_path.to_owned(),
            clock,
            profiles,
            claim_mappings,
        })
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn digest(&self) -> PolicyDigest {
        self.digest
    }
    pub(crate) fn claim_mapping(&self, digest: PolicyDigest) -> Result<&[u8], Error> {
        self.claim_mappings
            .iter()
            .find(|(pin, _)| *pin == digest)
            .map(|(_, bytes)| bytes.as_slice())
            .ok_or(Error::Invalid)
    }

    pub(crate) fn measurement_profile(
        &self,
        digest: PolicyDigest,
    ) -> Result<profiles::Measurement, Error> {
        let (_, _, bytes) = self
            .profiles
            .iter()
            .find(|(kind, hash, _)| *kind == ProfileKind::Measurement && *hash == digest)
            .ok_or(Error::Invalid)?;
        digest.verify_bytes(bytes)?;
        profiles::measurement(bytes)
    }

    /// Missing, unreadable or changed floor state and clock continuity failures
    /// deny. The daemon never initializes or repairs deployment state.
    pub fn recheck(&mut self) -> Result<(), Error> {
        self.sample_boundary().map(|_| ())
    }

    pub(crate) fn sample_boundary(&mut self) -> Result<(ClockSample, PolicyFloorRecord), Error> {
        let floor = check_floor(&self.floor_path, &self.policy, self.digest)?;
        let sample = sample_clock().map_err(|_| Error::TimeUntrusted)?;
        let health = sample
            .assess(Some(&self.clock))
            .map_err(|_| Error::TimeUntrusted)?;
        self.policy.check_time(&health)?;
        self.clock = sample;
        Ok((sample, floor))
    }
}

/// Bounded descriptor-relative reading of administrator-controlled public data.
/// This grants no evidence trust or inference authority.
pub fn read_public(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
    read_trusted(path, false, limit)
}

pub(crate) fn production_snapshot(bytes: &[u8], expected: PolicyDigest) -> Result<Policy, Error> {
    expected.verify_bytes(bytes)?;
    let policy = Policy::parse(bytes)?;
    if policy.purpose() != Purpose::Production {
        return Err(Error::Invalid);
    }
    Ok(policy)
}

fn check_floor(
    path: &Path,
    policy: &Policy,
    digest: PolicyDigest,
) -> Result<PolicyFloorRecord, Error> {
    // The persistent deployment record cannot live inside a rollbackable store
    // generation or a volatile runtime/temporary directory.
    if !path.starts_with("/var/lib") || path == Path::new("/var/lib") {
        return Err(Error::FileUntrusted);
    }
    let bytes = read_trusted(path, true, 4096)?;
    let floor: PolicyFloorRecord = crate::decode(&bytes)?;
    floor.check_matches(policy.epoch(), digest)?;
    Ok(floor)
}

fn validate_inventory(
    policy: &Policy,
    artifacts: &[ArtifactReference],
    mut load: impl FnMut(&ArtifactReference) -> Result<Vec<u8>, Error>,
) -> Result<(ProfileSnapshots, ClaimMappings), Error> {
    if artifacts.is_empty() || artifacts.len() > 256 {
        return Err(Error::ResourceLimit);
    }
    let mut seen = HashSet::new();
    let mut snapshots = Vec::new();
    let mut claim_mappings = Vec::new();
    let mut references = Vec::new();
    let mut total = 0_usize;
    for r in artifacts {
        if !seen.insert((r.kind, r.sha256)) {
            return Err(Error::Invalid);
        }
        let bytes = load(r)?;
        // Check even injected private test readers against the actual bytes.
        total = total.checked_add(bytes.len()).ok_or(Error::ResourceLimit)?;
        if bytes.len() > MAX_LOCAL_ARTIFACT_BYTES || total > MAX_INVENTORY_BYTES {
            return Err(Error::ResourceLimit);
        }
        if Sha256::digest(&bytes).as_slice() != r.sha256.as_bytes() {
            return Err(Error::DigestMismatch);
        }
        let kind = match r.kind {
            ArtifactKind::MeasurementProfile => Some(ProfileKind::Measurement),
            ArtifactKind::KeyCustodyProfile => Some(ProfileKind::KeyCustody),
            ArtifactKind::ServingPathProfile => Some(ProfileKind::ServingPath),
            _ => None,
        };
        if let Some(kind) = kind {
            profiles::checked(kind, &bytes, Some(policy))?;
            references.extend(profiles::references(kind, &bytes)?);
            snapshots.push((kind, r.sha256, bytes));
        } else if r.kind == ArtifactKind::ClaimMapping {
            claim_mappings.push((r.sha256, bytes));
        }
    }
    let need = |kind, digest| {
        if seen.contains(&(kind, digest)) {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    };
    for (kind, digest) in references {
        need(kind, digest)?;
    }
    need(ArtifactKind::Approval, policy.approval_digest()?)?;
    for n in &policy.data.network_profiles {
        need(ArtifactKind::TrustBundle, n.trust_bundle_sha256)?;
    }
    for v in &policy.data.verifier_profiles {
        need(ArtifactKind::Verifier, v.artifact_sha256)?;
        need(ArtifactKind::TrustBundle, v.trust_bundle_sha256)?;
        need(ArtifactKind::ClaimMapping, v.claim_mapping_sha256)?;
        // Helper executables must be the very artifact whose bytes were hashed,
        // not merely a second mutable path in an approval record.
        if let Some(executable) = &v.executable {
            if !artifacts.iter().any(|a| {
                a.kind == ArtifactKind::Verifier
                    && a.sha256 == v.artifact_sha256
                    && a.path == Path::new(executable)
            }) {
                return Err(Error::Invalid);
            }
        }
    }
    for w in &policy.data.workloads {
        need(ArtifactKind::Approval, w.approval_sha256)?;
        need(
            ArtifactKind::MeasurementProfile,
            w.measurement_profile_sha256,
        )?;
        if let Some(digest) = w.key_custody_profile_sha256 {
            need(ArtifactKind::KeyCustodyProfile, digest)?;
        }
        if let Some(digest) = w.serving_path_profile_sha256 {
            need(ArtifactKind::ServingPathProfile, digest)?;
        }
        // OS/compose/container hashes are remote reference measurements, not
        // local files whose presence could establish workload authenticity.
        let _ = (
            w.os_image_sha256,
            w.compose_sha256,
            &w.container_image_sha256s,
        );
    }
    Ok((snapshots, claim_mappings))
}

pub(crate) fn trusted_metadata(
    meta: &std::fs::Metadata,
    directory: bool,
    writable_root: bool,
) -> Result<(), Error> {
    if meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || (directory && !meta.is_dir())
        || (!directory && !meta.is_file())
        || (!writable_root && meta.mode() & 0o222 != 0)
    {
        return Err(Error::FileUntrusted);
    }
    Ok(())
}

/// Walks descriptors without following symlinks. Metadata belongs to the opened
/// descriptor, eliminating path-check/open substitution races.
pub(crate) fn read_trusted(
    path: &Path,
    writable_root: bool,
    limit: usize,
) -> Result<Vec<u8>, Error> {
    read_bounded(open_trusted(path, false, writable_root)?, limit)
}

pub(crate) fn read_bounded(file: File, limit: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    file.take((limit + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::FileUntrusted)?;
    if bytes.len() > limit {
        return Err(Error::ResourceLimit);
    }
    Ok(bytes)
}

pub(crate) fn open_trusted(
    path: &Path,
    directory: bool,
    writable_root: bool,
) -> Result<File, Error> {
    if !path.is_absolute() {
        return Err(Error::FileUntrusted);
    }
    let parts = path.components().collect::<Vec<_>>();
    if parts.len() < 2
        || parts
            .iter()
            .skip(1)
            .any(|p| !matches!(p, Component::Normal(_)))
    {
        return Err(Error::FileUntrusted);
    }
    let store_prefix = parts.get(1) == Some(&Component::Normal(std::ffi::OsStr::new("nix")))
        && parts.get(2) == Some(&Component::Normal(std::ffi::OsStr::new("store")));
    let mut dir = File::open("/").map_err(|_| Error::FileUntrusted)?;
    trusted_metadata(
        &dir.metadata().map_err(|_| Error::FileUntrusted)?,
        true,
        true,
    )?;
    for (index, part) in parts.iter().enumerate().skip(1) {
        let Component::Normal(name) = part else {
            return Err(Error::FileUntrusted);
        };
        use std::os::unix::ffi::OsStrExt;
        let name = CString::new(name.as_bytes()).map_err(|_| Error::FileUntrusted)?;
        let last = index + 1 == parts.len();
        let flags = libc::O_RDONLY
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if !last || directory {
                libc::O_DIRECTORY
            } else {
                0
            };
        // SAFETY: name is NUL terminated and dir remains open through openat.
        let raw = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if raw < 0 {
            return Err(Error::FileUntrusted);
        }
        // SAFETY: openat returned a new descriptor owned solely by this scope.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };
        let file = File::from(fd);
        let metadata = file.metadata().map_err(|_| Error::FileUntrusted)?;
        let is_directory = !last || directory;
        // The ordinary Nix store parent permits group creation. Root ownership
        // plus sticky mode protects existing root-owned immediate entries from
        // group replacement. This exception applies only to /nix/store itself,
        // never another sticky directory or a floor ancestor. Every store entry
        // and descendant is root-owned, immutable and opened with NOFOLLOW.
        if store_prefix && index == 2 && is_directory && metadata.mode() & 0o7777 == 0o1775 {
            if metadata.uid() != 0 || !metadata.is_dir() {
                return Err(Error::FileUntrusted);
            }
        } else {
            let allow_root_write = if store_prefix && index >= 3 {
                false
            } else if is_directory {
                true
            } else {
                writable_root
            };
            trusted_metadata(&metadata, is_directory, allow_root_write)?;
        }
        if last {
            return Ok(file);
        }
        dir = file;
    }
    Err(Error::FileUntrusted)
}

#[cfg(test)]
#[path = "files/privileged_tests.rs"]
mod privileged_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn root_path_checks_do_not_trust_config() {
        for p in [
            "/tmp/a-policy",
            "/proc/self/status",
            "/etc/../etc/passwd",
            "relative",
            "/dev/null",
            "/no-such-policy",
            "/var/lib/../tmp/floor",
        ] {
            assert!(read_trusted(Path::new(p), false, 4096).is_err(), "{p}");
        }
    }
    #[test]
    fn inventory_cannot_be_empty_or_supply_changed_profile_bytes() {
        let p = crate::schema::tests::production();
        assert!(validate_inventory(&p, &[], |_| unreachable!()).is_err());
        let refs = [ArtifactReference {
            kind: ArtifactKind::MeasurementProfile,
            sha256: PolicyDigest::hash(b"expected").unwrap(),
            path: "/nix/store/00000000000000000000000000000000-fixture/profile".into(),
        }];
        assert!(matches!(
            validate_inventory(&p, &refs, |_| Ok(b"changed".to_vec())),
            Err(Error::DigestMismatch)
        ));
    }
    #[test]
    fn production_snapshot_requires_exact_bytes_digest_and_purpose() {
        let bytes = serde_json::to_vec(&crate::schema::tests::production_value()).unwrap();
        let digest = PolicyDigest::hash(&bytes).unwrap();
        assert!(production_snapshot(&bytes, digest).is_ok());
        let mut changed = bytes.clone();
        changed.push(b'\n');
        assert!(matches!(
            production_snapshot(&changed, digest),
            Err(Error::DigestMismatch)
        ));
        let fixture = serde_json::to_vec(&crate::schema::tests::fixture()).unwrap();
        assert!(matches!(
            production_snapshot(&fixture, PolicyDigest::hash(&fixture).unwrap()),
            Err(Error::Invalid)
        ));
    }
    #[test]
    fn floor_domain_exact_matches_and_closed_records() {
        use serde_json::json;
        let digest = PolicyDigest::hash(b"policy").unwrap();
        let p = crate::schema::tests::production();
        for (epoch, expected) in [(1, Ok(())), (2, Err(Error::Rollback))] {
            let f: PolicyFloorRecord = crate::decode(
                &serde_json::to_vec(&json!({
                    "schema_version":1,"epoch":epoch,"policy_sha256":digest.to_string()
                }))
                .unwrap(),
            )
            .unwrap();
            assert_eq!(
                f.check_matches(p.epoch(), digest).map_err(Error::from),
                expected
            );
        }
        let f = PolicyFloorRecord::new(1, PolicyDigest::hash(b"replacement").unwrap()).unwrap();
        assert_eq!(
            f.check_matches(1, digest).map_err(Error::from),
            Err(Error::FloorMismatch)
        );
        for bytes in [
            br#"{"schema_version":1,"epoch":1,"epoch":2,"policy_sha256":"x"}"#.as_slice(),
            br#"{"schema_version":1,"epoch":1,"unknown":1,"policy_sha256":"x"}"#,
            br#"{}"#,
            b"",
        ] {
            assert!(crate::decode::<PolicyFloorRecord>(bytes).is_err());
        }
        for path in [
            "/nix/store/floor.json",
            "/tmp/floor.json",
            "/run/floor.json",
            "/var/lib/teeport-policy/absent-floor-test.json",
        ] {
            assert!(check_floor(Path::new(path), &p, digest).is_err());
        }
    }
    #[test]
    fn actual_hash_linked_profile_inventory_and_reference_failures() {
        let common = b"synthetic reviewed artifact".to_vec();
        let common_digest = PolicyDigest::hash(&common).unwrap();
        let from = format!("\"{}\"", "1".repeat(64));
        let to = format!("\"{common_digest}\"");
        let mut p = serde_json::to_string(&crate::schema::tests::production_value()).unwrap();
        p = p.replace(&from, &to);
        let mut value: serde_json::Value = serde_json::from_str(&p).unwrap();
        let mut data = Vec::new();
        for kind in [
            ArtifactKind::Approval,
            ArtifactKind::TrustBundle,
            ArtifactKind::Verifier,
            ArtifactKind::ClaimMapping,
        ] {
            data.push((kind, common_digest, common.clone()));
        }
        for (kind, profile_kind, field) in [
            (
                ArtifactKind::MeasurementProfile,
                ProfileKind::Measurement,
                "measurement_profile_sha256",
            ),
            (
                ArtifactKind::KeyCustodyProfile,
                ProfileKind::KeyCustody,
                "key_custody_profile_sha256",
            ),
            (
                ArtifactKind::ServingPathProfile,
                ProfileKind::ServingPath,
                "serving_path_profile_sha256",
            ),
        ] {
            let bytes = String::from_utf8(profiles::tests::bytes(profile_kind))
                .unwrap()
                .replace(&from, &to)
                .into_bytes();
            let digest = PolicyDigest::hash(&bytes).unwrap();
            value["workloads"][0][field] = serde_json::json!(digest.to_string());
            data.push((kind, digest, bytes));
        }
        let policy = Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        let mut refs = data
            .iter()
            .map(|(kind, sha256, _)| ArtifactReference {
                kind: *kind,
                sha256: *sha256,
                path: "/nix/store/00000000000000000000000000000000-helper/bin/helper".into(),
            })
            .collect::<Vec<_>>();
        let load = |r: &ArtifactReference| {
            Ok(data
                .iter()
                .find(|(k, d, _)| *k == r.kind && *d == r.sha256)
                .unwrap()
                .2
                .clone())
        };
        assert_eq!(validate_inventory(&policy, &refs, load).unwrap().0.len(), 3);
        refs.retain(|r| r.kind != ArtifactKind::TrustBundle);
        assert!(validate_inventory(&policy, &refs, load).is_err());
        // A helper path cannot select bytes other than its pinned artifact.
        refs = data
            .iter()
            .map(|(kind, sha256, _)| ArtifactReference {
                kind: *kind,
                sha256: *sha256,
                path: "/nix/store/00000000000000000000000000000000-other/bin/helper".into(),
            })
            .collect();
        assert!(validate_inventory(&policy, &refs, load).is_err());
    }
}
