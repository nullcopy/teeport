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

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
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
    artifacts: Vec<(ArtifactKind, PolicyDigest, Vec<u8>)>,
}

impl InstalledPolicy {
    /// Offline structural/inventory validation cannot create an installed policy
    /// or an inference capability and deliberately does not query time or floor.
    pub fn validate_offline(policy: &Policy, artifacts: &[ArtifactReference]) -> Result<(), Error> {
        validate_inventory(policy, artifacts, |r| {
            if !r.path.to_str().is_some_and(store_path) {
                return Err(Error::FileUntrusted);
            }
            read_trusted(&r.path, false, MAX_LOCAL_ARTIFACT_BYTES)
        })
        .map(|_| ())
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
        let mut retained = Vec::new();
        let profiles = validate_inventory(&policy, artifacts, |r| {
            if !r.path.to_str().is_some_and(store_path) {
                return Err(Error::FileUntrusted);
            }
            let bytes = read_trusted(&r.path, false, MAX_LOCAL_ARTIFACT_BYTES)?;
            retained.push((r.kind, r.sha256, bytes.clone()));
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
            artifacts: retained,
        })
    }
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
    pub fn digest(&self) -> PolicyDigest {
        self.digest
    }
    /// Exact authenticated administrator bytes, not provider-selected files.
    pub fn artifact(&self, kind: ArtifactKind, digest: PolicyDigest) -> Result<&[u8], Error> {
        self.artifacts
            .iter()
            .find(|(k, d, _)| *k == kind && *d == digest)
            .map(|(_, _, bytes)| bytes.as_slice())
            .ok_or(Error::Invalid)
    }

    pub fn read_public(path: &Path, limit: usize) -> Result<Vec<u8>, Error> {
        read_trusted(path, false, limit)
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
) -> Result<ProfileSnapshots, Error> {
    if artifacts.is_empty() || artifacts.len() > 256 {
        return Err(Error::ResourceLimit);
    }
    let mut seen = HashSet::new();
    let mut snapshots = Vec::new();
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
        if v.format_version.as_str() == "nvat-local-v2" {
            let bytes = artifacts
                .iter()
                .find(|a| {
                    a.kind == ArtifactKind::ClaimMapping && a.sha256 == v.claim_mapping_sha256
                })
                .ok_or(Error::Invalid)?;
            let bytes = load(bytes)?;
            v.claim_mapping_sha256
                .verify_bytes(&bytes)
                .map_err(|_| Error::DigestMismatch)?;
            let manifest = teeport_attestation::gpu::LocalGpuManifest::parse(&bytes)
                .map_err(|_| Error::Invalid)?;
            if manifest.enrollment_sha256 != v.trust_bundle_sha256
                || manifest.worker_sha256 != v.artifact_sha256
            {
                return Err(Error::Invalid);
            }
            need(ArtifactKind::ClaimMapping, manifest.appraisal_policy_sha256)?;
            need(ArtifactKind::Verifier, manifest.launcher_sha256)?;
            need(ArtifactKind::ClaimMapping, manifest.configuration_sha256)?;
        }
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
        need(
            ArtifactKind::KeyCustodyProfile,
            w.key_custody_profile_sha256,
        )?;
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
    Ok(snapshots)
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
        assert_eq!(validate_inventory(&policy, &refs, load).unwrap().len(), 3);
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
    #[test]
    fn limited_zero_gpu_gateway_inventory_requires_custody_review_but_not_a_fake_serving_path() {
        let common = b"synthetic reviewed reference".to_vec();
        let digest = PolicyDigest::hash(&common).unwrap();
        let review = b"synthetic independent custody review".to_vec();
        let review_digest = PolicyDigest::hash(&review).unwrap();
        let mut value = crate::schema::tests::limited_value();
        let raw = serde_json::to_string(&value)
            .unwrap()
            .replace(&format!("\"{}\"", "1".repeat(64)), &format!("\"{digest}\""));
        value = serde_json::from_str(&raw).unwrap();
        value["workloads"][0]
            .as_object_mut()
            .unwrap()
            .remove("serving_path_profile_sha256");
        let mut data = [
            ArtifactKind::Approval,
            ArtifactKind::TrustBundle,
            ArtifactKind::Verifier,
            ArtifactKind::ClaimMapping,
        ]
        .into_iter()
        .map(|kind| (kind, digest, common.clone()))
        .collect::<Vec<_>>();
        data.push((ArtifactKind::Approval, review_digest, review));
        let mut measurement = profiles::tests::values()[0].1.clone();
        measurement["schema"] = serde_json::json!("teeport.measurement.cpu-replay.v1");
        measurement["expected_gpu_count"] = serde_json::json!(0);
        measurement["os_event_replay"] = serde_json::json!(digest.to_string());
        measurement
            .as_object_mut()
            .unwrap()
            .remove("gpu_identity_binding");
        measurement
            .as_object_mut()
            .unwrap()
            .remove("allowed_kms_roots");
        let custody = serde_json::json!({"schema":"teeport.key-custody-profile.v2",
            "id":"custody","custody_review_sha256":review_digest.to_string(),
            "maximum_observed_key_use_seconds":300,"allowed_kms_roots":[]});
        for (kind, field, profile) in [
            (
                ArtifactKind::MeasurementProfile,
                "measurement_profile_sha256",
                measurement,
            ),
            (
                ArtifactKind::KeyCustodyProfile,
                "key_custody_profile_sha256",
                custody,
            ),
        ] {
            let bytes = serde_json::to_vec(&profile).unwrap();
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
        assert_eq!(validate_inventory(&policy, &refs, load).unwrap().len(), 2);
        refs.retain(|r| r.sha256 != review_digest);
        assert!(validate_inventory(&policy, &refs, load).is_err());
        let mut local_data = data.clone();
        let mut extra = Vec::new();
        for (kind, bytes) in [
            (ArtifactKind::Verifier, b"synthetic launcher".as_slice()),
            (
                ArtifactKind::ClaimMapping,
                b"synthetic GPU configuration".as_slice(),
            ),
            (
                ArtifactKind::ClaimMapping,
                b"synthetic GPU subpolicy".as_slice(),
            ),
        ] {
            let pin = PolicyDigest::hash(bytes).unwrap();
            extra.push(pin);
            local_data.push((kind, pin, bytes.to_vec()));
        }
        let manifest = serde_json::json!({"schema":"teeport.gpu-worker-manifest.v1",
            "enrollment_sha256":digest.to_string(),"worker_sha256":digest.to_string(),
            "launcher_sha256":extra[0].to_string(),"configuration_sha256":extra[1].to_string(),
            "appraisal_policy_sha256":extra[2].to_string(),
            "worker_socket":"/run/teeport-workers/nvidia.sock"});
        let manifest = serde_json::to_vec(&manifest).unwrap();
        let manifest_pin = PolicyDigest::hash(&manifest).unwrap();
        local_data.push((ArtifactKind::ClaimMapping, manifest_pin, manifest));
        value["verifier_profiles"][2]["format_version"] = serde_json::json!("nvat-local-v2");
        value["verifier_profiles"][2]["ipc_version"] = serde_json::json!("appraisal-v2");
        value["verifier_profiles"][2]["network_ids"] = serde_json::json!([]);
        value["verifier_profiles"][2]["claim_mapping_sha256"] =
            serde_json::json!(manifest_pin.to_string());
        let local_policy = Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        let local_refs = local_data
            .iter()
            .map(|(kind, sha256, _)| ArtifactReference {
                kind: *kind,
                sha256: *sha256,
                path: "/nix/store/00000000000000000000000000000000-helper/bin/helper".into(),
            })
            .collect::<Vec<_>>();
        let local_load = |r: &ArtifactReference| {
            Ok(local_data
                .iter()
                .find(|(k, d, _)| *k == r.kind && *d == r.sha256)
                .unwrap()
                .2
                .clone())
        };
        assert!(validate_inventory(&local_policy, &local_refs, local_load).is_ok());
        for pin in extra.into_iter().chain([review_digest]) {
            let missing = local_refs
                .iter()
                .filter(|r| r.sha256 != pin)
                .map(|r| ArtifactReference {
                    kind: r.kind,
                    sha256: r.sha256,
                    path: r.path.clone(),
                })
                .collect::<Vec<_>>();
            assert!(validate_inventory(&local_policy, &missing, local_load).is_err());
        }
    }
}
