//! The legacy dstack image/replay adapter has no inference or admission API.

use crate::{Error, ImmutableArtifact, VerifiedCpu, MAX_OBJECT};
use cc_eventlog::{tdx::validate_v2_preimages, TdxEvent};
use dstack_attest::attestation::{
    AppInfo, Attestation, AttestationVerifier, DstackVerifiedReport, VerifiedAttestation,
};
use dstack_types::{sha256sum, ImageInfo, TdxAttestationVariant, VmConfig};
use dstack_verifier::{CvmVerifier, VerificationDetails};
use sha2::{Digest, Sha256};
use std::os::unix::fs::PermissionsExt;
use std::{collections::BTreeMap, path::PathBuf, sync::Arc, time::Duration};

/// A complete launcher-provisioned image; no request can supply a file path.
pub struct ProvisionedImage {
    digest: [u8; 32],
    files: BTreeMap<String, Vec<u8>>,
    store_paths: BTreeMap<String, PathBuf>,
}

impl ProvisionedImage {
    pub fn new(
        os_image_sha256: [u8; 32],
        files: Vec<(String, ImmutableArtifact)>,
    ) -> Result<Self, Error> {
        if files.len() > 64 {
            return Err(Error::ResourceLimit);
        }
        let mut contents = BTreeMap::new();
        let mut store_paths = BTreeMap::new();
        let mut total = 0usize;
        for (name, artifact) in files {
            if !safe_name(&name) || contents.contains_key(&name) {
                return Err(Error::ArtifactInvalid);
            }
            total = total
                .checked_add(artifact.bytes.len())
                .ok_or(Error::ResourceLimit)?;
            if total > 100 * 1024 * 1024 {
                return Err(Error::ResourceLimit);
            }
            if let Some(path) = artifact.store_path {
                store_paths.insert(name.clone(), path);
            }
            contents.insert(name, artifact.bytes);
        }
        let manifest = contents
            .get("sha256sum.txt")
            .ok_or(Error::ArtifactMissing)?;
        if Sha256::digest(manifest)[..] != os_image_sha256 {
            return Err(Error::ArtifactInvalid);
        }
        let entries = sha256sum::parse(manifest).map_err(|_| Error::ArtifactInvalid)?;
        let mut names = std::collections::BTreeSet::new();
        for entry in entries {
            if !safe_name(&entry.name) || !names.insert(entry.name.clone()) {
                return Err(Error::ArtifactInvalid);
            }
            let bytes = contents.get(&entry.name).ok_or(Error::ArtifactMissing)?;
            if Sha256::digest(bytes)[..] != entry.hash {
                return Err(Error::ArtifactInvalid);
            }
        }
        let metadata_bytes = contents
            .get("metadata.json")
            .ok_or(Error::ArtifactMissing)?;
        crate::json::unique_members(metadata_bytes)?;
        let metadata_fields: serde_json::Value =
            serde_json::from_slice(metadata_bytes).map_err(|_| Error::ArtifactInvalid)?;
        if metadata_fields.get("is_dev").and_then(|v| v.as_bool()) != Some(false) {
            return Err(Error::ArtifactInvalid);
        }
        let metadata: ImageInfo =
            serde_json::from_slice(metadata_bytes).map_err(|_| Error::ArtifactInvalid)?;
        if metadata.is_dev || metadata.version.is_empty() {
            return Err(Error::ArtifactInvalid);
        }
        for name in [
            "metadata.json",
            &metadata.bios,
            &metadata.kernel,
            &metadata.initrd,
        ] {
            if !safe_name(name) || !names.contains(name) {
                return Err(Error::ArtifactInvalid);
            }
        }
        // Every file read by upstream is covered by the image manifest.
        // Unlisted cache entries and unrelated data cannot be imported.
        for name in contents.keys() {
            if name != "sha256sum.txt" && !names.contains(name.as_str()) {
                return Err(Error::ArtifactInvalid);
            }
        }
        Ok(Self {
            digest: os_image_sha256,
            files: contents,
            store_paths,
        })
    }
}

fn safe_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name.len() <= 128
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}

/// Authenticated CPU measurements and decoded boot identity, not approval.
///
/// Workload, KMS/custody, key/nonce binding, GPU signatures, device-set binding
/// and protected serving paths still require independent policy appraisal.
///
/// ```compile_fail
/// let _: teeport_attestation::boot::MeasurementFindings =
///     serde_json::from_str("{}").unwrap();
/// ```
pub struct MeasurementFindings {
    app_info: AppInfo,
    quote_sha256: [u8; 32],
    event_log_sha256: [u8; 32],
    vm_config_sha256: [u8; 32],
    worker: Option<crate::broker::InvocationIdentity>,
    local_gpu_count: u64,
}

impl MeasurementFindings {
    pub(crate) fn from_private_worker(
        app_info: &serde_json::Value,
        quote_sha256: [u8; 32],
        event_log_sha256: [u8; 32],
        vm_config_sha256: [u8; 32],
        worker: crate::broker::InvocationIdentity,
        local_gpu_count: u64,
    ) -> Result<Self, Error> {
        let decoded: AppInfo =
            serde_json::from_value(app_info.clone()).map_err(|_| Error::MeasurementInvalid)?;
        // No upstream default/unknown-field normalization at the private boundary.
        if serde_json::to_value(&decoded).map_err(|_| Error::MeasurementInvalid)? != *app_info {
            return Err(Error::MeasurementInvalid);
        }
        Ok(Self {
            app_info: decoded,
            quote_sha256,
            event_log_sha256,
            vm_config_sha256,
            worker: Some(worker),
            local_gpu_count,
        })
    }
    pub fn app_info(&self) -> &AppInfo {
        &self.app_info
    }

    pub fn quote_sha256(&self) -> [u8; 32] {
        self.quote_sha256
    }

    pub fn event_log_sha256(&self) -> [u8; 32] {
        self.event_log_sha256
    }

    pub fn vm_config_sha256(&self) -> [u8; 32] {
        self.vm_config_sha256
    }
    pub fn worker_invocation(&self) -> Option<&crate::broker::InvocationIdentity> {
        self.worker.as_ref()
    }
    /// Topology from the fully verified VM configuration, not serving attachment.
    pub fn local_gpu_count(&self) -> u64 {
        self.local_gpu_count
    }
}

pub struct OfflineBootVerifier {
    images: BTreeMap<[u8; 32], ProvisionedImage>,
    scratch_parent: PathBuf,
}

impl OfflineBootVerifier {
    /// `scratch_parent` is fixed launcher configuration inside the private helper
    /// sandbox. It must not be supplied by a verification request.
    pub fn new(images: Vec<ProvisionedImage>, scratch_parent: PathBuf) -> Result<Self, Error> {
        if !scratch_parent.is_absolute() || images.len() > 16 {
            return Err(Error::ArtifactInvalid);
        }
        let mut indexed = BTreeMap::new();
        for image in images {
            if indexed.insert(image.digest, image).is_some() {
                return Err(Error::ArtifactInvalid);
            }
        }
        Ok(Self {
            images: indexed,
            scratch_parent,
        })
    }

    pub async fn verify(
        &self,
        cpu: &VerifiedCpu,
        event_log: &[u8],
        vm_config: &str,
    ) -> Result<MeasurementFindings, Error> {
        if event_log.len() > MAX_OBJECT || vm_config.len() > 64 * 1024 {
            return Err(Error::ResourceLimit);
        }
        crate::json::unique_members(vm_config.as_bytes()).map_err(|_| Error::MeasurementInvalid)?;
        let config_fields: serde_json::Value =
            serde_json::from_str(vm_config).map_err(|_| Error::MeasurementInvalid)?;
        let config_fields = config_fields.as_object().ok_or(Error::MeasurementInvalid)?;
        const CONFIG_FIELDS: &[&str] = &[
            "spec_version",
            "os_image_hash",
            "cpu_count",
            "memory_size",
            "qemu_single_pass_add_pages",
            "pic",
            "qemu_version",
            "pci_hole64_size",
            "hugepages",
            "numa_nodes",
            "num_gpus",
            "num_nvswitches",
            "num_nics",
            "num_verity_volumes",
            "extra_root_devices",
            "swtpm",
            "hotplug_off",
            "image",
            "host_share_mode",
            "ovmf_variant",
            "tdx_attestation_variant",
            "tdx_measurement",
            "gcp_measurement",
            "aws_measurement",
        ];
        if config_fields
            .keys()
            .any(|name| !CONFIG_FIELDS.contains(&name.as_str()))
            || config_fields.get("spec_version").and_then(|v| v.as_u64()) != Some(1)
        {
            return Err(Error::FormatUnsupported);
        }
        let config: VmConfig =
            serde_json::from_str(vm_config).map_err(|_| Error::MeasurementInvalid)?;
        if config.tdx_attestation_variant != TdxAttestationVariant::Legacy {
            return Err(Error::FormatUnsupported);
        }
        let digest: [u8; 32] = config
            .os_image_hash
            .as_slice()
            .try_into()
            .map_err(|_| Error::ImageMissing)?;
        // A miss denies before constructing or invoking any network-capable
        // upstream object. Only a freshly populated private cache is used.
        let image = self.images.get(&digest).ok_or(Error::ImageMissing)?;
        if image.store_paths.values().any(|path| !path.is_file()) {
            return Err(Error::ImageMissing);
        }
        let events = checked_events(event_log)?;
        let attestation = authenticated_bridge(cpu, events)?;
        let scratch = tempfile::Builder::new()
            .prefix("teeport-image-")
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir_in(&self.scratch_parent)
            .map_err(|_| Error::ArtifactInvalid)?;
        let image_dir = scratch.path().join("images").join(hex::encode(digest));
        std::fs::create_dir_all(&image_dir).map_err(|_| Error::ArtifactInvalid)?;
        for (name, bytes) in &image.files {
            if let Some(path) = image.store_paths.get(name) {
                // Only root-owned immutable store files checked at provisioning
                // can be referenced. No caller-selected or mutable file is linked.
                std::os::unix::fs::symlink(path, image_dir.join(name))
                    .map_err(|_| Error::ArtifactInvalid)?;
            } else {
                std::fs::write(image_dir.join(name), bytes).map_err(|_| Error::ArtifactInvalid)?;
            }
        }
        let verifier = CvmVerifier::new(
            scratch.path().to_string_lossy().into_owned(),
            String::new(),
            Duration::ZERO,
            Arc::new(AttestationVerifier::new_prod(None).map_err(|_| Error::ArtifactInvalid)?),
        );
        let mut details = VerificationDetails::default();
        verifier
            .verify_os_image_hash(vm_config.to_owned(), &attestation, &mut details)
            .await
            .map_err(|_| Error::MeasurementInvalid)?;
        if !details.acpi_tables_verified || details.os_image_is_dev != Some(false) {
            return Err(Error::RequiredClaimMissing);
        }
        let app_info = attestation
            .decode_app_info_ex(false, vm_config)
            .map_err(|_| Error::MeasurementInvalid)?;
        if app_info.compose_hash.len() != 32 || app_info.key_provider_info.is_empty() {
            return Err(Error::RequiredClaimMissing);
        }
        crate::json::unique_members(&app_info.key_provider_info)
            .map_err(|_| Error::RequiredClaimMissing)?;
        serde_json::from_slice::<dstack_types::KeyProviderInfo>(&app_info.key_provider_info)
            .map_err(|_| Error::RequiredClaimMissing)?;
        Ok(MeasurementFindings {
            app_info,
            quote_sha256: cpu.quote_sha256(),
            event_log_sha256: Sha256::digest(event_log).into(),
            vm_config_sha256: Sha256::digest(vm_config.as_bytes()).into(),
            local_gpu_count: u64::from(config.num_gpus),
            worker: None,
        })
    }
}

fn checked_events(bytes: &[u8]) -> Result<Vec<TdxEvent>, Error> {
    if bytes.len() > MAX_OBJECT {
        return Err(Error::ResourceLimit);
    }
    crate::json::unique_members(bytes).map_err(|_| Error::EventLogInvalid)?;
    let shape: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| Error::EventLogInvalid)?;
    let shape = shape.as_array().ok_or(Error::EventLogInvalid)?;
    const EVENT_FIELDS: &[&str] = &[
        "imr",
        "event_type",
        "digest",
        "event",
        "event_payload",
        "version",
        "preimage",
    ];
    if shape.iter().any(|event| {
        event.as_object().is_none_or(|object| {
            object
                .keys()
                .any(|name| !EVENT_FIELDS.contains(&name.as_str()))
        })
    }) {
        return Err(Error::EventLogInvalid);
    }
    let events: Vec<TdxEvent> =
        serde_json::from_slice(bytes).map_err(|_| Error::EventLogInvalid)?;
    if events.len() > 512 {
        return Err(Error::ResourceLimit);
    }
    validate_v2_preimages(&events).map_err(|_| Error::EventLogInvalid)?;
    let mut ready = None;
    let mut boot = None;
    let mut compose = None;
    let mut key_provider = None;
    for (i, event) in events.iter().enumerate() {
        if event.imr > 3 || event.digest.len() != 48 {
            return Err(Error::EventLogInvalid);
        }
        if event.is_runtime_event() {
            if event.imr != 3 || event.digest != event.digest() {
                return Err(Error::EventLogInvalid);
            }
            if let Some(preimage) = &event.preimage {
                let supplied = hex::decode(preimage).map_err(|_| Error::EventLogInvalid)?;
                let runtime = event.to_runtime_event().ok_or(Error::EventLogInvalid)?;
                if supplied != runtime.preimage() {
                    return Err(Error::EventLogInvalid);
                }
            }
            let slot = match event.event.as_str() {
                "system-ready" => &mut ready,
                "boot-mr-done" => &mut boot,
                "compose-hash" => &mut compose,
                "key-provider" => &mut key_provider,
                _ => continue,
            };
            if slot.replace(i).is_some() {
                return Err(Error::EventLogInvalid);
            }
        } else if event.imr == 3 {
            return Err(Error::EventLogInvalid);
        }
    }
    let ready = ready.ok_or(Error::RequiredClaimMissing)?;
    let boot = boot.ok_or(Error::RequiredClaimMissing)?;
    if boot >= ready
        || compose.ok_or(Error::RequiredClaimMissing)? >= ready
        || key_provider.ok_or(Error::RequiredClaimMissing)? >= ready
    {
        return Err(Error::EventLogInvalid);
    }
    Ok(events)
}

/// This bridge is private and accepts only the non-deserializable CPU context.
/// All report/status fields come from actual QVL authentication, not quote
/// decoding, provider booleans, caller-supplied claims, or fabricated proofs.
fn authenticated_bridge(
    cpu: &VerifiedCpu,
    events: Vec<TdxEvent>,
) -> Result<VerifiedAttestation, Error> {
    let claims = &cpu.claims;
    let td = claims.report.as_td10().ok_or(Error::FormatUnsupported)?;
    let runtime_events: Vec<_> = events
        .iter()
        .filter_map(TdxEvent::to_runtime_event)
        .collect();
    let replayed = cc_eventlog::replay_events::<ez_hash::Sha384>(&runtime_events, None);
    if replayed != td.rt_mr3 {
        return Err(Error::EventLogInvalid);
    }
    // The official public compatibility schema is mapped from authenticated
    // detailed claims. No second quote verification or collateral fetch occurs.
    let report = dcap_qvl::verify::VerifiedReport {
        status: claims.tcb.status.to_string(),
        advisory_ids: claims.tcb.advisory_ids.clone(),
        report: claims.report.clone(),
        ppid: claims.platform.pck.ppid.clone(),
        qe_status: dcap_qvl::TcbStatusWithAdvisory::new(
            claims.qe.tcb_level.tcb_status,
            claims.qe.tcb_level.advisory_ids.clone(),
        ),
        platform_status: dcap_qvl::TcbStatusWithAdvisory::new(
            claims.platform.tcb_level.tcb_status,
            claims.platform.tcb_level.advisory_ids.clone(),
        ),
    };
    Ok(Attestation {
        quote: dstack_attest::attestation::AttestationQuote::DstackTdx(
            dstack_attest::attestation::TdxQuote {
                quote: cpu.quote.clone(),
                event_log: events,
            },
        ),
        runtime_events,
        report_data: td.report_data,
        config: String::new(),
        report: DstackVerifiedReport::DstackTdx(report),
    })
}

/// Authenticated runtime identity only; OS-image identity is not established.
pub struct RuntimeFindings {
    app_id: Vec<u8>,
    instance_id: Vec<u8>,
    compose_hash: [u8; 32],
    key_provider: dstack_types::KeyProviderInfo,
}

impl RuntimeFindings {
    pub fn app_id(&self) -> &[u8] {
        &self.app_id
    }
    pub fn instance_id(&self) -> &[u8] {
        &self.instance_id
    }
    pub fn compose_hash(&self) -> [u8; 32] {
        self.compose_hash
    }
    pub fn key_provider(&self) -> &dstack_types::KeyProviderInfo {
        &self.key_provider
    }
}

/// Complete authenticated runtime replay without an OS-image appraisal.
/// Neither the supplied VM configuration nor its OS hash becomes authenticated
/// image identity through this operation.
pub fn verify_runtime_identity(
    cpu: &VerifiedCpu,
    event_log: &[u8],
    vm_config: &str,
) -> Result<RuntimeFindings, Error> {
    if vm_config.len() > 64 * 1024 {
        return Err(Error::ResourceLimit);
    }
    crate::json::unique_members(vm_config.as_bytes()).map_err(|_| Error::EventLogInvalid)?;
    let shape: serde_json::Value =
        serde_json::from_str(vm_config).map_err(|_| Error::EventLogInvalid)?;
    let object = shape.as_object().ok_or(Error::EventLogInvalid)?;
    const FIELDS: &[&str] = &[
        "spec_version",
        "os_image_hash",
        "cpu_count",
        "memory_size",
        "qemu_single_pass_add_pages",
        "pic",
        "qemu_version",
        "pci_hole64_size",
        "hugepages",
        "numa_nodes",
        "num_gpus",
        "num_nvswitches",
        "num_nics",
        "num_verity_volumes",
        "extra_root_devices",
        "swtpm",
        "hotplug_off",
        "image",
        "host_share_mode",
        "ovmf_variant",
        "tdx_attestation_variant",
        "tdx_measurement",
        "gcp_measurement",
        "aws_measurement",
    ];
    if object.keys().any(|name| !FIELDS.contains(&name.as_str()))
        || object.get("spec_version").and_then(|v| v.as_u64()) != Some(1)
    {
        return Err(Error::FormatUnsupported);
    }
    let config: VmConfig = serde_json::from_str(vm_config).map_err(|_| Error::FormatUnsupported)?;
    if config.tdx_attestation_variant != TdxAttestationVariant::Legacy {
        return Err(Error::FormatUnsupported);
    }
    let events = checked_events(event_log)?;
    let attestation = authenticated_bridge(cpu, events)?;
    let info = attestation
        .decode_app_info_ex(false, vm_config)
        .map_err(|_| Error::RequiredClaimMissing)?;
    let compose_hash = info
        .compose_hash
        .as_slice()
        .try_into()
        .map_err(|_| Error::RequiredClaimMissing)?;
    if info.app_id.is_empty()
        || info.app_id.len() > 64
        || info.instance_id.is_empty()
        || info.instance_id.len() > 64
    {
        return Err(Error::RequiredClaimMissing);
    }
    crate::json::unique_members(&info.key_provider_info)
        .map_err(|_| Error::RequiredClaimMissing)?;
    let key_provider: dstack_types::KeyProviderInfo =
        serde_json::from_slice(&info.key_provider_info).map_err(|_| Error::RequiredClaimMissing)?;
    if key_provider.name.is_empty() || key_provider.name.len() > 128 || key_provider.id.len() > 512
    {
        return Err(Error::RequiredClaimMissing);
    }
    Ok(RuntimeFindings {
        app_id: info.app_id,
        instance_id: info.instance_id,
        compose_hash,
        key_provider,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cpu::tests::{legacy_cpu, verifier, NOW, QUOTE};
    use cc_eventlog::{EventLogVersion, RuntimeEvent};

    fn fixtures() -> [serde_json::Value; 2] {
        [
            serde_json::from_slice(include_bytes!("../fixtures/quote-report.json")).unwrap(),
            serde_json::from_slice(include_bytes!("../fixtures/tdx-lite-getquote.json")).unwrap(),
        ]
    }

    fn fixture_events(fixture: &serde_json::Value) -> Vec<TdxEvent> {
        serde_json::from_str(fixture["event_log"].as_str().unwrap()).unwrap()
    }

    fn events(version: EventLogVersion) -> Vec<TdxEvent> {
        [
            ("compose-hash", vec![1; 32]),
            ("boot-mr-done", vec![]),
            ("key-provider", b"{}".to_vec()),
            ("system-ready", vec![]),
            ("application-after-ready", vec![2]),
        ]
        .into_iter()
        .map(|(name, payload)| {
            let mut event: TdxEvent = RuntimeEvent::new(name.to_owned(), payload, version).into();
            event.fill_preimage();
            event
        })
        .collect()
    }

    #[test]
    fn published_legacy_logs_replay_complete_quoted_register() {
        for fixture in fixtures() {
            let bytes = fixture["event_log"].as_str().unwrap().as_bytes();
            let events = checked_events(bytes).unwrap();
            let raw = hex::decode(fixture["quote"].as_str().unwrap()).unwrap();
            let quote = dcap_qvl::quote::Quote::parse(&raw).unwrap();
            let runtime: Vec<_> = events
                .iter()
                .filter_map(TdxEvent::to_runtime_event)
                .collect();
            let replay = cc_eventlog::replay_events::<ez_hash::Sha384>(&runtime, None);
            assert_eq!(replay, quote.report.as_td10().unwrap().rt_mr3);
            let early =
                cc_eventlog::replay_events::<ez_hash::Sha384>(&runtime, Some("system-ready"));
            if runtime.last().unwrap().event != "system-ready" {
                assert_ne!(replay, early);
            }
        }
        // This test checks published replay vectors, not hardware signatures.
        // It never constructs a VerifiedCpu or VerifiedAttestation from parsing.
    }

    #[test]
    fn official_v1_and_v2_digest_preimages_are_required() {
        for version in [EventLogVersion::V1, EventLogVersion::V2] {
            let original = events(version);
            assert!(checked_events(&serde_json::to_vec(&original).unwrap()).is_ok());
            for mutation in 0..4 {
                let mut changed = original.clone();
                match mutation {
                    0 => changed[0].event_payload[0] ^= 1,
                    1 => changed[0].digest[0] ^= 1,
                    2 => changed[0].imr = 2,
                    _ => changed[0].event = "other-name".into(),
                }
                assert!(checked_events(&serde_json::to_vec(&changed).unwrap()).is_err());
            }
            for preimage in ["00", "zz"] {
                let mut changed = original.clone();
                changed[0].preimage = Some(preimage.into());
                assert!(checked_events(&serde_json::to_vec(&changed).unwrap()).is_err());
            }
            if version == EventLogVersion::V2 {
                let mut changed = original.clone();
                changed[0].preimage = None;
                assert!(checked_events(&serde_json::to_vec(&changed).unwrap()).is_err());
                changed[0].preimage = Some("00".into());
                assert!(checked_events(&serde_json::to_vec(&changed).unwrap()).is_err());
            }
        }
    }

    #[test]
    fn required_boundaries_duplicates_and_post_ready_claims_deny() {
        let original = events(EventLogVersion::V1);
        for name in [
            "compose-hash",
            "boot-mr-done",
            "key-provider",
            "system-ready",
        ] {
            let mut missing = original.clone();
            missing.retain(|event| event.event != name);
            assert!(checked_events(&serde_json::to_vec(&missing).unwrap()).is_err());
            let mut duplicate = original.clone();
            duplicate.push(
                original
                    .iter()
                    .find(|event| event.event == name)
                    .unwrap()
                    .clone(),
            );
            assert!(checked_events(&serde_json::to_vec(&duplicate).unwrap()).is_err());
        }
        let mut after = original.clone();
        let compose = after.remove(0);
        after.push(compose);
        assert!(checked_events(&serde_json::to_vec(&after).unwrap()).is_err());
        let mut wrong_imr = original.clone();
        wrong_imr[0].event_type = 1;
        assert!(checked_events(&serde_json::to_vec(&wrong_imr).unwrap()).is_err());
        assert!(checked_events(br#"[{"imr":3,"imr":3}]"#).is_err());
    }

    #[test]
    fn genuine_cpu_cannot_authenticate_an_unrelated_log() {
        let cpu = verifier().verify(QUOTE, NOW, NOW).unwrap();
        for fixture in fixtures() {
            assert!(matches!(
                authenticated_bridge(&cpu, fixture_events(&fixture)),
                Err(Error::EventLogInvalid)
            ));
        }
    }

    #[test]
    fn compatibility_bridge_uses_only_actual_authenticated_claims() {
        let cpu = verifier().verify(QUOTE, NOW, NOW).unwrap();
        // This real upstream CPU fixture has zero RTMR3: the empty log is
        // authentic, but lacks every required dstack boot semantic claim.
        let attestation = authenticated_bridge(&cpu, vec![]).unwrap();
        let report = attestation.report.tdx_report().unwrap();
        assert_eq!(
            serde_json::to_value(&report.report).unwrap(),
            serde_json::to_value(&cpu.claims.report).unwrap()
        );
        assert_eq!(
            attestation.report_data,
            cpu.claims.report.as_td10().unwrap().report_data
        );
        assert!(checked_events(b"[]").is_err());
    }

    #[test]
    fn real_cpu_authenticates_complete_published_dstack_runtime_log() {
        let cpu = legacy_cpu();
        let fixture = fixtures().into_iter().next().unwrap();
        let event_bytes = fixture["event_log"].as_str().unwrap().as_bytes();
        let events = checked_events(event_bytes).unwrap();
        let attestation = authenticated_bridge(&cpu, events).unwrap();
        let app_info = attestation
            .decode_app_info_ex(false, fixture["vm_config"].as_str().unwrap())
            .unwrap();
        assert_eq!(app_info.compose_hash.len(), 32);
        assert!(!app_info.key_provider_info.is_empty());
        crate::json::unique_members(&app_info.key_provider_info).unwrap();
        serde_json::from_slice::<dstack_types::KeyProviderInfo>(&app_info.key_provider_info)
            .unwrap();
        // OS identity is deliberately not claimed: image verification is separate.
    }

    #[test]
    fn complete_authenticated_replay_rejects_omission_reorder_and_post_ready_mutation() {
        let cpu = legacy_cpu();
        let fixture = fixtures().into_iter().next().unwrap();
        let original = fixture_events(&fixture);
        let runtime_indices: Vec<_> = original
            .iter()
            .enumerate()
            .filter_map(|(index, event)| event.is_runtime_event().then_some(index))
            .collect();
        for mutation in 0..3 {
            let mut changed = original.clone();
            match mutation {
                0 => {
                    changed.remove(*runtime_indices.last().unwrap());
                }
                1 => {
                    changed.swap(runtime_indices[0], runtime_indices[1]);
                }
                _ => {
                    let last = *runtime_indices.last().unwrap();
                    assert_eq!(changed[last].event, "LIUM_MINER_HOTKEY");
                    changed[last].event_payload.push(0);
                    changed[last].digest = changed[last].digest();
                }
            }
            let checked = checked_events(&serde_json::to_vec(&changed).unwrap()).unwrap();
            assert!(matches!(
                authenticated_bridge(&cpu, checked),
                Err(Error::EventLogInvalid)
            ));
        }
    }

    #[tokio::test]
    async fn actual_lower_level_os_api_rejects_invalid_image_material() {
        let cpu = legacy_cpu();
        let fixture = fixtures().into_iter().next().unwrap();
        let attestation = authenticated_bridge(
            &cpu,
            checked_events(fixture["event_log"].as_str().unwrap().as_bytes()).unwrap(),
        )
        .unwrap();
        let files = image_files(metadata());
        let digest = image_digest(&files);
        let image = ProvisionedImage::new(digest, files).unwrap();
        let scratch = tempfile::tempdir().unwrap();
        let dir = scratch.path().join("images").join(hex::encode(digest));
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in image.files {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        let verifier = CvmVerifier::new(
            scratch.path().to_string_lossy().into_owned(),
            String::new(),
            Duration::ZERO,
            Arc::new(AttestationVerifier::new_prod(None).unwrap()),
        );
        let mut config: VmConfig =
            serde_json::from_str(fixture["vm_config"].as_str().unwrap()).unwrap();
        config.os_image_hash = digest.to_vec();
        let mut details = VerificationDetails::default();
        assert!(verifier
            .verify_os_image_hash(
                serde_json::to_string(&config).unwrap(),
                &attestation,
                &mut details,
            )
            .await
            .is_err());
        assert!(!details.acpi_tables_verified);
    }

    #[test]
    fn official_image_measurement_fixture_and_vm_shape_mutations() {
        // The upstream lite document is an algorithm vector, not enrollment
        // material for this legacy-only adapter and not hardware authentication.
        let fixture = fixtures().into_iter().nth(1).unwrap();
        let config: VmConfig =
            serde_json::from_str(fixture["vm_config"].as_str().unwrap()).unwrap();
        let document = config.tdx_measurement.as_ref().unwrap();
        document.verify(&config.os_image_hash).unwrap();
        let material = document.decode_measurement().unwrap();
        let acpi = dstack_mr::tdx::expected_rtmr0_acpi_hashes(&config, material.tdvf.ovmf_variant)
            .unwrap();
        let measured =
            dstack_mr::tdx::tdx_measurements_from_measurement_document(document, &config, &acpi)
                .unwrap();
        let raw = hex::decode(fixture["quote"].as_str().unwrap()).unwrap();
        let quote = dcap_qvl::quote::Quote::parse(&raw).unwrap();
        let quoted = quote.report.as_td10().unwrap();
        assert_eq!(measured.mrtd, quoted.mr_td);
        assert_eq!(measured.rtmr0, quoted.rt_mr0);
        assert_eq!(measured.rtmr1, quoted.rt_mr1);
        assert_eq!(measured.rtmr2, quoted.rt_mr2);
        for field in 0..3 {
            let mut changed = config.clone();
            match field {
                0 => changed.cpu_count += 1,
                1 => changed.memory_size += 1024,
                _ => changed.num_gpus += 1,
            }
            let acpi =
                dstack_mr::tdx::expected_rtmr0_acpi_hashes(&changed, material.tdvf.ovmf_variant);
            if let Ok(acpi) = acpi {
                if let Ok(measured) = dstack_mr::tdx::tdx_measurements_from_measurement_document(
                    document, &changed, &acpi,
                ) {
                    assert!(measured.mrtd != quoted.mr_td || measured.rtmr0 != quoted.rt_mr0);
                }
            }
        }
        let mut changed = document.clone();
        changed.checksum_file[0] ^= 1;
        assert!(changed.verify(&config.os_image_hash).is_err());
        let mut changed = document.clone();
        changed.measurement[0] ^= 1;
        assert!(changed.verify(&config.os_image_hash).is_err());
    }

    #[tokio::test]
    async fn image_miss_denies_before_upstream_or_scratch() {
        let cpu = legacy_cpu();
        let verifier =
            OfflineBootVerifier::new(vec![], PathBuf::from("/no-such-teeport-scratch-parent"))
                .unwrap();
        let fixture = fixtures().into_iter().next().unwrap();
        let result = verifier
            .verify(
                &cpu,
                fixture["event_log"].as_str().unwrap().as_bytes(),
                fixture["vm_config"].as_str().unwrap(),
            )
            .await;
        assert!(matches!(result, Err(Error::ImageMissing)));
        for mutation in 0..3 {
            let mut config: serde_json::Value =
                serde_json::from_str(fixture["vm_config"].as_str().unwrap()).unwrap();
            match mutation {
                0 => {
                    config.as_object_mut().unwrap().remove("spec_version");
                }
                1 => config["spec_version"] = serde_json::json!(2),
                _ => config["unknown_field"] = serde_json::json!(true),
            }
            assert!(matches!(
                verifier
                    .verify(
                        &cpu,
                        fixture["event_log"].as_str().unwrap().as_bytes(),
                        &serde_json::to_string(&config).unwrap(),
                    )
                    .await,
                Err(Error::FormatUnsupported),
            ));
        }
    }

    fn image_files(metadata: serde_json::Value) -> Vec<(String, ImmutableArtifact)> {
        let mut files = BTreeMap::from([
            (
                "metadata.json".to_owned(),
                serde_json::to_vec(&metadata).unwrap(),
            ),
            ("bios".to_owned(), vec![1, 2]),
            ("kernel".to_owned(), vec![3, 4]),
            ("initrd".to_owned(), vec![5, 6]),
        ]);
        let manifest: String = files
            .iter()
            .map(|(name, bytes)| format!("{}  {name}\n", hex::encode(Sha256::digest(bytes))))
            .collect();
        files.insert("sha256sum.txt".to_owned(), manifest.into_bytes());
        files
            .into_iter()
            .map(|(name, bytes)| {
                let hash = Sha256::digest(&bytes).into();
                (name, ImmutableArtifact::checked(bytes, hash).unwrap())
            })
            .collect()
    }

    fn metadata() -> serde_json::Value {
        serde_json::json!({
            "cmdline": "console=ttyS0",
            "bios": "bios", "kernel": "kernel", "initrd": "initrd",
            "version": "0.5.15", "is_dev": false
        })
    }

    fn image_digest(files: &[(String, ImmutableArtifact)]) -> [u8; 32] {
        Sha256::digest(
            &files
                .iter()
                .find(|(name, _)| name == "sha256sum.txt")
                .unwrap()
                .1
                .bytes,
        )
        .into()
    }

    #[test]
    fn image_inventory_checks_every_manifest_byte_and_path() {
        let files = image_files(metadata());
        let digest = image_digest(&files);
        assert!(ProvisionedImage::new(digest, files).is_ok());
        for mutation in 0..6 {
            let mut files = image_files(metadata());
            let digest = image_digest(&files);
            match mutation {
                0 => {
                    files.retain(|(name, _)| name != "kernel");
                }
                1 => {
                    files
                        .iter_mut()
                        .find(|(name, _)| name == "kernel")
                        .unwrap()
                        .1
                        .bytes[0] ^= 1;
                }
                2 => {
                    files[0].0 = "../outside".into();
                }
                3 => {
                    files[0].0 = "/outside".into();
                }
                4 => {
                    files[0].0 = "measurements".into();
                }
                _ => {
                    files[0].0 = files[1].0.clone();
                }
            }
            assert!(ProvisionedImage::new(digest, files).is_err());
        }
    }

    #[test]
    fn development_unknown_and_path_escaping_metadata_deny() {
        for field in ["is_dev", "version", "bios", "kernel", "initrd"] {
            let mut metadata = metadata();
            metadata[field] = match field {
                "is_dev" => serde_json::json!(true),
                "version" => serde_json::json!(""),
                _ => serde_json::json!("../outside"),
            };
            let files = image_files(metadata);
            let digest = image_digest(&files);
            assert!(ProvisionedImage::new(digest, files).is_err());
        }
    }
}
