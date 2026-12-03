//! Production ownership for fresh, request-local admission and output release.
#![forbid(unsafe_code)]
use crate::{
    timing::{AcquisitionTiming, DispatchTiming, ExecutionTiming, TimingLimits, ValidityWindow},
    Error, InstalledPolicy, PolicyDigest,
};
use rand_core::{OsRng, RngCore};
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use teeport_attestation::{boot::MeasurementFindings, VerifiedCpu};
use teeport_crypto::{CanonicalPublicKey, Challenge};
use teeport_runtime::{ContextId, RequestPermit};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct WorkerManifest {
    schema: String,
    launcher_sha256: PolicyDigest,
    worker_sha256: PolicyDigest,
    launcher_config_sha256: PolicyDigest,
    configuration_sha256: PolicyDigest,
    collateral_sha256: PolicyDigest,
}
/// Closed static worker-manifest matching, not evidence authentication.
pub fn check_worker_manifest(
    bytes: &[u8],
    identity: &teeport_attestation::broker::WorkerPins,
) -> Result<(), Error> {
    let manifest: WorkerManifest = crate::decode(bytes)?;
    if manifest.schema != "teeport.worker-manifest.v1"
        || *manifest.launcher_sha256.as_bytes() != identity.launcher
        || *manifest.worker_sha256.as_bytes() != identity.worker
        || *manifest.launcher_config_sha256.as_bytes() != identity.launcher_config
        || *manifest.configuration_sha256.as_bytes() != identity.configuration
        || *manifest.collateral_sha256.as_bytes() != identity.collateral
    {
        return Err(Error::BindingMissing);
    }
    Ok(())
}

fn check_worker(
    installed: &InstalledPolicy,
    route_id: &str,
    identity: &teeport_attestation::broker::WorkerPins,
) -> Result<(), Error> {
    for (mapping, worker) in installed.policy().worker_mappings(route_id)? {
        if *worker.as_bytes() != identity.worker {
            return Err(Error::BindingMissing);
        }
        check_worker_manifest(installed.claim_mapping(mapping)?, identity)?;
    }
    Ok(())
}

/// Exact administrator-selected endpoint identity. No caller URL is accepted.
#[derive(Clone)]
pub struct RouteTarget {
    pub route: String,
    pub model: String,
    pub origin: String,
    pub evidence_path: String,
    pub inference_path: String,
    pub trust_bundle: PolicyDigest,
}

#[derive(Clone)]
pub struct AdmissionAuthority(Arc<Mutex<InstalledPolicy>>);

pub struct Acquisition {
    context: ContextId,
    identity: [u8; 32],
    challenge: Challenge,
    timing: AcquisitionTiming,
    target: RouteTarget,
    policy: PolicyDigest,
}
impl Acquisition {
    pub fn challenge(&self) -> Challenge {
        self.challenge
    }
    pub fn identity(&self) -> &[u8; 32] {
        &self.identity
    }
    pub fn target(&self) -> &RouteTarget {
        &self.target
    }
}

/// Only this module constructs an admission; no deserializer or public proof
/// constructor can mint one. Moving it into dispatch consumes it on every outcome.
///
/// ```compile_fail
/// let _: teeport_policy::AdmittedRoute = serde_json::from_str("{}").unwrap();
/// ```
/// ```compile_fail
/// fn duplicate(route: teeport_policy::AdmittedRoute) { let second = route.clone(); }
/// ```
pub struct AdmittedRoute {
    authority: AdmissionAuthority,
    context: ContextId,
    identity: [u8; 32],
    key: CanonicalPublicKey,
    target: RouteTarget,
    evidence: [u8; 32],
    policy: PolicyDigest,
    request: teeport_codec::RequestBinding,
    timing: DispatchTiming,
    execution: Duration,
}

pub struct ExecutionLease {
    authority: AdmissionAuthority,
    context: ContextId,
    policy: PolicyDigest,
    request: teeport_codec::RequestBinding,
    timing: ExecutionTiming,
}

impl AdmissionAuthority {
    pub fn new(installed: InstalledPolicy) -> Self {
        Self(Arc::new(Mutex::new(installed)))
    }
    pub fn recheck(&self) -> Result<(), Error> {
        self.0.lock().map_err(|_| Error::Invalid)?.recheck()
    }
    /// Static package-identity matching only, not evidence authentication or a
    /// route constructor. The actual admission repeats this against its findings.
    pub fn check_worker(
        &self,
        route_id: &str,
        identity: &teeport_attestation::broker::WorkerPins,
    ) -> Result<(), Error> {
        let installed = self.0.lock().map_err(|_| Error::Invalid)?;
        check_worker(&installed, route_id, identity)
    }

    pub fn target(&self, route_id: &str) -> Result<RouteTarget, Error> {
        let installed = self.0.lock().map_err(|_| Error::Invalid)?;
        let route = installed
            .policy()
            .data
            .routes
            .iter()
            .find(|route| route.id.as_str() == route_id)
            .ok_or(Error::Invalid)?;
        if installed.policy().profile() != "legacy-route-assumed-v1"
            || route.binding != "legacy-address-nonce-v1"
        {
            return Err(Error::BindingMissing);
        }
        let network = installed
            .policy()
            .data
            .network_profiles
            .iter()
            .find(|network| network.id == route.network_id)
            .ok_or(Error::Invalid)?;
        // Protocol v1 fixes operation paths. Enrolling another API contract needs
        // a versioned adapter, not a forwarding path supplied by a caller.
        let allowed = |path: &str| {
            network
                .paths
                .iter()
                .any(|entry| entry.path == path && entry.substitutions.is_empty())
        };
        if !allowed("/api/v1/tee/attestation") || !allowed("/api/v1/chat/completions") {
            return Err(Error::Invalid);
        }
        Ok(RouteTarget {
            route: route.id.as_str().to_owned(),
            model: route.model.clone(),
            origin: network.origin.clone(),
            evidence_path: "/api/v1/tee/attestation".into(),
            inference_path: "/api/v1/chat/completions".into(),
            trust_bundle: network.trust_bundle_sha256,
        })
    }

    /// Generate the challenge here: caller-provided old nonces or synthetic
    /// timestamps cannot be laundered into a fresh acquisition.
    pub fn begin(&self, permit: &RequestPermit, route_id: &str) -> Result<Acquisition, Error> {
        permit.check().map_err(|_| Error::Cancelled)?;
        let target = self.target(route_id)?;
        let mut installed = self.0.lock().map_err(|_| Error::Invalid)?;
        let (sample, _) = installed.sample_boundary()?;
        let mut nonce = [0u8; 32];
        let mut identity = [0u8; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::Invalid)?;
        OsRng
            .try_fill_bytes(&mut identity)
            .map_err(|_| Error::Invalid)?;
        let remaining = permit
            .deadline()
            .into_std()
            .saturating_duration_since(std::time::Instant::now());
        Ok(Acquisition {
            context: permit.context_id().clone(),
            identity,
            challenge: Challenge(nonce),
            target,
            policy: installed.digest(),
            timing: AcquisitionTiming {
                started: sample.elapsed.monotonic_before,
                outer_deadline: sample
                    .elapsed
                    .monotonic_after
                    .checked_add(remaining)
                    .ok_or(Error::Expired)?,
                sample,
            },
        })
    }

    /// Requires real production-root CPU authentication and complete official
    /// OS-image/replay findings. Approved references are loaded from the immutable
    /// installed snapshot; endpoint self-description cannot enroll a workload.
    pub fn admit(
        &self,
        acquisition: Acquisition,
        permit: &RequestPermit,
        selection: (&str, &teeport_codec::ProtectedTranscript),
        cpu: &VerifiedCpu,
        measurements: &MeasurementFindings,
        key: CanonicalPublicKey,
    ) -> Result<AdmittedRoute, Error> {
        let (route_id, transcript) = selection;
        permit.check().map_err(|_| Error::Cancelled)?;
        if acquisition.context != *permit.context_id() {
            return Err(Error::ContextMismatch);
        }
        let target = self.target(route_id)?;
        let mut installed = self.0.lock().map_err(|_| Error::Invalid)?;
        if acquisition.target.route != route_id || acquisition.policy != installed.digest() {
            return Err(Error::ContextMismatch);
        }
        // This profile explicitly leaves GPU state/attachment and onward serving
        // unknown. It never relabels a diagnostic helper result as GPU evidence.
        if installed.policy().profile() != "legacy-route-assumed-v1" {
            return Err(Error::BindingMissing);
        }
        let route = installed
            .policy()
            .data
            .routes
            .iter()
            .find(|route| route.id.as_str() == route_id)
            .ok_or(Error::Invalid)?;
        let limits = route.token_limits.as_ref().ok_or(Error::Invalid)?;
        let input = (transcript.encoded_bytes() as u64)
            .checked_add(1024)
            .ok_or(Error::ResourceLimit)?;
        let output = transcript.controls().max_tokens;
        if input > limits.input_tokens
            || output > limits.output_tokens
            || input
                .checked_add(output)
                .is_none_or(|total| total > limits.context_tokens)
        {
            return Err(Error::ResourceLimit);
        }
        let findings = route
            .workload_ids
            .iter()
            .find_map(|workload| {
                let binding = installed
                    .match_cpu_binding(
                        route_id,
                        permit.context_id(),
                        cpu,
                        &key,
                        acquisition.challenge,
                        None,
                    )
                    .ok()?;
                installed
                    .match_cpu_policy(route_id, workload.as_str(), cpu, measurements, binding)
                    .ok()
            })
            .ok_or(Error::BindingMissing)?;
        let identity = measurements
            .verifier_identity()
            .ok_or(Error::BindingMissing)?;
        check_worker(&installed, route_id, identity)?;
        let worker = identity.worker;
        if worker != *findings.expected_replay_verifier_sha256().as_bytes()
            || !installed
                .policy()
                .data
                .verifier_profiles
                .iter()
                .any(|verifier| {
                    verifier.id == route.intel_verifier_id
                        && *verifier.artifact_sha256.as_bytes() == worker
                })
        {
            return Err(Error::BindingMissing);
        }
        let (sample, _) = installed.sample_boundary()?;
        let limits = &installed.policy().data.limits;
        let timing_limits = TimingLimits {
            challenge: Duration::from_secs(limits.challenge_seconds),
            dispatch: Duration::from_secs(limits.admission_seconds),
            acquisition: Duration::from_secs(limits.total_verification_seconds),
            execution: Duration::from_secs(limits.execution_seconds),
            uncertainty: Duration::from_secs(limits.clock_uncertainty_seconds),
        };
        let claims = cpu.claims();
        let validity = ValidityWindow {
            not_before: installed
                .policy()
                .data
                .not_before
                .0
                .max(Duration::from_secs(
                    claims
                        .latest_issue_date
                        .max(claims.qe_iden_latest_issue_date),
                )),
            expires: installed
                .policy()
                .data
                .expires_at
                .0
                .min(Duration::from_secs(
                    claims
                        .earliest_expiration_date
                        .min(claims.qe_iden_earliest_expiration_date),
                )),
        };
        let timing = DispatchTiming::evaluate(acquisition.timing, sample, validity, timing_limits)?;
        Ok(AdmittedRoute {
            authority: self.clone(),
            context: acquisition.context,
            identity: acquisition.identity,
            key,
            target,
            evidence: findings.binding().quote_sha256(),
            policy: installed.digest(),
            request: transcript.request_binding(),
            timing,
            execution: timing_limits.execution,
        })
    }
}

impl AdmittedRoute {
    pub fn target(&self) -> &RouteTarget {
        &self.target
    }
    pub fn key(&self) -> &CanonicalPublicKey {
        &self.key
    }
    pub fn evidence_sha256(&self) -> &[u8; 32] {
        &self.evidence
    }

    /// Must run at the actual first-send boundary, after connection establishment.
    /// The immutable credential context and exact prepared key/model are checked.
    pub fn dispatch(
        self,
        permit: &RequestPermit,
        identity: &[u8; 32],
        model: &str,
        key: &CanonicalPublicKey,
        request: &teeport_codec::RequestBinding,
    ) -> Result<ExecutionLease, Error> {
        permit.check().map_err(|_| Error::Cancelled)?;
        if self.context != *permit.context_id()
            || self.identity != *identity
            || self.target.model != model
            || self.key != *key
            || self.request != *request
        {
            return Err(Error::ContextMismatch);
        }
        let mut installed = self.authority.0.lock().map_err(|_| Error::Invalid)?;
        if installed.digest() != self.policy {
            return Err(Error::Rollback);
        }
        let (sample, _) = installed.sample_boundary()?;
        let timing = self.timing.start(sample, self.execution)?;
        drop(installed);
        Ok(ExecutionLease {
            authority: self.authority,
            context: self.context,
            policy: self.policy,
            request: self.request,
            timing,
        })
    }
}

impl ExecutionLease {
    pub fn deadline(&self) -> Duration {
        self.timing.deadline()
    }
    /// Consume after complete decryption, semantic validation and serialization,
    /// immediately before writing any local response byte.
    pub fn release(
        self,
        permit: &RequestPermit,
        request: &teeport_codec::RequestBinding,
    ) -> Result<(), Error> {
        self.check_response(permit, request)
    }
    pub fn check_response(
        &self,
        permit: &RequestPermit,
        request: &teeport_codec::RequestBinding,
    ) -> Result<(), Error> {
        if self.request != *request {
            return Err(Error::ContextMismatch);
        }
        self.check(permit)
    }
    pub fn check(&self, permit: &RequestPermit) -> Result<(), Error> {
        permit.check().map_err(|_| Error::Cancelled)?;
        if self.context != *permit.context_id() {
            return Err(Error::ContextMismatch);
        }
        let mut installed = self.authority.0.lock().map_err(|_| Error::Invalid)?;
        if installed.digest() != self.policy {
            return Err(Error::Rollback);
        }
        let (sample, _) = installed.sample_boundary()?;
        self.timing.check(sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn every_authenticated_worker_package_pin_is_required_and_closed() {
        let identity = teeport_attestation::broker::WorkerPins {
            launcher: [1; 32],
            worker: [2; 32],
            launcher_config: [3; 32],
            configuration: [4; 32],
            collateral: [5; 32],
        };
        let manifest = json!({
            "schema":"teeport.worker-manifest.v1",
            "launcher_sha256":hex::encode(identity.launcher),
            "worker_sha256":hex::encode(identity.worker),
            "launcher_config_sha256":hex::encode(identity.launcher_config),
            "configuration_sha256":hex::encode(identity.configuration),
            "collateral_sha256":hex::encode(identity.collateral)
        });
        assert!(check_worker_manifest(&serde_json::to_vec(&manifest).unwrap(), &identity).is_ok());
        for field in [
            "launcher_sha256",
            "worker_sha256",
            "launcher_config_sha256",
            "configuration_sha256",
            "collateral_sha256",
        ] {
            let mut altered = manifest.clone();
            altered[field] = json!("ff".repeat(32));
            assert!(
                check_worker_manifest(&serde_json::to_vec(&altered).unwrap(), &identity).is_err()
            );
            altered.as_object_mut().unwrap().remove(field);
            assert!(
                check_worker_manifest(&serde_json::to_vec(&altered).unwrap(), &identity).is_err()
            );
        }
        let mut extended = manifest.clone();
        extended["verified"] = json!(true);
        assert!(check_worker_manifest(&serde_json::to_vec(&extended).unwrap(), &identity).is_err());
        let text = serde_json::to_string(&manifest).unwrap();
        let duplicate = format!("{{\"schema\":\"teeport.worker-manifest.v1\",{}", &text[1..]);
        assert!(check_worker_manifest(duplicate.as_bytes(), &identity).is_err());
    }
}
