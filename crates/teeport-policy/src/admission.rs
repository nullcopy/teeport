//! Single-use production admission. Diagnostics and parsed JSON cannot enter here.
use crate::{
    timing::{AcquisitionTiming, DispatchTiming, ExecutionTiming, TimingLimits, ValidityWindow},
    ArtifactKind, Error, InstalledPolicy, PolicyDigest,
};
use rand_core::{OsRng, RngCore};
use std::time::Duration;
use teeport_attestation::{boot::MeasurementFindings, gpu::VerifiedGpu, VerifiedCpu};
use teeport_codec::ProtectedTranscript;
use teeport_crypto::{CanonicalPublicKey, Challenge};
use teeport_provider::{PendingGeneration, ReasoningChannel};
use teeport_runtime::{ContextId, RequestPermit};

/// Public route metadata comes exclusively from installed administrator policy.
pub struct RoutePlan {
    pub id: String,
    pub model: String,
    pub origin: String,
    pub evidence_path: String,
    pub inference_path: String,
    pub tls_roots_sha256: PolicyDigest,
    pub gpu_trust_sha256: PolicyDigest,
    pub gpu_mapping_sha256: PolicyDigest,
    pub declared_serving_gpu_count: usize,
    pub quote_framing: teeport_attestation::QuoteFraming,
    pub gpu_adapter: crate::GpuAdapter,
    pub execution_seconds: u64,
}
pub struct AdmissionChallenge {
    route: String,
    context: ContextId,
    nonce: Challenge,
    credential_context: [u8; 32],
    policy: PolicyDigest,
    profile: String,
    timing: AcquisitionTiming,
    credential_bound: bool,
}
impl AdmissionChallenge {
    pub fn nonce(&self) -> Challenge {
        self.nonce
    }
    pub fn credential_context(&self) -> &[u8; 32] {
        &self.credential_context
    }
    /// One immutable credential-bearing acquisition context may claim this nonce.
    /// A failed acquisition requires a new challenge, never credential rebinding.
    pub fn claim_credential_context(&mut self) -> Result<[u8; 32], Error> {
        if self.credential_bound {
            return Err(Error::ContextMismatch);
        }
        self.credential_bound = true;
        Ok(self.credential_context)
    }
}

/// No public constructor, cloning, serde, or formatting; one request and one send.
pub struct AdmittedRoute {
    route: String,
    model: String,
    origin: String,
    path: String,
    key: CanonicalPublicKey,
    context: ContextId,
    credential_context: [u8; 32],
    policy: PolicyDigest,
    epoch: u64,
    profile: String,
    challenge: Challenge,
    timing: DispatchTiming,
    token_limits: crate::schema::TokenLimits,
}
pub struct SealedAdmission {
    admitted: AdmittedRoute,
    pending: PendingGeneration,
}
pub struct InFlightLease {
    route: String,
    context: ContextId,
    credential_context: [u8; 32],
    policy: PolicyDigest,
    epoch: u64,
    profile: String,
    challenge: Challenge,
    timing: ExecutionTiming,
}
pub struct DispatchObservation {
    lease: InFlightLease,
    key: CanonicalPublicKey,
    model: String,
    origin: String,
    path: String,
}
pub struct AdmissionEvidence<'a> {
    pub key: CanonicalPublicKey,
    pub cpu: &'a VerifiedCpu,
    pub boot: &'a MeasurementFindings,
    pub gpu: &'a VerifiedGpu,
    pub execution: &'a VerifierExecution,
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkerManifest {
    schema: String,
    pub launcher_sha256: PolicyDigest,
    pub worker_sha256: PolicyDigest,
    pub launcher_config_sha256: PolicyDigest,
    pub configuration_sha256: PolicyDigest,
    pub collateral_sha256: PolicyDigest,
}
impl WorkerManifest {
    pub fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let manifest: Self = crate::decode(bytes)?;
        if manifest.schema != "teeport.worker-manifest.v1" {
            return Err(Error::Invalid);
        }
        Ok(manifest)
    }
    pub fn check_static(
        &self,
        launcher: PolicyDigest,
        worker: PolicyDigest,
        configuration: PolicyDigest,
        collateral: Option<PolicyDigest>,
    ) -> Result<(), Error> {
        if self.launcher_sha256 != launcher
            || self.worker_sha256 != worker
            || self.configuration_sha256 != configuration
            || self.launcher_config_sha256 != configuration
            || collateral.is_some_and(|pin| pin != self.collateral_sha256)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
impl crate::Policy {
    /// Static administrator references only, never verifier success or admission.
    pub fn worker_manifest_digests(&self, route_id: &str) -> Result<Vec<PolicyDigest>, Error> {
        let route = self
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == route_id)
            .ok_or(Error::Invalid)?;
        [&route.intel_verifier_id, &route.measured_boot_verifier_id]
            .into_iter()
            .map(|id| {
                self.data
                    .verifier_profiles
                    .iter()
                    .find(|v| &v.id == id)
                    .map(|v| v.claim_mapping_sha256)
                    .ok_or(Error::Invalid)
            })
            .collect()
    }
}
/// Actual immutable running verifier binary identity, not an expected policy pin.
pub struct VerifierExecution {
    digest: PolicyDigest,
    boot: PolicyDigest,
    launcher: PolicyDigest,
    configuration: PolicyDigest,
    policy: PolicyDigest,
}

impl InstalledPolicy {
    /// Authenticate the actual in-process verifier executable from the running
    /// process, not a caller-supplied executable path or expected hash.
    pub fn bind_running_verifier(
        &self,
        boot: &teeport_attestation::broker::BootBroker,
    ) -> Result<VerifierExecution, Error> {
        let path = std::env::current_exe().map_err(|_| Error::FileUntrusted)?;
        if !path.to_str().is_some_and(crate::schema::store_path) {
            return Err(Error::FileUntrusted);
        }
        let bytes = Self::read_public(&path, 64 * 1024 * 1024)?;
        let digest = PolicyDigest::hash_artifact(&bytes, 64 * 1024 * 1024)?;
        Ok(VerifierExecution {
            digest,
            boot: hex::encode(boot.worker_sha256().map_err(|_| Error::FileUntrusted)?).parse()?,
            launcher: hex::encode(boot.launcher_sha256().map_err(|_| Error::FileUntrusted)?)
                .parse()?,
            configuration: hex::encode(
                boot.configuration_sha256()
                    .map_err(|_| Error::FileUntrusted)?,
            )
            .parse()?,
            policy: self.digest(),
        })
    }
    pub fn validate_execution(
        &self,
        route_id: &str,
        execution: &VerifierExecution,
        collateral: Option<PolicyDigest>,
    ) -> Result<(), Error> {
        self.worker_manifests(route_id, execution, None, collateral)?;
        let route = self
            .policy()
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == route_id)
            .ok_or(Error::Invalid)?;
        for (id, expected) in [
            (&route.intel_verifier_id, execution.digest),
            (&route.measured_boot_verifier_id, execution.boot),
        ] {
            let verifier = self
                .policy()
                .data
                .verifier_profiles
                .iter()
                .find(|v| &v.id == id)
                .ok_or(Error::Invalid)?;
            if verifier.artifact_sha256 != expected {
                return Err(Error::Invalid);
            }
        }
        let gpu = self.policy().gpu_verifier_spec(route_id)?;
        if gpu.adapter == crate::GpuAdapter::SignedNras && gpu.artifact_sha256 != execution.digest {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn worker_manifests(
        &self,
        route_id: &str,
        execution: &VerifierExecution,
        invocation: Option<&teeport_attestation::broker::InvocationIdentity>,
        collateral: Option<PolicyDigest>,
    ) -> Result<(), Error> {
        let route = self
            .policy()
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == route_id)
            .ok_or(Error::Invalid)?;
        for id in [&route.intel_verifier_id, &route.measured_boot_verifier_id] {
            let verifier = self
                .policy()
                .data
                .verifier_profiles
                .iter()
                .find(|v| &v.id == id)
                .ok_or(Error::Invalid)?;
            let manifest = WorkerManifest::parse(
                self.artifact(ArtifactKind::ClaimMapping, verifier.claim_mapping_sha256)?,
            )?;
            manifest.check_static(
                execution.launcher,
                execution.boot,
                execution.configuration,
                collateral,
            )?;
            if let Some(actual) = invocation {
                if manifest.launcher_sha256.as_bytes() != &actual.launcher_sha256()
                    || manifest.worker_sha256.as_bytes() != &actual.worker_sha256()
                    || manifest.configuration_sha256.as_bytes() != &actual.configuration_sha256()
                    || manifest.launcher_config_sha256.as_bytes()
                        != &actual.launcher_config_sha256()
                    || manifest.collateral_sha256.as_bytes() != &actual.collateral_sha256()
                {
                    return Err(Error::BindingMissing);
                }
            }
        }
        Ok(())
    }
    pub fn route_plan(&self, route_id: &str) -> Result<RoutePlan, Error> {
        let d = &self.policy().data;
        let route = d
            .routes
            .iter()
            .find(|r| r.id.as_str() == route_id)
            .ok_or(Error::Invalid)?;
        let network = d
            .network_profiles
            .iter()
            .find(|n| n.id == route.network_id)
            .ok_or(Error::Invalid)?;
        let exact = |suffix: &str| {
            let found = network
                .paths
                .iter()
                .filter(|p| p.substitutions.is_empty() && p.path.ends_with(suffix))
                .map(|p| p.path.clone())
                .collect::<Vec<_>>();
            if found.len() == 1 {
                Ok(found[0].clone())
            } else {
                Err(Error::Invalid)
            }
        };
        let gpu = d
            .verifier_profiles
            .iter()
            .find(|v| v.id == route.gpu_verifier_id)
            .ok_or(Error::Invalid)?;
        let workload = d
            .workloads
            .iter()
            .find(|w| route.workload_ids.contains(&w.id))
            .ok_or(Error::Invalid)?;
        let profile = self.measurement_profile(workload.measurement_profile_sha256)?;
        Ok(RoutePlan {
            id: route_id.to_owned(),
            model: route.model.clone(),
            origin: network.origin.clone(),
            evidence_path: exact("/tee/attestation")?,
            inference_path: exact("/chat/completions")?,
            tls_roots_sha256: network.trust_bundle_sha256,
            gpu_trust_sha256: gpu.trust_bundle_sha256,
            gpu_mapping_sha256: gpu.claim_mapping_sha256,
            declared_serving_gpu_count: route
                .serving_devices
                .as_ref()
                .map_or(profile.expected_gpu_count, |devices| devices.gpu_count)
                as usize,
            quote_framing: route.quote_framing,
            gpu_adapter: self.policy().gpu_verifier_spec(route_id)?.adapter,
            execution_seconds: d.limits.execution_seconds,
        })
    }

    /// Mint the fresh challenge locally. The request permit supplies the immutable
    /// outer deadline and opaque request/credential partition.
    pub fn begin_admission(
        &mut self,
        route_id: &str,
        permit: &RequestPermit,
    ) -> Result<AdmissionChallenge, Error> {
        permit.check().map_err(|_| Error::Cancelled)?;
        self.route_plan(route_id)?;
        let (sample, _) = self.sample_boundary()?;
        let mut nonce = [0; 32];
        let mut credential_context = [0; 32];
        OsRng
            .try_fill_bytes(&mut nonce)
            .map_err(|_| Error::ResourceLimit)?;
        OsRng
            .try_fill_bytes(&mut credential_context)
            .map_err(|_| Error::ResourceLimit)?;
        let remaining = permit
            .deadline()
            .saturating_duration_since(tokio::time::Instant::now());
        let outer_deadline = sample
            .elapsed
            .monotonic_before
            .checked_add(remaining)
            .ok_or(Error::Expired)?;
        Ok(AdmissionChallenge {
            route: route_id.to_owned(),
            context: permit.context_id().clone(),
            nonce: Challenge(nonce),
            credential_context,
            policy: self.digest(),
            profile: self.policy().profile().to_owned(),
            timing: AcquisitionTiming {
                started: sample.elapsed.monotonic_before,
                sample,
                outer_deadline,
            },
            credential_bound: false,
        })
    }

    /// Fresh genuine CPU, complete official boot/replay and complete signed GPU
    /// appraisal are mandatory. Only the named limited profile permits the two
    /// serving-path unknowns; strict-profile route admission remains unavailable.
    pub fn admit(
        &mut self,
        request: AdmissionChallenge,
        permit: &RequestPermit,
        evidence: AdmissionEvidence<'_>,
    ) -> Result<AdmittedRoute, Error> {
        let AdmissionEvidence {
            key,
            cpu,
            boot,
            gpu,
            execution,
        } = evidence;
        permit.check().map_err(|_| Error::Cancelled)?;
        if request.context != *permit.context_id()
            || request.policy != self.digest()
            || request.profile != self.policy().profile()
            || execution.policy != self.digest()
            || !request.credential_bound
        {
            return Err(Error::ContextMismatch);
        }
        let plan = self.route_plan(&request.route)?;
        self.worker_manifests(
            &request.route,
            execution,
            Some(boot.worker_invocation().ok_or(Error::BindingMissing)?),
            None,
        )?;
        let route = self
            .policy()
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == request.route)
            .ok_or(Error::Invalid)?;
        let token_limits = route.token_limits.ok_or(Error::Invalid)?;
        for id in [&route.intel_verifier_id, &route.measured_boot_verifier_id] {
            let verifier = self
                .policy()
                .data
                .verifier_profiles
                .iter()
                .find(|v| &v.id == id)
                .ok_or(Error::Invalid)?;
            let expected = if id == &route.measured_boot_verifier_id {
                execution.boot
            } else {
                execution.digest
            };
            if verifier.artifact_sha256 != expected {
                return Err(Error::BindingMissing);
            }
        }
        if self.policy().profile() != "legacy-operator-trusted-route-v1" {
            return Err(Error::BindingMissing);
        }
        let binding = self
            .match_cpu_binding(
                &request.route,
                &request.context,
                cpu,
                &key,
                request.nonce,
                None,
            )
            .map_err(|_| Error::BindingMissing)?;
        let workload_ids = self
            .policy()
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == request.route)
            .ok_or(Error::Invalid)?
            .workload_ids
            .clone();
        // Binding is noncloneable. Recompute against the same authenticated CPU
        // for each independently approved workload rather than accepting discovery.
        let mut matched = None;
        for id in workload_ids {
            let b = self
                .match_cpu_binding(
                    &request.route,
                    &request.context,
                    cpu,
                    &key,
                    request.nonce,
                    None,
                )
                .map_err(|_| Error::BindingMissing)?;
            if let Ok(finding) = self.match_cpu_policy(&request.route, id.as_str(), cpu, boot, b) {
                matched = Some(finding);
                break;
            }
        }
        let matched = matched.ok_or(Error::BindingMissing)?;
        let spec = self.policy().gpu_verifier_spec(&request.route)?;
        match (spec.adapter, gpu.local_identity()) {
            (crate::GpuAdapter::SignedNras, None) if spec.artifact_sha256 == execution.digest => (),
            (crate::GpuAdapter::LocalNvat, Some(actual)) => {
                let manifest = teeport_attestation::gpu::LocalGpuManifest::parse(
                    self.artifact(ArtifactKind::ClaimMapping, spec.mapping_sha256)?,
                )
                .map_err(|_| Error::BindingMissing)?;
                if actual.helper_sha256() != *spec.artifact_sha256.as_bytes()
                    || actual.helper_sha256() != *manifest.worker_sha256.as_bytes()
                    || actual.configuration_sha256() != *manifest.configuration_sha256.as_bytes()
                    || actual.appraisal_policy_sha256()
                        != *manifest.appraisal_policy_sha256.as_bytes()
                {
                    return Err(Error::BindingMissing);
                }
            }
            _ => return Err(Error::BindingMissing),
        }
        if !binding.matches_request(permit.context_id(), &key, request.nonce, None)
            || gpu.nonce() != &request.nonce.0
            || gpu.device_count() != plan.declared_serving_gpu_count
            || gpu.trust_sha256() != *plan.gpu_trust_sha256.as_bytes()
            || gpu.mapping_sha256() != *plan.gpu_mapping_sha256.as_bytes()
        {
            return Err(Error::BindingMissing);
        }
        let (current, _) = self.sample_boundary()?;
        let claims = cpu.claims();
        let [gpu_from, gpu_until] = gpu.validity();
        let workload = self
            .policy()
            .data
            .workloads
            .iter()
            .find(|w| w.id.as_str() == matched.workload_id())
            .ok_or(Error::Invalid)?;
        let custody = crate::profiles::observed_custody(self.artifact(
            ArtifactKind::KeyCustodyProfile,
            workload.key_custody_profile_sha256,
        )?)?;
        // No authenticated KMS runtime-path proof is currently available.
        if !custody.allowed_kms_roots.is_empty() {
            return Err(Error::BindingMissing);
        }
        current
            .assess(Some(&request.timing.sample))
            .map_err(|_| Error::TimeUntrusted)?;
        let validity = ValidityWindow {
            not_before: Duration::from_secs(
                claims
                    .latest_issue_date
                    .max(claims.qe_iden_latest_issue_date)
                    .max(gpu_from),
            ),
            expires: Duration::from_secs(
                claims
                    .earliest_expiration_date
                    .min(claims.qe_iden_earliest_expiration_date)
                    .min(gpu_until),
            )
            .min(self.policy().data.expires_at.0),
        };
        let limits = &self.policy().data.limits;
        let timing = DispatchTiming::evaluate_observed_use(
            request.timing,
            current,
            validity,
            TimingLimits {
                challenge: Duration::from_secs(limits.challenge_seconds),
                dispatch: Duration::from_secs(limits.admission_seconds),
                acquisition: Duration::from_secs(limits.total_verification_seconds),
                execution: Duration::from_secs(limits.execution_seconds),
                uncertainty: Duration::from_secs(limits.clock_uncertainty_seconds),
            },
            Duration::from_secs(custody.maximum_observed_key_use_seconds),
        )?;
        Ok(AdmittedRoute {
            route: request.route,
            model: plan.model,
            origin: plan.origin,
            path: plan.inference_path,
            key,
            context: request.context,
            credential_context: request.credential_context,
            policy: self.digest(),
            epoch: self.policy().epoch(),
            profile: request.profile,
            challenge: request.nonce,
            timing,
            token_limits,
        })
    }

    /// Called after connection/TLS setup immediately before the single send.
    pub fn dispatch(
        &mut self,
        sealed: SealedAdmission,
        permit: &RequestPermit,
        credential_context: &[u8; 32],
    ) -> Result<(PendingGeneration, InFlightLease), Error> {
        let observation = self.observe_dispatch(&sealed, permit, credential_context)?;
        sealed.commit_write(observation)
    }

    /// Fresh observations are discarded on Pending. Only the transport's first
    /// accepted write consumes the sealed route and its observed fixed lease.
    pub fn observe_dispatch(
        &mut self,
        sealed: &SealedAdmission,
        permit: &RequestPermit,
        credential_context: &[u8; 32],
    ) -> Result<DispatchObservation, Error> {
        let a = &sealed.admitted;
        let pending = &sealed.pending;
        permit.check().map_err(|_| Error::Cancelled)?;
        if a.context != *permit.context_id()
            || a.credential_context != *credential_context
            || a.policy != self.digest()
            || a.epoch != self.policy().epoch()
            || a.profile != self.policy().profile()
            || pending.request().headers().unauthenticated_recipient() != &a.key
        {
            return Err(Error::ContextMismatch);
        }
        let plan = self.route_plan(&a.route)?;
        let token_limits = self
            .policy()
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == a.route)
            .and_then(|r| r.token_limits)
            .ok_or(Error::Invalid)?;
        sealed.check_token_budget(token_limits)?;
        if plan.model != a.model || plan.origin != a.origin || plan.inference_path != a.path {
            return Err(Error::ContextMismatch);
        }
        let (sample, _) = self.sample_boundary()?;
        let timing = a.timing.observe_start(
            sample,
            Duration::from_secs(self.policy().data.limits.execution_seconds),
        )?;
        Ok(DispatchObservation {
            key: a.key.clone(),
            model: a.model.clone(),
            origin: a.origin.clone(),
            path: a.path.clone(),
            lease: InFlightLease {
                route: a.route.clone(),
                context: a.context.clone(),
                credential_context: a.credential_context,
                policy: a.policy,
                epoch: a.epoch,
                profile: a.profile.clone(),
                challenge: a.challenge,
                timing,
            },
        })
    }

    pub fn release(
        &mut self,
        lease: &InFlightLease,
        permit: &RequestPermit,
        credential_context: &[u8; 32],
    ) -> Result<(), Error> {
        permit.check().map_err(|_| Error::Cancelled)?;
        if lease.context != *permit.context_id()
            || lease.credential_context != *credential_context
            || lease.policy != self.digest()
            || lease.epoch != self.policy().epoch()
            || lease.profile != self.policy().profile()
        {
            return Err(Error::ContextMismatch);
        }
        self.route_plan(&lease.route)?;
        let (sample, _) = self.sample_boundary()?;
        lease.timing.check(sample)
    }
}

impl AdmittedRoute {
    pub fn seal(
        self,
        transcript: ProtectedTranscript,
        limits: teeport_foundation::limits::Limits,
        reasoning: ReasoningChannel,
    ) -> Result<SealedAdmission, Error> {
        self.token_limits
            .check(transcript.encoded_bytes(), transcript.controls().max_tokens)?;
        let pending =
            teeport_provider::prepare(transcript, &self.key, &self.model, limits, reasoning)
                .map_err(|_| Error::ResourceLimit)?;
        Ok(SealedAdmission {
            admitted: self,
            pending,
        })
    }
}
impl SealedAdmission {
    fn check_token_budget(&self, token_limits: crate::schema::TokenLimits) -> Result<(), Error> {
        if token_limits != self.admitted.token_limits {
            return Err(Error::ContextMismatch);
        }
        let (encoded_bytes, max_tokens) = self.pending.token_budget();
        token_limits.check(encoded_bytes, max_tokens)
    }

    pub fn request(&self) -> &teeport_provider::PreparedLegacyRequest {
        self.pending.request()
    }
    pub fn commit_write(
        self,
        observation: DispatchObservation,
    ) -> Result<(PendingGeneration, InFlightLease), Error> {
        let a = self.admitted;
        let lease = observation.lease;
        if a.key != observation.key
            || a.model != observation.model
            || a.origin != observation.origin
            || a.path != observation.path
            || a.context != lease.context
            || a.policy != lease.policy
            || a.epoch != lease.epoch
            || a.credential_context != lease.credential_context
            || a.challenge != lease.challenge
            || a.profile != lease.profile
        {
            return Err(Error::ContextMismatch);
        }
        Ok((self.pending, lease))
    }
    pub fn origin(&self) -> &str {
        &self.admitted.origin
    }
    pub fn path(&self) -> &str {
        &self.admitted.path
    }
    pub fn credential_context(&self) -> &[u8; 32] {
        &self.admitted.credential_context
    }
}
impl InFlightLease {
    /// Conservative Tokio deadline from the original host monotonic lease.
    /// This is a bound, not release authorization; live policy checks still run.
    pub fn deadline(&self) -> Result<tokio::time::Instant, Error> {
        let before = tokio::time::Instant::now();
        let current =
            teeport_foundation::clock::sample_clock().map_err(|_| Error::TimeUntrusted)?;
        self.timing.check(current)?;
        let remaining = self
            .timing
            .deadline()
            .checked_sub(current.elapsed.monotonic_after)
            .ok_or(Error::Expired)?;
        before.checked_add(remaining).ok_or(Error::Expired)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn policy_token_budget_checks_each_ceiling_and_checked_arithmetic() {
        let policy = crate::Policy::parse(
            &serde_json::to_vec(&crate::schema::tests::limited_value()).unwrap(),
        )
        .unwrap();
        let limits = policy.data.routes[0].token_limits.unwrap();
        assert!(limits.check(1000, 8192).is_ok());
        assert!(limits.check(1000, 8193).is_err());
        assert!(limits.check(24576 - 256, 8192).is_ok());
        assert!(limits.check(24576 - 256 + 1, 8192).is_err());
        let mut context = limits;
        context.context_tokens -= 1;
        assert!(context.check(24576 - 256, 8192).is_err());
        assert!(limits.check(usize::MAX, u64::MAX).is_err());
    }

    /// Only test-local route construction; no hardware findings or production
    /// authorization are fabricated. The no-tool transcript uses the real codec.
    #[tokio::test]
    #[ignore = "requires immutable schema helper paths TEEPORT_TEST_SCHEMA_LAUNCHER and TEEPORT_TEST_SCHEMA_WORKER"]
    async fn protected_transcript_policy_limits_gate_seal_and_dispatch() {
        use teeport_foundation::clock::{ClockSample, ElapsedWindow, KernelClockStatus};
        use teeport_foundation::limits::Limits;
        let worker = teeport_schema::SchemaWorker::new(
            std::env::var_os("TEEPORT_TEST_SCHEMA_LAUNCHER")
                .unwrap()
                .into(),
            std::env::var_os("TEEPORT_TEST_SCHEMA_WORKER")
                .unwrap()
                .into(),
        )
        .unwrap();
        let mut value = crate::schema::tests::limited_value();
        value["routes"][0]["token_limits"] = json!({
            "context_tokens":8000,"input_tokens":6000,"output_tokens":128,
            "token_estimator":"utf8-bytes-v1"
        });
        let policy = crate::Policy::parse(&serde_json::to_vec(&value).unwrap()).unwrap();
        let approved = policy.data.routes[0].token_limits.unwrap();
        let runtime =
            teeport_runtime::Runtime::new(Limits::default(), 2_147_483_648, 536_870_912).unwrap();
        let permit = runtime
            .reserve()
            .unwrap()
            .body_received()
            .unwrap()
            .acquire()
            .await
            .unwrap();
        let key = teeport_crypto::ReplyKey::generate().unwrap().public_key();
        let sample = ClockSample {
            utc_before: Duration::from_secs(1000),
            utc: Duration::from_secs(1000),
            elapsed: ElapsedWindow {
                monotonic_before: Duration::ZERO,
                monotonic_after: Duration::ZERO,
                boottime_before: Duration::ZERO,
                boottime_after: Duration::ZERO,
            },
            kernel: KernelClockStatus {
                state: 0,
                flags: 0,
                maxerror_micros: 0,
            },
        };
        let admitted = |token_limits| AdmittedRoute {
            route: "route".into(),
            model: "model".into(),
            origin: "https://api.example.com".into(),
            path: "/v1/chat/completions".into(),
            key: key.clone(),
            context: permit.context_id().clone(),
            credential_context: [1; 32],
            policy: "1".repeat(64).parse().unwrap(),
            epoch: 1,
            profile: "legacy-operator-trusted-route-v1".into(),
            challenge: Challenge([2; 32]),
            timing: DispatchTiming::evaluate(
                crate::timing::AcquisitionTiming {
                    started: Duration::ZERO,
                    sample,
                    outer_deadline: Duration::from_secs(180),
                },
                sample,
                crate::timing::ValidityWindow {
                    not_before: Duration::from_secs(900),
                    expires: Duration::from_secs(1400),
                },
                TimingLimits {
                    challenge: Duration::from_secs(60),
                    dispatch: Duration::from_secs(60),
                    acquisition: Duration::from_secs(30),
                    execution: Duration::from_secs(180),
                    uncertainty: Duration::from_secs(30),
                },
            )
            .unwrap(),
            token_limits,
        };
        let transcript = |max_tokens| {
            let mut value = json!({
                "model":"alias","messages":[{"role":"user","content":"é\n\""}],
                "max_tokens": max_tokens
            });
            if max_tokens == 0 {
                value.as_object_mut().unwrap().remove("max_tokens");
            }
            teeport_codec::ValidatedRequest::parse(
                &serde_json::to_vec(&value).unwrap(),
                Limits::default(), // caller codec caps deliberately exceed policy
            )
            .unwrap()
            .prepare(&worker)
            .unwrap()
        };
        let sealed = admitted(approved)
            .seal(
                transcript(128),
                Limits::default(),
                ReasoningChannel::Disabled,
            )
            .unwrap();
        assert!(sealed.check_token_budget(approved).is_ok());
        assert_eq!(sealed.pending.token_budget().1, 128);
        let mut changed_policy = approved;
        changed_policy.output_tokens += 1;
        assert!(matches!(
            sealed.check_token_budget(changed_policy),
            Err(Error::ContextMismatch)
        ));
        assert!(matches!(
            admitted(approved).seal(
                transcript(129),
                Limits::default(),
                ReasoningChannel::Disabled
            ),
            Err(Error::ResourceLimit)
        ));
        assert_eq!(
            transcript(0).controls().max_tokens,
            Limits::default().default_output_tokens
        );
        assert!(matches!(
            admitted(approved).seal(transcript(0), Limits::default(), ReasoningChannel::Disabled,),
            Err(Error::ResourceLimit)
        ));
        let encoded_bytes = transcript(128).encoded_bytes();
        for field in ["input", "context"] {
            let mut tight = approved;
            let input = u64::try_from(encoded_bytes).unwrap() + 256;
            match field {
                "input" => tight.input_tokens = input - 1,
                _ => tight.context_tokens = input + 128 - 1,
            }
            assert!(matches!(
                admitted(tight).seal(
                    transcript(128),
                    Limits::default(),
                    ReasoningChannel::Disabled
                ),
                Err(Error::ResourceLimit)
            ));
        }
        // A deliberately bypassed test-only seal still fails the real dispatch
        // budget check, which reads the retained transcript rather than metadata.
        let bypass = SealedAdmission {
            admitted: admitted(approved),
            pending: teeport_provider::prepare(
                transcript(129),
                &key,
                "model",
                Limits::default(),
                ReasoningChannel::Disabled,
            )
            .unwrap(),
        };
        assert!(matches!(
            bypass.check_token_budget(approved),
            Err(Error::ResourceLimit)
        ));
    }

    #[test]
    fn complete_worker_invocation_manifest_is_closed_and_every_pin_is_checked() {
        let value = serde_json::json!({"schema":"teeport.worker-manifest.v1",
            "launcher_sha256":"1".repeat(64),"worker_sha256":"2".repeat(64),
            "launcher_config_sha256":"3".repeat(64),"configuration_sha256":"3".repeat(64),
            "collateral_sha256":"4".repeat(64)});
        let pins = ["1", "2", "3", "4"].map(|s| s.repeat(64).parse::<PolicyDigest>().unwrap());
        let parse = |v: &serde_json::Value| WorkerManifest::parse(&serde_json::to_vec(v).unwrap());
        assert!(parse(&value)
            .unwrap()
            .check_static(pins[0], pins[1], pins[2], Some(pins[3]))
            .is_ok());
        for key in value.as_object().unwrap().keys() {
            let mut missing = value.clone();
            missing.as_object_mut().unwrap().remove(key);
            assert!(parse(&missing).is_err());
            let mut changed = value.clone();
            changed[key] = serde_json::json!("5".repeat(64));
            let result = parse(&changed)
                .and_then(|m| m.check_static(pins[0], pins[1], pins[2], Some(pins[3])));
            assert!(result.is_err(), "{key}");
        }
        let mut unknown = value.clone();
        unknown["accept_diagnostic"] = serde_json::json!(true);
        assert!(parse(&unknown).is_err());
        let bytes = serde_json::to_string(&value).unwrap();
        let duplicate = format!(
            "{{\"schema\":\"teeport.worker-manifest.v1\",{}",
            &bytes[1..]
        );
        assert!(WorkerManifest::parse(duplicate.as_bytes()).is_err());
    }
}
