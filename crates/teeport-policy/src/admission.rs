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
    pub expected_gpu_count: usize,
}
pub struct AdmissionChallenge {
    route: String,
    context: ContextId,
    nonce: Challenge,
    credential_context: [u8; 32],
    policy: PolicyDigest,
    profile: String,
    timing: AcquisitionTiming,
}
impl AdmissionChallenge {
    pub fn nonce(&self) -> Challenge {
        self.nonce
    }
    pub fn credential_context(&self) -> &[u8; 32] {
        &self.credential_context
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
    timing: DispatchTiming,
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
    timing: ExecutionTiming,
}
/// Actual immutable running verifier binary identity, not an expected policy pin.
pub struct VerifierExecution {
    digest: PolicyDigest,
    policy: PolicyDigest,
}

impl InstalledPolicy {
    /// Authenticate the actual in-process verifier executable from the running
    /// process, not a caller-supplied executable path or expected hash.
    pub fn bind_running_verifier(&self) -> Result<VerifierExecution, Error> {
        let path = std::env::current_exe().map_err(|_| Error::FileUntrusted)?;
        if !path.to_str().is_some_and(crate::schema::store_path) {
            return Err(Error::FileUntrusted);
        }
        let bytes = Self::read_public(&path, 64 * 1024 * 1024)?;
        let digest = PolicyDigest::hash(&bytes)?;
        Ok(VerifierExecution {
            digest,
            policy: self.digest(),
        })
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
            expected_gpu_count: profile.expected_gpu_count as usize,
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
        })
    }

    /// Fresh genuine CPU, complete official boot/replay and complete signed GPU
    /// appraisal are mandatory. Only the named limited profile permits the two
    /// serving-path unknowns; strict-profile route admission remains unavailable.
    pub fn admit(
        &mut self,
        request: AdmissionChallenge,
        permit: &RequestPermit,
        key: CanonicalPublicKey,
        cpu: &VerifiedCpu,
        boot: &MeasurementFindings,
        gpu: &VerifiedGpu,
        execution: &VerifierExecution,
    ) -> Result<AdmittedRoute, Error> {
        permit.check().map_err(|_| Error::Cancelled)?;
        if request.context != *permit.context_id()
            || request.policy != self.digest()
            || request.profile != self.policy().profile()
            || execution.policy != self.digest()
        {
            return Err(Error::ContextMismatch);
        }
        let plan = self.route_plan(&request.route)?;
        let route = self
            .policy()
            .data
            .routes
            .iter()
            .find(|r| r.id.as_str() == request.route)
            .ok_or(Error::Invalid)?;
        for id in [
            &route.intel_verifier_id,
            &route.measured_boot_verifier_id,
            &route.gpu_verifier_id,
        ] {
            let verifier = self
                .policy()
                .data
                .verifier_profiles
                .iter()
                .find(|v| &v.id == id)
                .ok_or(Error::Invalid)?;
            if verifier.artifact_sha256 != execution.digest {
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
        if !binding.matches_request(permit.context_id(), &key, request.nonce, None)
            || gpu.nonce() != &request.nonce.0
            || gpu.device_count() as u64 != matched.required_gpu_count()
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
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Custody {
            schema: String,
            id: String,
            key_provider_sha256: PolicyDigest,
            key_release_policy_sha256: PolicyDigest,
            maximum_key_lifetime_seconds: u64,
            tls_key_custody_sha256: PolicyDigest,
        }
        let custody: Custody = crate::decode(self.artifact(
            ArtifactKind::KeyCustodyProfile,
            workload.key_custody_profile_sha256,
        )?)?;
        let _ = (
            &custody.schema,
            &custody.id,
            custody.key_provider_sha256,
            custody.key_release_policy_sha256,
            custody.tls_key_custody_sha256,
        );
        current
            .assess(Some(&request.timing.sample))
            .map_err(|_| Error::TimeUntrusted)?;
        let key_expiry = request
            .timing
            .sample
            .assess(None)
            .map_err(|_| Error::TimeUntrusted)?
            .earliest_utc()
            .checked_add(Duration::from_secs(custody.maximum_key_lifetime_seconds))
            .ok_or(Error::Expired)?;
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
            .min(self.policy().data.expires_at.0)
            .min(key_expiry),
        };
        let limits = &self.policy().data.limits;
        let timing = DispatchTiming::evaluate(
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
            timing,
        })
    }

    /// Called after connection/TLS setup immediately before the single send.
    pub fn dispatch(
        &mut self,
        sealed: SealedAdmission,
        permit: &RequestPermit,
        credential_context: &[u8; 32],
    ) -> Result<(PendingGeneration, InFlightLease), Error> {
        let SealedAdmission {
            admitted: a,
            pending,
        } = sealed;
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
        if plan.model != a.model || plan.origin != a.origin || plan.inference_path != a.path {
            return Err(Error::ContextMismatch);
        }
        let (sample, _) = self.sample_boundary()?;
        let timing = a.timing.start(
            sample,
            Duration::from_secs(self.policy().data.limits.execution_seconds),
        )?;
        Ok((
            pending,
            InFlightLease {
                route: a.route,
                context: a.context,
                credential_context: a.credential_context,
                policy: a.policy,
                epoch: a.epoch,
                profile: a.profile,
                timing,
            },
        ))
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
