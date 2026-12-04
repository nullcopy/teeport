use crate::cli::Failure;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Deserialize;
use std::{
    sync::{Arc, Mutex},
    time::Duration,
};
use teeport_acquisition::{
    Credential, ExactPath, Origin, Segment, Transport, Venice, VeniceEndpoint,
};
use teeport_api::Error;
use teeport_attestation::{broker::BootBroker, gpu::LocalGpuVerifier, OfflineCpuVerifier};
use teeport_codec::{ProtectedTranscript, ValidatedCompletion};
use teeport_crypto::CanonicalPublicKey;
use teeport_foundation::{clock::sample_clock, config::Config};
use teeport_policy::{ArtifactKind, InFlightLease, InstalledPolicy, RoutePlan};
use teeport_runtime::RequestPermit;

pub(crate) struct Production {
    pub installed: Arc<Mutex<InstalledPolicy>>,
    transport: Transport,
    boot: Option<Arc<BootBroker>>,
    execution: Option<Arc<teeport_policy::VerifierExecution>>,
    collateral: Option<Vec<u8>>,
    local_gpu: std::collections::HashMap<String, Arc<LocalGpuVerifier>>,
    verification: teeport_policy::VerificationLimits,
}
impl Production {
    pub fn new(config: &Config) -> Result<Self, Failure> {
        let installed = InstalledPolicy::load(
            &config.policy_file,
            config.policy_sha256,
            &config.policy_epoch_floor_file,
            &crate::config::inventory(config),
        )
        .map_err(|_| Failure::Policy)?;
        crate::config::validate_routes(config, installed.policy())?;
        let verification = installed
            .policy()
            .verification_limits(&config.limits)
            .map_err(|_| Failure::Config)?;
        let transport = Transport::with_verification_limits(verification.clone())
            .map_err(|_| Failure::Config)?;
        for r in &config.routes {
            installed
                .route_plan(r.policy_route.as_str())
                .map_err(|_| Failure::Config)?;
        }
        let boot = if config.routes.is_empty() {
            None
        } else {
            Some(Arc::new(crate::config::boot_broker(config)?))
        };
        let execution = boot
            .as_ref()
            .map(|b| installed.bind_running_verifier(b).map(Arc::new))
            .transpose()
            .map_err(|_| Failure::Config)?;
        if let Some(execution) = &execution {
            for route in &config.routes {
                installed
                    .validate_execution(
                        route.policy_route.as_str(),
                        execution,
                        config
                            .runtime
                            .as_ref()
                            .and_then(|r| r.intel_collateral.as_ref())
                            .map(|a| a.sha256),
                    )
                    .map_err(|_| Failure::Config)?;
            }
        }
        let mut local_gpu = std::collections::HashMap::new();
        for route in &config.routes {
            let spec = installed
                .policy()
                .gpu_verifier_spec(route.policy_route.as_str())
                .map_err(|_| Failure::Config)?;
            if spec.adapter == teeport_policy::GpuAdapter::LocalNvat {
                let verifier = LocalGpuVerifier::new(
                    crate::config::gpu_package(config, &spec)?,
                    &crate::config::gpu_manifest(config, &spec)?,
                )
                .map_err(|_| Failure::Config)?;
                if spec
                    .declared_serving_gpu_count
                    .is_some_and(|n| n != verifier.expected_device_count())
                {
                    return Err(Failure::Config);
                }
                local_gpu.insert(route.policy_route.as_str().to_owned(), Arc::new(verifier));
            }
        }
        Ok(Self {
            local_gpu,
            installed: Arc::new(Mutex::new(installed)),
            execution,
            transport,
            boot,
            collateral: config
                .runtime
                .as_ref()
                .and_then(|r| r.intel_collateral.as_ref())
                .map(|a| crate::config::public(a, verification.limits().collateral_bytes as usize))
                .transpose()?,
            verification,
        })
    }

    pub async fn infer(
        &self,
        route_id: &str,
        transcript: ProtectedTranscript,
        credential: teeport_api::Credential,
        permit: RequestPermit,
        limits: teeport_foundation::limits::Limits,
    ) -> Result<
        (
            RequestPermit,
            ValidatedCompletion,
            Arc<InFlightLease>,
            [u8; 32],
        ),
        Error,
    > {
        // One immutable deadline covers challenge setup, fetch, parsing and all
        // native verification. No phase or helper starts a fresh allowance.
        let verification_deadline = tokio::time::Instant::now()
            .checked_add(self.verification.total_timeout())
            .ok_or(Error::VerificationUnavailable)?
            .min(
                permit
                    .phase_deadline(teeport_runtime::Phase::Verification)
                    .map_err(runtime_error)?,
            )
            .min(permit.deadline());
        let (mut challenge, plan, roots) = {
            let mut installed = self.installed.lock().map_err(|_| Error::InternalError)?;
            let challenge = installed
                .begin_admission(route_id, &permit)
                .map_err(|_| Error::AdmissionDenied)?;
            let plan = installed
                .route_plan(route_id)
                .map_err(|_| Error::AdmissionDenied)?;
            let roots = installed
                .artifact(ArtifactKind::TrustBundle, plan.tls_roots_sha256)
                .map_err(|_| Error::AdmissionDenied)?
                .to_vec();
            (challenge, plan, roots)
        };
        let credential = credential.with_venice_credential(|bytes| {
            std::str::from_utf8(bytes)
                .map_err(|_| Error::InvalidCredential)
                .and_then(|s| Credential::new(s.to_owned()).map_err(|_| Error::InvalidCredential))
        })?;
        let context = self
            .transport
            .start_admission_until(&mut challenge, credential, verification_deadline)
            .map_err(|_| Error::VerificationUnavailable)?;
        let verification_deadline = verification_deadline.min(context.deadline());
        let roots = tls_roots(&roots)?;
        let origin = Origin::<Venice>::from_admin(&plan.origin, &roots)
            .map_err(|_| Error::AdmissionDenied)?;
        let endpoint = VeniceEndpoint::from_admin(
            Origin::<Venice>::from_admin(&plan.origin, &roots)
                .map_err(|_| Error::AdmissionDenied)?,
            ExactPath::from_admin(&plan.evidence_path).map_err(|_| Error::AdmissionDenied)?,
        );
        let model = Segment::new(&plan.model).map_err(|_| Error::AdmissionDenied)?;
        let bytes = tokio::time::timeout_at(
            verification_deadline,
            permit.run(self.transport.venice(&context, &endpoint, &model)),
        )
        .await
        .map_err(|_| Error::VerificationUnavailable)?
        .map_err(runtime_error)?
        .map_err(|_| Error::VerificationUnavailable)?
        .bytes;
        let boot = self.boot.clone().ok_or(Error::VerificationUnavailable)?;
        let installed = self.installed.clone();
        let execution = self
            .execution
            .clone()
            .ok_or(Error::VerificationUnavailable)?;
        let nonce = challenge.nonce();
        if tokio::time::Instant::now() >= verification_deadline {
            return Err(Error::VerificationUnavailable);
        }
        let local_gpu = self.local_gpu.get(route_id).cloned();
        let fallback_collateral = self.collateral.clone();
        let verification = self.verification.clone();
        let credential_context = *context.identity();
        let (permit, admitted) = tokio::time::timeout_at(
            verification_deadline,
            permit.blocking(move |permit, cancelled| {
                let work = VerificationWork {
                    deadline: verification_deadline.into_std(),
                    cancelled,
                };
                let evidence = work.run(|| {
                    check_evidence_sizes(&bytes, fallback_collateral.as_deref(), &verification)?;
                    Evidence::parse(&bytes, &plan, &nonce.0, fallback_collateral.as_deref())
                })?;
                let sample = sample_clock().map_err(|_| Error::AdmissionDenied)?;
                let health = sample.assess(None).map_err(|_| Error::AdmissionDenied)?;
                let lower = health.earliest_utc().as_secs();
                let upper = ceil(health.latest_utc())?;
                let collateral = evidence.collateral;
                let verifier = work.run(|| {
                    OfflineCpuVerifier::from_acquired(collateral.clone())
                        .map_err(|_| Error::AdmissionDenied)
                })?;
                let cpu = work.run(|| {
                    verifier
                        .verify_framed(&evidence.quote, plan.quote_framing, lower, upper)
                        .map_err(|_| Error::AdmissionDenied)
                })?;
                let measurements = work.run(|| {
                    boot.verify(
                        &cpu,
                        &collateral,
                        evidence.event_log.as_bytes(),
                        &evidence.vm_config,
                        cancelled,
                    )
                    .map_err(|_| Error::AdmissionDenied)
                })?;
                let gpu = work.run(|| {
                    GpuAppraisal {
                        plan: &plan,
                        local: local_gpu.as_deref(),
                        nonce,
                        cancelled,
                    }
                    .verify(evidence.gpu)
                    .map_err(|_| Error::AdmissionDenied)
                })?;
                work.run(|| {
                    let mut installed = installed.lock().map_err(|_| Error::InternalError)?;
                    work.check()?;
                    installed
                        .admit(
                            challenge,
                            permit,
                            teeport_policy::AdmissionEvidence {
                                key: evidence.key,
                                cpu: &cpu,
                                boot: &measurements,
                                gpu: &gpu,
                                execution: &execution,
                            },
                        )
                        .map_err(|_| Error::AdmissionDenied)
                })
            }),
        )
        .await
        .map_err(|_| Error::VerificationUnavailable)?
        .map_err(runtime_error)?;
        let sealed = admitted?
            .seal(
                transcript,
                limits,
                teeport_provider::ReasoningChannel::Disabled,
            )
            .map_err(|_| Error::AdmissionDenied)?;
        let (pending, completed, lease) = self
            .transport
            .infer(&context, &origin, sealed, &self.installed, &permit)
            .await
            .map_err(|e| match e {
                teeport_acquisition::InferenceError::Admission => Error::AdmissionDenied,
                teeport_acquisition::InferenceError::Authentication => {
                    Error::UpstreamAuthenticationFailed
                }
                teeport_acquisition::InferenceError::RateLimited => Error::UpstreamRateLimited,
                teeport_acquisition::InferenceError::Upstream => Error::UpstreamFailed,
                teeport_acquisition::InferenceError::Completion => Error::InvalidCompletion,
                teeport_acquisition::InferenceError::Deadline => Error::DeadlineExceeded,
            })?;
        let lease_deadline = lease.deadline().map_err(|_| Error::DeadlineExceeded)?;
        let (permit, completion) = tokio::time::timeout_at(
            lease_deadline,
            permit.blocking(move |_, cancelled| {
                pending
                    .complete_cancellable(completed, cancelled)
                    .map_err(|_| Error::InvalidCompletion)
            }),
        )
        .await
        .map_err(|_| Error::DeadlineExceeded)?
        .map_err(runtime_error)?;
        let completion = completion?;
        Ok((permit, completion, lease, credential_context))
    }
}

struct VerificationWork<'a> {
    deadline: std::time::Instant,
    cancelled: &'a std::sync::atomic::AtomicBool,
}
impl VerificationWork<'_> {
    fn check(&self) -> Result<(), Error> {
        if std::time::Instant::now() >= self.deadline {
            self.cancelled
                .store(true, std::sync::atomic::Ordering::Release);
        }
        if self.cancelled.load(std::sync::atomic::Ordering::Acquire) {
            return Err(Error::VerificationUnavailable);
        }
        Ok(())
    }
    /// Native calls are synchronous. Their owner remains held until they return;
    /// an expired call's result cannot start another stage or authorize inference.
    fn run<T>(&self, operation: impl FnOnce() -> Result<T, Error>) -> Result<T, Error> {
        self.check()?;
        let result = operation();
        self.check()?;
        result
    }
}

fn check_evidence_sizes(
    evidence: &[u8],
    collateral: Option<&[u8]>,
    limits: &teeport_policy::VerificationLimits,
) -> Result<(), Error> {
    if evidence.len() as u64 > limits.limits().evidence_bytes
        || collateral.is_some_and(|c| c.len() as u64 > limits.limits().collateral_bytes)
    {
        return Err(Error::VerificationUnavailable);
    }
    Ok(())
}

pub(crate) fn runtime_error(e: teeport_runtime::Error) -> Error {
    use teeport_runtime::Error as R;
    match e {
        R::Capacity | R::QueueTimeout => Error::CapacityExceeded,
        R::BodyTimeout => Error::RequestTimeout,
        R::Deadline | R::PhaseTimeout => Error::DeadlineExceeded,
        R::TimeUntrusted | R::Invalidated => Error::AdmissionDenied,
        R::Cancelled | R::Shutdown | R::ShutdownTimeout => Error::NotReady,
        _ => Error::InternalError,
    }
}
fn ceil(time: Duration) -> Result<u64, Error> {
    time.as_secs()
        .checked_add(u64::from(time.subsec_nanos() != 0))
        .ok_or(Error::AdmissionDenied)
}
fn tls_roots(bytes: &[u8]) -> Result<Vec<Vec<u8>>, Error> {
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Roots {
        schema: String,
        certificates_der_base64: Vec<String>,
    }
    let r: Roots = serde_json::from_slice(bytes).map_err(|_| Error::AdmissionDenied)?;
    if r.schema != "teeport.tls-roots.v1" || r.certificates_der_base64.len() > 8 {
        return Err(Error::AdmissionDenied);
    }
    r.certificates_der_base64
        .iter()
        .map(|s| STANDARD.decode(s).map_err(|_| Error::AdmissionDenied))
        .collect()
}

struct Evidence {
    key: CanonicalPublicKey,
    quote: Vec<u8>,
    event_log: String,
    vm_config: String,
    collateral: Vec<u8>,
    gpu: GpuInput,
}
enum GpuInput {
    Raw(String),
}
/// The private GPU interface deliberately has no credential/transcript arguments.
struct GpuAppraisal<'a> {
    plan: &'a RoutePlan,
    local: Option<&'a LocalGpuVerifier>,
    nonce: teeport_crypto::Challenge,
    cancelled: &'a std::sync::atomic::AtomicBool,
}
impl GpuAppraisal<'_> {
    fn verify(
        &self,
        input: GpuInput,
    ) -> Result<teeport_attestation::gpu::VerifiedGpu, teeport_attestation::Error> {
        use teeport_attestation::Error as E;
        match (self.plan.gpu_adapter, input) {
            (teeport_policy::GpuAdapter::LocalNvat, GpuInput::Raw(payload)) => {
                self.local.ok_or(E::ArtifactMissing)?.verify(
                    &payload,
                    self.nonce,
                    self.plan.declared_serving_gpu_count,
                    Duration::from_secs(self.plan.execution_seconds),
                    self.cancelled,
                )
            }
            _ => Err(E::FormatUnsupported),
        }
    }
}
impl Evidence {
    fn parse(
        bytes: &[u8],
        plan: &RoutePlan,
        nonce: &[u8; 32],
        fallback_collateral: Option<&[u8]>,
    ) -> Result<Self, Error> {
        // Bounded duplicate rejection precedes typed extraction, including ignored
        // provider annotations. Provider booleans never become trust inputs.
        let parsed =
            teeport_attestation::parse_evidence_json(bytes).map_err(|_| Error::AdmissionDenied)?;
        let p = &parsed;
        let allowed = [
            "api_version",
            "verified",
            "model",
            "nonce",
            "signing_key",
            "signing_public_key",
            "signing_address",
            "signing_algo",
            "intel_quote",
            "event_log",
            "vm_config",
            "nvidia_payload",
            "server_verification",
            "tee_provider",
            "attestation",
            "workload_id",
            "workload_keyset_digest",
            "service_capabilities",
            "nonce_source",
            "tee_hardware",
            "upstream_model",
            "gpu_evidence_omitted",
            "candidates_evaluated",
            "candidates_available",
        ];
        if p.as_object()
            .is_none_or(|m| m.keys().any(|k| !allowed.contains(&k.as_str())))
            || p["model"] != plan.model
            || p["nonce"].as_str() != Some(hex::encode(nonce).as_str())
            || p.get("signing_algo").is_some_and(|a| a != "ecdsa")
            || p.get("gpu_evidence_omitted").is_some_and(|v| v != false)
        {
            return Err(Error::AdmissionDenied);
        }
        let parse_key = |v: &serde_json::Value| {
            CanonicalPublicKey::from_hex(v.as_str().ok_or(Error::AdmissionDenied)?)
                .map_err(|_| Error::AdmissionDenied)
        };
        let key = match (p.get("signing_key"), p.get("signing_public_key")) {
            (Some(a), Some(b)) => {
                let key = parse_key(a)?;
                if key != parse_key(b)? {
                    return Err(Error::AdmissionDenied);
                }
                key
            }
            (Some(a), None) | (None, Some(a)) => parse_key(a)?,
            _ => return Err(Error::AdmissionDenied),
        };
        if let Some(address) = p.get("signing_address") {
            let address = address
                .as_str()
                .ok_or(Error::AdmissionDenied)?
                .strip_prefix("0x")
                .unwrap_or(address.as_str().ok_or(Error::AdmissionDenied)?);
            if hex::decode(address).ok().as_deref() != Some(&key.ethereum_address()[..]) {
                return Err(Error::AdmissionDenied);
            }
        }
        let quote = p["intel_quote"].as_str().ok_or(Error::AdmissionDenied)?;
        let quote = if quote.len() % 2 == 0 && quote.bytes().all(|b| b.is_ascii_hexdigit()) {
            hex::decode(quote).map_err(|_| Error::AdmissionDenied)?
        } else {
            STANDARD.decode(quote).map_err(|_| Error::AdmissionDenied)?
        };
        if quote.len() > 65_536 {
            return Err(Error::AdmissionDenied);
        }
        let nested = p.get("attestation").and_then(|a| a.get("evidence"));
        if let Some(alias) = nested.and_then(|a| a.get("quote")) {
            let alias = alias.as_str().ok_or(Error::AdmissionDenied)?;
            let alias = if alias.len() % 2 == 0 && alias.bytes().all(|b| b.is_ascii_hexdigit()) {
                hex::decode(alias).map_err(|_| Error::AdmissionDenied)?
            } else {
                STANDARD.decode(alias).map_err(|_| Error::AdmissionDenied)?
            };
            if alias != quote {
                return Err(Error::AdmissionDenied);
            }
        }
        let field = |name: &str| -> Result<String, Error> {
            let a = p.get(name);
            let b = p.get("attestation").and_then(|a| a.get(name));
            let c = nested.and_then(|a| a.get(name));
            let values = [a, b, c].into_iter().flatten().collect::<Vec<_>>();
            if values.windows(2).any(|v| v[0] != v[1]) {
                return Err(Error::AdmissionDenied);
            }
            a.or(b)
                .or(c)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .ok_or(Error::AdmissionDenied)
        };
        let event_log = field("event_log")?;
        let vm_config = field("vm_config")?;
        if event_log.len() > 4_194_304 || vm_config.len() > 65_536 {
            return Err(Error::AdmissionDenied);
        }
        // Venice supplies no Intel collateral. Only the bounded administrator-
        // provisioned bundle participates; provider fields cannot override it.
        if p.get("collateral").is_some()
            || p.get("attestation")
                .and_then(|a| a.get("collateral"))
                .is_some()
            || nested.and_then(|a| a.get("collateral")).is_some()
        {
            return Err(Error::AdmissionDenied);
        }
        let collateral = fallback_collateral
            .ok_or(Error::VerificationUnavailable)?
            .to_vec();
        let gpu = {
            let payload = field("nvidia_payload")?;
            let shape = teeport_attestation::parse_evidence_json(payload.as_bytes())
                .map_err(|_| Error::AdmissionDenied)?;
            {
                let records = shape["evidence_list"]
                    .as_array()
                    .ok_or(Error::AdmissionDenied)?;
                let keys = |value: &serde_json::Value, allowed: &[&str]| {
                    value
                        .as_object()
                        .is_some_and(|m| m.keys().all(|k| allowed.contains(&k.as_str())))
                };
                if !matches!(shape["arch"].as_str(), Some("HOPPER" | "BLACKWELL"))
                    || plan.gpu_adapter != teeport_policy::GpuAdapter::LocalNvat
                    || !keys(&shape, &["arch", "evidence_list", "nonce"])
                    || records.is_empty()
                    || records.len() > 8
                    || shape["nonce"].as_str() != Some(hex::encode(nonce).as_str())
                    || records.iter().any(|r| {
                        !keys(r, &["arch", "certificate", "evidence", "nonce"])
                            || r["arch"] != shape["arch"]
                            || r["certificate"].as_str().is_none_or(str::is_empty)
                            || r["evidence"].as_str().is_none_or(str::is_empty)
                            || r.get("nonce").is_some_and(|n| n != &shape["nonce"])
                    })
                {
                    return Err(Error::AdmissionDenied);
                }
                GpuInput::Raw(payload)
            }
        };
        Ok(Self {
            key,
            quote,
            event_log,
            vm_config,
            collateral,
            gpu,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    #[test]
    fn approved_evidence_and_provisioned_collateral_caps_gate_parsing() {
        let policy = teeport_policy::Policy::parse(include_bytes!(
            "../../teeport-policy/fixtures/resource-policy.json"
        ))
        .unwrap();
        let limits = policy
            .verification_limits(&teeport_foundation::limits::Limits::default())
            .unwrap();
        let parsed = AtomicUsize::new(0);
        for (evidence, collateral, accepted) in [(32, 16, true), (33, 16, false), (32, 17, false)] {
            let result =
                check_evidence_sizes(&vec![0; evidence], Some(&vec![0; collateral]), &limits).map(
                    |_| {
                        parsed.fetch_add(1, Ordering::SeqCst);
                    },
                );
            assert_eq!(result.is_ok(), accepted);
        }
        assert_eq!(parsed.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn expired_native_verification_result_cannot_start_more_work_or_admission() {
        let cancelled = AtomicBool::new(false);
        let stages = AtomicUsize::new(0);
        let work = VerificationWork {
            deadline: std::time::Instant::now() + Duration::from_millis(20),
            cancelled: &cancelled,
        };
        let result = work.run(|| {
            stages.fetch_add(1, Ordering::SeqCst);
            // Model a synchronous native call that returns after the deadline.
            std::thread::sleep(Duration::from_millis(25));
            Ok(())
        });
        assert_eq!(result, Err(Error::VerificationUnavailable));
        assert!(cancelled.load(Ordering::Acquire));
        assert!(work
            .run(|| {
                stages.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .is_err());
        assert_eq!(stages.load(Ordering::SeqCst), 1);
        let already_expired = VerificationWork {
            deadline: std::time::Instant::now(),
            cancelled: &cancelled,
        };
        assert!(already_expired
            .run(|| {
                stages.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
            .is_err());
        assert_eq!(stages.load(Ordering::SeqCst), 1);
    }

    fn plan() -> RoutePlan {
        RoutePlan {
            id: "route".into(),
            model: "model".into(),
            origin: "https://example.com".into(),
            evidence_path: "/tee/attestation".into(),
            inference_path: "/chat/completions".into(),
            tls_roots_sha256: "1".repeat(64).parse().unwrap(),
            gpu_trust_sha256: "2".repeat(64).parse().unwrap(),
            gpu_mapping_sha256: "3".repeat(64).parse().unwrap(),
            declared_serving_gpu_count: 4,
            quote_framing: teeport_attestation::QuoteFraming::Exact,
            gpu_adapter: teeport_policy::GpuAdapter::LocalNvat,
            execution_seconds: 180,
        }
    }
    fn envelope() -> serde_json::Value {
        serde_json::json!({
            "model":"model", "nonce":hex::encode([9;32]),
            "signing_key":concat!("04",
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"),
            "signing_algo":"ecdsa", "intel_quote":"010203",
            "attestation":{"evidence":{"quote":STANDARD.encode([1,2,3]),
                "event_log":"synthetic log", "vm_config":"synthetic config"}},
            "nvidia_payload":serde_json::json!({"arch":"BLACKWELL","nonce":hex::encode([9;32]),
                "evidence_list":[{"arch":"BLACKWELL","certificate":"synthetic certificate","evidence":"synthetic report"}]}).to_string()
        })
    }
    #[test]
    fn nested_provider_envelope_parses_without_inventing_collateral_or_gpu_appraisal() {
        let parse = |v: &serde_json::Value, collateral| {
            Evidence::parse(
                &serde_json::to_vec(v).unwrap(),
                &plan(),
                &[9; 32],
                collateral,
            )
        };
        let value = envelope();
        assert!(matches!(
            parse(&value, None),
            Err(Error::VerificationUnavailable)
        ));
        let parsed = parse(&value, Some(b"synthetic provisioned collateral")).unwrap();
        assert_eq!(parsed.quote, [1, 2, 3]);
        assert_eq!(parsed.collateral, b"synthetic provisioned collateral");
        assert!(matches!(parsed.gpu, GpuInput::Raw(_)));
        for (path, replacement) in [
            ("/attestation/evidence/quote", serde_json::json!("010204")),
            ("/nonce", serde_json::json!(hex::encode([8; 32]))),
            ("/signing_public_key", serde_json::json!("invalid")),
            ("/gpu_evidence_omitted", serde_json::json!(true)),
            ("/event_log", serde_json::json!("conflicting log")),
            ("/vm_config", serde_json::json!("conflicting config")),
            ("/gpu_tokens", serde_json::json!(["synthetic token"])),
        ] {
            let mut changed = value.clone();
            if let Some(slot) = changed.pointer_mut(path) {
                *slot = replacement;
            } else {
                changed[path.strip_prefix('/').unwrap()] = replacement;
            }
            assert!(parse(&changed, Some(b"collateral")).is_err(), "{path}");
        }
        let mut aliases = value.clone();
        aliases["event_log"] = serde_json::json!("synthetic log");
        assert!(parse(&aliases, Some(b"collateral")).is_ok());
        aliases["collateral"] = serde_json::json!({"synthetic":1});
        aliases["attestation"]["evidence"]["collateral"] = serde_json::json!({"synthetic":2});
        assert!(parse(&aliases, Some(b"collateral")).is_err());
        let raw = serde_json::to_string(&value).unwrap();
        let duplicate = format!("{{\"model\":\"model\",{}", &raw[1..]);
        assert!(
            Evidence::parse(duplicate.as_bytes(), &plan(), &[9; 32], Some(b"collateral")).is_err()
        );
    }
    #[test]
    fn local_raw_reports_are_closed_and_cannot_select_tokens_or_forward_other_fields() {
        let value = envelope();
        let parse = |v: &serde_json::Value| {
            Evidence::parse(
                &serde_json::to_vec(v).unwrap(),
                &plan(),
                &[9; 32],
                Some(b"provisioned collateral"),
            )
        };
        for (path, replacement) in [
            (
                "/credential",
                serde_json::json!("TEEPORT_SYNTHETIC_CREDENTIAL_CANARY"),
            ),
            (
                "/evidence_list/0/credential",
                serde_json::json!("TEEPORT_SYNTHETIC_CREDENTIAL_CANARY"),
            ),
            (
                "/evidence_list/0/nonce",
                serde_json::json!(hex::encode([8; 32])),
            ),
            ("/evidence_list/0/arch", serde_json::json!("HOPPER")),
        ] {
            let mut changed = value.clone();
            let mut raw: serde_json::Value =
                serde_json::from_str(changed["nvidia_payload"].as_str().unwrap()).unwrap();
            let (parent, key) = path.rsplit_once('/').unwrap();
            let slot = if parent.is_empty() {
                &mut raw
            } else {
                raw.pointer_mut(parent).unwrap()
            };
            slot[key] = replacement;
            changed["nvidia_payload"] = serde_json::json!(raw.to_string());
            assert!(parse(&changed).is_err(), "{path}");
        }
        let mut signed = value.clone();
        signed["nvidia_payload"] = serde_json::json!("[\"synthetic token\"]");
        assert!(parse(&signed).is_err());
        let mut signed_plan = plan();
        signed_plan.gpu_adapter = teeport_policy::GpuAdapter::SignedNras;
        assert!(Evidence::parse(
            &serde_json::to_vec(&value).unwrap(),
            &signed_plan,
            &[9; 32],
            Some(b"provisioned collateral")
        )
        .is_err());
        let stopped = std::sync::atomic::AtomicBool::new(false);
        let appraisal = GpuAppraisal {
            plan: &signed_plan,
            local: None,
            nonce: teeport_crypto::Challenge([9; 32]),
            cancelled: &stopped,
        };
        assert!(matches!(
            appraisal.verify(GpuInput::Raw("synthetic raw reports".into())),
            Err(teeport_attestation::Error::FormatUnsupported)
        ));
    }
    #[test]
    #[ignore = "shape-only archived public provider capture, not fresh evidence or admission"]
    fn archived_provider_envelope_shape_and_exact_raw_report_bytes() {
        let bytes =
            std::fs::read(std::env::var_os("TEEPORT_TEST_VENICE_CAPTURE").unwrap()).unwrap();
        let nonce =
            std::fs::read_to_string(std::env::var_os("TEEPORT_TEST_VENICE_NONCE_FILE").unwrap())
                .unwrap();
        let nonce = hex::decode(nonce.trim()).unwrap().try_into().unwrap();
        let mut selected = plan();
        selected.model = std::env::var("TEEPORT_TEST_VENICE_MODEL").unwrap();
        let parsed = Evidence::parse(
            &bytes,
            &selected,
            &nonce,
            Some(b"shape-only collateral sentinel"),
        )
        .unwrap();
        let source: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            hex::encode(parsed.quote),
            source["intel_quote"].as_str().unwrap()
        );
        assert!(
            matches!(parsed.gpu,GpuInput::Raw(ref raw) if Some(raw.as_str())==source["nvidia_payload"].as_str())
        );
    }
    #[test]
    #[ignore = "requires immutable production GPU package, real reports, healthy kernel time and isolated root socket; GPU bridge scope only"]
    fn actual_enrolled_production_appraiser_missing_claims_cannot_dispatch() {
        let read = |name| std::fs::read(std::env::var_os(name).unwrap()).unwrap();
        let package = serde_json::from_slice(&read("TEEPORT_TEST_GPU_PACKAGE")).unwrap();
        let verifier = LocalGpuVerifier::new(&package, &read("TEEPORT_TEST_GPU_MANIFEST")).unwrap();
        let raw = String::from_utf8(read("TEEPORT_TEST_GPU_EVIDENCE")).unwrap();
        let nonce = teeport_crypto::Challenge(
            hex::decode(std::env::var("TEEPORT_TEST_GPU_NONCE").unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let mut selected = plan();
        selected.declared_serving_gpu_count = verifier.expected_device_count();
        let cancelled = std::sync::atomic::AtomicBool::new(false);
        let appraisal = GpuAppraisal {
            plan: &selected,
            local: Some(&verifier),
            nonce,
            cancelled: &cancelled,
        };
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        upstream.set_nonblocking(true).unwrap();
        let result = appraisal.verify(GpuInput::Raw(raw)).map(|_| {
            use std::io::Write;
            let mut socket = std::net::TcpStream::connect(upstream.local_addr().unwrap()).unwrap();
            socket
                .write_all(b"POST /inference HTTP/1.1\r\nContent-Length: 0\r\n\r\n")
                .unwrap();
        });
        assert!(matches!(
            result,
            Err(teeport_attestation::Error::RequiredClaimMissing)
        ));
        assert_eq!(
            upstream.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}
