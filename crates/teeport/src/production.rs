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
use teeport_attestation::{boot::OfflineBootVerifier, gpu::SignedGpuVerifier, OfflineCpuVerifier};
use teeport_codec::{ProtectedTranscript, ValidatedCompletion};
use teeport_crypto::CanonicalPublicKey;
use teeport_foundation::{clock::sample_clock, config::Config};
use teeport_policy::{ArtifactKind, InFlightLease, InstalledPolicy, RoutePlan};
use teeport_runtime::RequestPermit;

pub(crate) struct Production {
    pub installed: Arc<Mutex<InstalledPolicy>>,
    transport: Transport,
    boot: Arc<OfflineBootVerifier>,
    execution: Arc<teeport_policy::VerifierExecution>,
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
        for r in &config.routes {
            installed
                .route_plan(r.policy_route.as_str())
                .map_err(|_| Failure::Config)?;
        }
        let execution = Arc::new(
            installed
                .bind_running_verifier()
                .map_err(|_| Failure::Config)?,
        );
        Ok(Self {
            installed: Arc::new(Mutex::new(installed)),
            execution,
            transport: Transport::new(config.limits.clone()).map_err(|_| Failure::Config)?,
            boot: Arc::new(crate::config::boot(config)?),
        })
    }

    pub async fn infer(
        &self,
        route_id: &str,
        transcript: ProtectedTranscript,
        credential: teeport_api::Credential,
        permit: RequestPermit,
        limits: teeport_foundation::limits::Limits,
    ) -> Result<(RequestPermit, ValidatedCompletion, InFlightLease, [u8; 32]), Error> {
        let (challenge, plan, roots, gpu_trust, gpu_mapping) = {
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
            let trust = installed
                .artifact(ArtifactKind::TrustBundle, plan.gpu_trust_sha256)
                .map_err(|_| Error::AdmissionDenied)?
                .to_vec();
            let mapping = installed
                .artifact(ArtifactKind::ClaimMapping, plan.gpu_mapping_sha256)
                .map_err(|_| Error::AdmissionDenied)?
                .to_vec();
            (challenge, plan, roots, trust, mapping)
        };
        let credential = credential.with_venice_credential(|bytes| {
            std::str::from_utf8(bytes)
                .map_err(|_| Error::InvalidCredential)
                .and_then(|s| Credential::new(s.to_owned()).map_err(|_| Error::InvalidCredential))
        })?;
        let context = self
            .transport
            .start_admission(&challenge, credential)
            .map_err(|_| Error::VerificationUnavailable)?;
        let roots = tls_roots(&roots)?;
        let origin = Origin::<Venice>::from_admin(&plan.origin, &roots)
            .map_err(|_| Error::AdmissionDenied)?;
        let endpoint = VeniceEndpoint::from_admin(
            Origin::<Venice>::from_admin(&plan.origin, &roots)
                .map_err(|_| Error::AdmissionDenied)?,
            ExactPath::from_admin(&plan.evidence_path).map_err(|_| Error::AdmissionDenied)?,
        );
        let model = Segment::new(&plan.model).map_err(|_| Error::AdmissionDenied)?;
        let bytes = permit
            .run_phase(
                teeport_runtime::Phase::Verification,
                self.transport.venice(&context, &endpoint, &model),
            )
            .await
            .map_err(runtime_error)?
            .map_err(|_| Error::VerificationUnavailable)?
            .bytes;
        let boot = self.boot.clone();
        let installed = self.installed.clone();
        let execution = self.execution.clone();
        let nonce = challenge.nonce();
        let credential_context = *context.identity();
        let (permit, admitted) = permit
            .blocking(move |permit, cancelled| {
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(Error::AdmissionDenied);
                }
                let evidence = Evidence::parse(&bytes, &plan, &nonce.0)?;
                let sample = sample_clock().map_err(|_| Error::AdmissionDenied)?;
                let health = sample.assess(None).map_err(|_| Error::AdmissionDenied)?;
                let lower = health.earliest_utc().as_secs();
                let upper = ceil(health.latest_utc())?;
                let collateral =
                    serde_json::to_vec(&evidence.collateral).map_err(|_| Error::AdmissionDenied)?;
                let cpu = OfflineCpuVerifier::from_acquired(collateral)
                    .map_err(|_| Error::AdmissionDenied)?
                    .verify(&evidence.quote, lower, upper)
                    .map_err(|_| Error::AdmissionDenied)?;
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(Error::AdmissionDenied);
                }
                let measurements = tokio::runtime::Handle::current()
                    .block_on(boot.verify(&cpu, evidence.event_log.as_bytes(), &evidence.vm_config))
                    .map_err(|_| Error::AdmissionDenied)?;
                let gpu = SignedGpuVerifier::new(&gpu_trust, &gpu_mapping)
                    .map_err(|_| Error::AdmissionDenied)?
                    .verify(
                        &evidence.gpu_tokens,
                        &nonce.0,
                        lower,
                        upper,
                        plan.expected_gpu_count,
                    )
                    .map_err(|_| Error::AdmissionDenied)?;
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(Error::AdmissionDenied);
                }
                installed
                    .lock()
                    .map_err(|_| Error::InternalError)?
                    .admit(
                        challenge,
                        permit,
                        evidence.key,
                        &cpu,
                        &measurements,
                        &gpu,
                        &execution,
                    )
                    .map_err(|_| Error::AdmissionDenied)
            })
            .await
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
        let (permit, completion) = permit
            .blocking(move |_, cancelled| {
                pending
                    .complete_cancellable(completed, cancelled)
                    .map_err(|_| Error::InvalidCompletion)
            })
            .await
            .map_err(runtime_error)?;
        let completion = completion?;
        Ok((permit, completion, lease, credential_context))
    }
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
    collateral: serde_json::Value,
    gpu_tokens: Vec<String>,
}
impl Evidence {
    fn parse(bytes: &[u8], plan: &RoutePlan, nonce: &[u8; 32]) -> Result<Self, Error> {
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
            "collateral",
            "nvidia_payload",
            "gpu_tokens",
            "server_verification",
            "tee_provider",
            "attestation",
            "workload_id",
            "workload_keyset_digest",
        ];
        if p.as_object()
            .is_none_or(|m| m.keys().any(|k| !allowed.contains(&k.as_str())))
            || p["model"] != plan.model
            || p["nonce"].as_str() != Some(hex::encode(nonce).as_str())
            || p.get("signing_algo").is_some_and(|a| a != "ecdsa")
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
        let field = |name: &str| -> Result<String, Error> {
            let a = p.get(name);
            let b = p.get("attestation").and_then(|a| a.get(name));
            if a.is_some() && b.is_some() {
                return Err(Error::AdmissionDenied);
            }
            a.or(b)
                .and_then(|v| v.as_str())
                .map(str::to_owned)
                .ok_or(Error::AdmissionDenied)
        };
        let event_log = field("event_log")?;
        let vm_config = field("vm_config")?;
        if event_log.len() > 4_194_304 || vm_config.len() > 65_536 {
            return Err(Error::AdmissionDenied);
        }
        let collateral = p
            .get("collateral")
            .or_else(|| p.get("attestation").and_then(|a| a.get("collateral")))
            .ok_or(Error::AdmissionDenied)?
            .clone();
        let gpu_tokens = if let Some(tokens) = p.get("gpu_tokens") {
            serde_json::from_value(tokens.clone()).map_err(|_| Error::AdmissionDenied)?
        } else {
            let payload = field("nvidia_payload")?;
            serde_json::from_str(&payload).map_err(|_| Error::AdmissionDenied)?
        };
        Ok(Self {
            key,
            quote,
            event_log,
            vm_config,
            collateral,
            gpu_tokens,
        })
    }
}
