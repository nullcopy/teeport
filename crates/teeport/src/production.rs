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
use teeport_attestation::{broker::BootBroker, gpu::SignedGpuVerifier, OfflineCpuVerifier};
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
        Ok(Self {
            installed: Arc::new(Mutex::new(installed)),
            execution,
            transport: Transport::new(config.limits.clone()).map_err(|_| Failure::Config)?,
            boot,
            collateral: config
                .runtime
                .as_ref()
                .and_then(|r| r.intel_collateral.as_ref())
                .map(|a| crate::config::public(a, 8 * 1024 * 1024))
                .transpose()?,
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
        let (mut challenge, plan, roots, gpu_trust, gpu_mapping) = {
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
        let verification_deadline = permit
            .phase_deadline(teeport_runtime::Phase::Verification)
            .map_err(runtime_error)?;
        let credential = credential.with_venice_credential(|bytes| {
            std::str::from_utf8(bytes)
                .map_err(|_| Error::InvalidCredential)
                .and_then(|s| Credential::new(s.to_owned()).map_err(|_| Error::InvalidCredential))
        })?;
        let context = self
            .transport
            .start_admission(&mut challenge, credential)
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
        let bytes = tokio::time::timeout_at(
            verification_deadline,
            permit.run_phase(
                teeport_runtime::Phase::Verification,
                self.transport.venice(&context, &endpoint, &model),
            ),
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
        let fallback_collateral = self.collateral.clone();
        let credential_context = *context.identity();
        let (permit, admitted) = tokio::time::timeout_at(
            verification_deadline,
            permit.blocking(move |permit, cancelled| {
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(Error::AdmissionDenied);
                }
                let evidence =
                    Evidence::parse(&bytes, &plan, &nonce.0, fallback_collateral.as_deref())?;
                let sample = sample_clock().map_err(|_| Error::AdmissionDenied)?;
                let health = sample.assess(None).map_err(|_| Error::AdmissionDenied)?;
                let lower = health.earliest_utc().as_secs();
                let upper = ceil(health.latest_utc())?;
                let collateral = evidence.collateral;
                let cpu = OfflineCpuVerifier::from_acquired(collateral.clone())
                    .map_err(|_| Error::AdmissionDenied)?
                    .verify_framed(&evidence.quote, plan.quote_framing, lower, upper)
                    .map_err(|_| Error::AdmissionDenied)?;
                if cancelled.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(Error::AdmissionDenied);
                }
                let measurements = boot
                    .verify(
                        &cpu,
                        &collateral,
                        evidence.event_log.as_bytes(),
                        &evidence.vm_config,
                        cancelled,
                    )
                    .map_err(|_| Error::AdmissionDenied)?;
                let tokens = match evidence.gpu {
                    GpuInput::Signed(tokens) => tokens,
                    GpuInput::Raw(payload) => {
                        if payload.len() > 8_388_608 {
                            return Err(Error::AdmissionDenied);
                        }
                        return Err(Error::VerificationUnavailable);
                    }
                };
                let gpu = SignedGpuVerifier::new(&gpu_trust, &gpu_mapping)
                    .map_err(|_| Error::AdmissionDenied)?
                    .verify(
                        &tokens,
                        &nonce.0,
                        lower,
                        upper,
                        plan.declared_serving_gpu_count,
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
                        teeport_policy::AdmissionEvidence {
                            key: evidence.key,
                            cpu: &cpu,
                            boot: &measurements,
                            gpu: &gpu,
                            execution: &execution,
                        },
                    )
                    .map_err(|_| Error::AdmissionDenied)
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
    Signed(Vec<String>),
    Raw(String),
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
            "collateral",
            "nvidia_payload",
            "gpu_tokens",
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
        let collateral_aliases = [
            p.get("collateral"),
            p.get("attestation").and_then(|a| a.get("collateral")),
            nested.and_then(|a| a.get("collateral")),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>();
        if collateral_aliases.windows(2).any(|v| v[0] != v[1]) {
            return Err(Error::AdmissionDenied);
        }
        let inline_collateral = collateral_aliases.first();
        let collateral = if let Some(value) = inline_collateral {
            serde_json::to_vec(value).map_err(|_| Error::AdmissionDenied)?
        } else {
            fallback_collateral
                .ok_or(Error::VerificationUnavailable)?
                .to_vec()
        };
        let gpu = if let Some(tokens) = p.get("gpu_tokens") {
            if p.get("nvidia_payload").is_some() {
                return Err(Error::AdmissionDenied);
            }
            GpuInput::Signed(
                serde_json::from_value(tokens.clone()).map_err(|_| Error::AdmissionDenied)?,
            )
        } else {
            let payload = field("nvidia_payload")?;
            let shape = teeport_attestation::parse_evidence_json(payload.as_bytes())
                .map_err(|_| Error::AdmissionDenied)?;
            if shape.is_array() {
                GpuInput::Signed(serde_json::from_value(shape).map_err(|_| Error::AdmissionDenied)?)
            } else {
                let records = shape["evidence_list"]
                    .as_array()
                    .ok_or(Error::AdmissionDenied)?;
                if !matches!(shape["arch"].as_str(), Some("HOPPER" | "BLACKWELL"))
                    || records.is_empty()
                    || records.len() > 8
                    || shape["nonce"].as_str() != Some(hex::encode(nonce).as_str())
                    || records.iter().any(|r| {
                        r["certificate"].as_str().is_none() || r["evidence"].as_str().is_none()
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
}
