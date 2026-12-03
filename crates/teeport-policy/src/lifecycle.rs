//! Test-only lifecycle scaffolding, not a production admission implementation.
//! Synthetic proof markers exercise context, expiry and single-use invariants.

mod slice;

use crate::timing::{
    AcquisitionTiming, DispatchTiming, ExecutionTiming, TimingLimits as AdmissionLimits,
    ValidityWindow,
};
use crate::{Error, PolicyDigest};
use std::time::Duration;
use teeport_crypto::CanonicalPublicKey;
use teeport_foundation::{clock::ClockSample, policy::PolicyFloorRecord};

#[derive(Clone, Eq, PartialEq)]
struct Context {
    account_partition: [u8; 32],
    request: [u8; 32],
    route: String,
    model: String,
    protocol: String,
    key: CanonicalPublicKey,
    challenge: [u8; 32],
    evidence: PolicyDigest,
    verifier_package: PolicyDigest,
    policy: PolicyDigest,
    epoch: u64,
    generation: u64,
}

// This entire module is compiled only under cfg(test).
enum Authentication {
    Fixture,
}
struct Authenticated<T> {
    context: Context,
    not_before: Duration,
    expires: Duration,
    _claim: T,
    _authentication: Authentication,
}
struct Cpu;
struct KeyNonce;
struct Workload;
struct GpuState;
enum Relationship {
    BootBound,
}
struct ConfidentialServingPath;
struct VerifiedEvidence {
    cpu: Authenticated<Cpu>,
    key_nonce: Authenticated<KeyNonce>,
    workload: Authenticated<Workload>,
    gpu: Authenticated<GpuState>,
    relationship: Authenticated<Relationship>,
    serving: Authenticated<ConfidentialServingPath>,
}
struct AppraisalWindow {
    acquisition_start: Duration,
    acquisition_sample: ClockSample,
    outer_deadline: Duration,
    policy_not_before: Duration,
    policy_expiry: Duration,
}
struct AdmittedRoute {
    context: Context,
    timing: DispatchTiming,
}
struct InFlightLease {
    context: Context,
    timing: ExecutionTiming,
}
struct Boundary<'a> {
    context: &'a Context,
    floor: &'a PolicyFloorRecord,
    sample: ClockSample,
    cancellation: Cancellation,
}
#[derive(Clone, Copy)]
enum Cancellation {
    Active,
    Cancelled,
    Revoked,
}

impl Boundary<'_> {
    fn check(&self, context: &Context) -> Result<(), Error> {
        match self.cancellation {
            Cancellation::Active => {}
            Cancellation::Cancelled | Cancellation::Revoked => return Err(Error::Cancelled),
        }
        if self.context != context {
            return Err(Error::ContextMismatch);
        }
        self.floor.check_matches(context.epoch, context.policy)?;
        Ok(())
    }
}

impl VerifiedEvidence {
    fn appraise(
        self,
        expected: Context,
        boundary: &Boundary<'_>,
        window: AppraisalWindow,
        limits: AdmissionLimits,
    ) -> Result<AdmittedRoute, Error> {
        let AppraisalWindow {
            acquisition_start,
            acquisition_sample,
            outer_deadline,
            policy_not_before,
            policy_expiry,
        } = window;
        boundary.check(&expected)?;
        let proofs = [
            (&self.cpu.context, self.cpu.not_before, self.cpu.expires),
            (
                &self.key_nonce.context,
                self.key_nonce.not_before,
                self.key_nonce.expires,
            ),
            (
                &self.workload.context,
                self.workload.not_before,
                self.workload.expires,
            ),
            (&self.gpu.context, self.gpu.not_before, self.gpu.expires),
            (
                &self.relationship.context,
                self.relationship.not_before,
                self.relationship.expires,
            ),
            (
                &self.serving.context,
                self.serving.not_before,
                self.serving.expires,
            ),
        ];
        let (mut not_before, mut expiry) = (policy_not_before, policy_expiry);
        for (context, start, end) in proofs {
            if context != &expected {
                return Err(Error::BindingMissing);
            }
            not_before = not_before.max(start);
            expiry = expiry.min(end);
        }
        Ok(AdmittedRoute {
            context: expected,
            timing: DispatchTiming::evaluate(
                AcquisitionTiming {
                    started: acquisition_start,
                    sample: acquisition_sample,
                    outer_deadline,
                },
                boundary.sample,
                ValidityWindow {
                    not_before,
                    expires: expiry,
                },
                limits,
            )?,
        })
    }
}

impl AdmittedRoute {
    /// Consumes even a failed attempt. The future adapter must seal and send
    /// only the key/route carried by the returned lease, never caller overrides.
    fn dispatch(
        self,
        boundary: &Boundary<'_>,
        requested_execution: Duration,
    ) -> Result<InFlightLease, Error> {
        boundary.check(&self.context)?;
        Ok(InFlightLease {
            context: self.context,
            timing: self.timing.start(boundary.sample, requested_execution)?,
        })
    }
}
impl InFlightLease {
    /// Single-use release check. It authorizes no partial output, and a failed
    /// check consumes the lease. Initial challenge/dispatch TTL is not rechecked.
    fn release(self, boundary: &Boundary<'_>) -> Result<(), Error> {
        boundary.check(&self.context)?;
        self.timing.finish(boundary.sample)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use teeport_foundation::clock::{ElapsedWindow, KernelClockStatus};
    pub(super) fn seconds(s: u64) -> Duration {
        Duration::from_secs(s)
    }
    fn sample(at: u64) -> ClockSample {
        ClockSample {
            utc_before: seconds(1000 + at),
            utc: seconds(1000 + at),
            elapsed: ElapsedWindow {
                monotonic_before: seconds(at),
                monotonic_after: seconds(at),
                boottime_before: seconds(at),
                boottime_after: seconds(at),
            },
            kernel: KernelClockStatus {
                state: 0,
                flags: 0,
                maxerror_micros: 0,
            },
        }
    }
    pub(super) fn context() -> Context {
        Context {
            account_partition: [1; 32],
            request: [2; 32],
            route: "route".into(),
            model: "model".into(),
            protocol: "venice-legacy".into(),
            key: teeport_crypto::ReplyKey::generate().unwrap().public_key(),
            challenge: [3; 32],
            evidence: PolicyDigest::hash(b"evidence").unwrap(),
            verifier_package: PolicyDigest::hash(b"verifier").unwrap(),
            policy: PolicyDigest::hash(b"policy").unwrap(),
            epoch: 1,
            generation: 1,
        }
    }
    fn proof<T>(context: &Context, claim: T, expiry: u64) -> Authenticated<T> {
        Authenticated {
            context: context.clone(),
            not_before: seconds(900),
            expires: seconds(expiry),
            _claim: claim,
            _authentication: Authentication::Fixture,
        }
    }
    fn evidence(c: &Context, expiry: u64) -> VerifiedEvidence {
        VerifiedEvidence {
            cpu: proof(c, Cpu, expiry),
            key_nonce: proof(c, KeyNonce, expiry),
            workload: proof(c, Workload, expiry),
            gpu: proof(c, GpuState, expiry),
            relationship: proof(c, Relationship::BootBound, expiry),
            serving: proof(c, ConfidentialServingPath, expiry),
        }
    }
    pub(super) fn floor(c: &Context) -> PolicyFloorRecord {
        PolicyFloorRecord::new(c.epoch, c.policy).unwrap()
    }
    pub(super) fn boundary<'a>(
        c: &'a Context,
        floor: &'a PolicyFloorRecord,
        at: u64,
    ) -> Boundary<'a> {
        Boundary {
            context: c,
            floor,
            sample: sample(at),
            cancellation: Cancellation::Active,
        }
    }
    pub(super) fn admit(c: &Context, expiry: u64, outer: u64) -> AdmittedRoute {
        evidence(c, expiry)
            .appraise(
                c.clone(),
                &boundary(c, &floor(c), 10),
                AppraisalWindow {
                    acquisition_start: seconds(0),
                    acquisition_sample: sample(0),
                    outer_deadline: seconds(outer),
                    policy_not_before: seconds(900),
                    policy_expiry: seconds(expiry),
                },
                AdmissionLimits {
                    challenge: seconds(60),
                    dispatch: seconds(60),
                    acquisition: seconds(30),
                    execution: seconds(180),
                    uncertainty: seconds(30),
                },
            )
            .unwrap()
    }
    #[test]
    fn generation_can_outlive_initial_dispatch_window() {
        let c = context();
        let f = floor(&c);
        let lease = admit(&c, 1400, 180)
            .dispatch(&boundary(&c, &f, 20), seconds(180))
            .unwrap();
        assert_eq!(lease.timing.deadline(), seconds(180));
        assert_eq!(lease.release(&boundary(&c, &f, 179)), Ok(()));
    }
    #[test]
    fn dispatch_deadline_is_strict_and_single_attempt_consumes() {
        let c = context();
        let f = floor(&c);
        assert!(admit(&c, 1400, 180)
            .dispatch(&boundary(&c, &f, 59), seconds(100))
            .is_ok());
        assert!(matches!(
            admit(&c, 1400, 180).dispatch(&boundary(&c, &f, 60), seconds(100)),
            Err(Error::Expired)
        ));
    }
    #[test]
    fn evidence_must_cover_entire_remaining_budget_strictly() {
        let c = context();
        let f = floor(&c);
        for expiry in [1100, 1180] {
            assert!(matches!(
                admit(&c, expiry, 180).dispatch(&boundary(&c, &f, 20), seconds(180)),
                Err(Error::Expired)
            ));
        }
        assert!(admit(&c, 1181, 180)
            .dispatch(&boundary(&c, &f, 20), seconds(180))
            .is_ok());
    }
    #[test]
    fn lease_expiry_cancellation_and_revocation_suppress_release() {
        let c = context();
        let f = floor(&c);
        let lease = || {
            admit(&c, 1400, 180)
                .dispatch(&boundary(&c, &f, 20), seconds(180))
                .unwrap()
        };
        assert_eq!(lease().release(&boundary(&c, &f, 180)), Err(Error::Expired));
        for state in [Cancellation::Cancelled, Cancellation::Revoked] {
            let mut b = boundary(&c, &f, 80);
            b.cancellation = state;
            assert_eq!(lease().release(&b), Err(Error::Cancelled));
        }
    }
    pub(super) fn context_changes(c: &Context) -> Vec<Context> {
        let mut changes = Vec::new();
        macro_rules! changed {
            ($field:ident, $value:expr) => {{
                let mut x = c.clone();
                x.$field = $value;
                changes.push(x);
            }};
        }
        changed!(account_partition, [9; 32]);
        changed!(request, [9; 32]);
        changed!(route, "other".into());
        changed!(model, "other".into());
        changed!(protocol, "other".into());
        changed!(challenge, [9; 32]);
        changed!(
            key,
            teeport_crypto::ReplyKey::generate().unwrap().public_key()
        );
        changed!(evidence, PolicyDigest::hash(b"other").unwrap());
        changed!(verifier_package, PolicyDigest::hash(b"other").unwrap());
        changed!(policy, PolicyDigest::hash(b"other").unwrap());
        changed!(epoch, 2);
        changed!(generation, 2);
        changes
    }
    #[test]
    fn every_context_component_is_bound_at_dispatch_and_release() {
        let c = context();
        let f = floor(&c);
        for x in context_changes(&c) {
            assert!(matches!(
                admit(&c, 1400, 180).dispatch(&boundary(&x, &f, 20), seconds(180)),
                Err(Error::ContextMismatch)
            ));
            let lease = admit(&c, 1400, 180)
                .dispatch(&boundary(&c, &f, 20), seconds(180))
                .unwrap();
            assert_eq!(
                lease.release(&boundary(&x, &f, 80)),
                Err(Error::ContextMismatch)
            );
        }
    }
    #[test]
    fn floor_is_checked_at_dispatch_and_release() {
        let c = context();
        for f in [
            PolicyFloorRecord::new(2, c.policy).unwrap(),
            PolicyFloorRecord::new(1, PolicyDigest::hash(b"substitute").unwrap()).unwrap(),
        ] {
            assert!(admit(&c, 1400, 180)
                .dispatch(&boundary(&c, &f, 20), seconds(180))
                .is_err());
            let lease = admit(&c, 1400, 180)
                .dispatch(&boundary(&c, &floor(&c), 20), seconds(180))
                .unwrap();
            assert!(lease.release(&boundary(&c, &f, 80)).is_err());
        }
    }
    #[test]
    fn clock_failure_at_either_boundary_denies() {
        let c = context();
        let f = floor(&c);
        for mutation in 0..4 {
            let bad = |at| {
                let mut b = boundary(&c, &f, at);
                match mutation {
                    0 => b.sample.kernel.flags = 0x40,
                    1 => b.sample.kernel.maxerror_micros = 30_000_001,
                    2 => b.sample.utc = seconds(900),
                    _ => {
                        b.sample.elapsed.boottime_before += seconds(1);
                        b.sample.elapsed.boottime_after += seconds(1);
                    }
                }
                b
            };
            assert!(matches!(
                admit(&c, 1400, 180).dispatch(&bad(20), seconds(180)),
                Err(Error::TimeUntrusted)
            ));
            let lease = admit(&c, 1400, 180)
                .dispatch(&boundary(&c, &f, 20), seconds(180))
                .unwrap();
            assert_eq!(lease.release(&bad(80)), Err(Error::TimeUntrusted));
        }
    }
    #[test]
    fn mismatched_authenticated_proof_cannot_be_combined() {
        let c = context();
        let mut e = evidence(&c, 1400);
        e.relationship.context.challenge = [9; 32];
        let result = e.appraise(
            c.clone(),
            &boundary(&c, &floor(&c), 10),
            AppraisalWindow {
                acquisition_start: seconds(0),
                acquisition_sample: sample(0),
                outer_deadline: seconds(180),
                policy_not_before: seconds(900),
                policy_expiry: seconds(1400),
            },
            AdmissionLimits {
                challenge: seconds(60),
                dispatch: seconds(60),
                acquisition: seconds(30),
                execution: seconds(180),
                uncertainty: seconds(30),
            },
        );
        assert!(matches!(result, Err(Error::BindingMissing)));
    }
    #[test]
    fn acquisition_must_finish_within_its_own_budget() {
        let c = context();
        let f = floor(&c);
        for (at, allowed) in [(30, true), (31, false)] {
            let result = evidence(&c, 1400).appraise(
                c.clone(),
                &boundary(&c, &f, at),
                AppraisalWindow {
                    acquisition_start: seconds(0),
                    acquisition_sample: sample(0),
                    outer_deadline: seconds(180),
                    policy_not_before: seconds(900),
                    policy_expiry: seconds(1400),
                },
                AdmissionLimits {
                    challenge: seconds(60),
                    dispatch: seconds(60),
                    acquisition: seconds(30),
                    execution: seconds(180),
                    uncertainty: seconds(30),
                },
            );
            assert_eq!(result.is_ok(), allowed);
        }
    }
    #[test]
    fn validity_expiry_at_release_suppresses_even_with_remaining_lease() {
        let c = context();
        let f = floor(&c);
        let lease = admit(&c, 1181, 180)
            .dispatch(&boundary(&c, &f, 20), seconds(180))
            .unwrap();
        let mut release = boundary(&c, &f, 179);
        release.sample.utc_before += seconds(2);
        release.sample.utc += seconds(2);
        assert_eq!(lease.release(&release), Err(Error::Expired));
    }
    #[test]
    fn dispatch_and_release_counters_do_not_report_denial_as_success() {
        struct Harness {
            sends: usize,
            releases: usize,
            cancellations: usize,
        }
        impl Harness {
            fn run(
                &mut self,
                admitted: AdmittedRoute,
                dispatch: &Boundary<'_>,
                release: &Boundary<'_>,
            ) {
                let Ok(lease) = admitted.dispatch(dispatch, seconds(180)) else {
                    return;
                };
                self.sends += 1;
                match lease.release(release) {
                    Ok(()) => self.releases += 1,
                    Err(_) => self.cancellations += 1,
                }
            }
        }
        let c = context();
        let f = floor(&c);
        let mut h = Harness {
            sends: 0,
            releases: 0,
            cancellations: 0,
        };
        h.run(
            admit(&c, 1400, 180),
            &boundary(&c, &f, 60),
            &boundary(&c, &f, 80),
        );
        assert_eq!((h.sends, h.releases, h.cancellations), (0, 0, 0));
        let mut revoked = boundary(&c, &f, 80);
        revoked.cancellation = Cancellation::Revoked;
        h.run(admit(&c, 1400, 180), &boundary(&c, &f, 20), &revoked);
        assert_eq!((h.sends, h.releases, h.cancellations), (1, 0, 1));
        h.run(
            admit(&c, 1400, 180),
            &boundary(&c, &f, 20),
            &boundary(&c, &f, 179),
        );
        assert_eq!((h.sends, h.releases, h.cancellations), (2, 1, 1));
    }
}
