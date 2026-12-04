//! Necessary lifetime checks, never evidence authentication or authorization.
//!
//! Inputs are caller-supplied observations and bounds. Success does not establish
//! their provenance, current policy/floor, revocation, credential scope or request
//! liveness. The policy owner must check those independently at each boundary and
//! obtain fresh host clock samples. No type here can authorize inference/release.

use crate::Error;
use std::time::Duration;
use teeport_foundation::clock::{ClockHealth, ClockSample};

/// Profile bounds, all finite and no greater than the frozen minimum profile.
#[derive(Clone, Copy)]
pub struct TimingLimits {
    pub challenge: Duration,
    pub dispatch: Duration,
    pub acquisition: Duration,
    pub execution: Duration,
    pub uncertainty: Duration,
}

/// Intersection of every required artifact, key and policy validity interval.
/// Supplying this interval does not authenticate any of those artifacts.
#[derive(Clone, Copy)]
pub struct ValidityWindow {
    pub not_before: Duration,
    pub expires: Duration,
}

/// Challenge start, initial clock observation and immutable outer request bound.
pub struct AcquisitionTiming {
    pub started: Duration,
    pub sample: ClockSample,
    pub outer_deadline: Duration,
}

/// Single-use temporal state, not an admitted route or a dispatch capability.
///
/// ```compile_fail
/// fn duplicate(t: teeport_policy::timing::DispatchTiming) { let copy = t.clone(); }
/// ```
pub struct DispatchTiming {
    sample: ClockSample,
    deadline: Duration,
    validity: ValidityWindow,
    outer_deadline: Duration,
    limits: TimingLimits,
    observed_use_deadline: Option<Duration>,
}

/// Fixed execution/release timing, not an inference lease or release permission.
///
/// ```compile_fail
/// fn duplicate(t: teeport_policy::timing::ExecutionTiming) { let copy = t.clone(); }
/// ```
pub struct ExecutionTiming {
    sample: ClockSample,
    deadline: Duration,
    validity: ValidityWindow,
    uncertainty: Duration,
}

impl TimingLimits {
    fn validate(self) -> Result<(), Error> {
        for (value, maximum) in [
            (self.challenge, 60),
            (self.dispatch, 60),
            (self.acquisition, 30),
            (self.execution, 180),
            (self.uncertainty, 30),
        ] {
            if value.is_zero() || value > Duration::from_secs(maximum) {
                return Err(Error::Invalid);
            }
        }
        Ok(())
    }
}

fn health(
    sample: &ClockSample,
    previous: Option<&ClockSample>,
    uncertainty: Duration,
) -> Result<ClockHealth, Error> {
    let health = sample.assess(previous).map_err(|_| Error::TimeUntrusted)?;
    if health.uncertainty() > uncertainty {
        return Err(Error::TimeUntrusted);
    }
    Ok(health)
}

impl DispatchTiming {
    /// Evaluate supplied acquisition observations without creating authorization.
    pub fn evaluate(
        acquisition: AcquisitionTiming,
        current: ClockSample,
        validity: ValidityWindow,
        limits: TimingLimits,
    ) -> Result<Self, Error> {
        limits.validate()?;
        health(&acquisition.sample, None, limits.uncertainty)?;
        let health = health(&current, Some(&acquisition.sample), limits.uncertainty)?;
        let now = current.elapsed.monotonic_after;
        if acquisition.started > acquisition.sample.elapsed.monotonic_before {
            return Err(Error::TimeUntrusted);
        }
        if now
            .checked_sub(acquisition.started)
            .ok_or(Error::TimeUntrusted)?
            > limits.acquisition
            || !health.fits_validity(validity.not_before, validity.expires)
        {
            return Err(Error::Expired);
        }
        let challenge_end = acquisition
            .started
            .checked_add(limits.challenge)
            .ok_or(Error::Expired)?;
        let admission_end = now.checked_add(limits.dispatch).ok_or(Error::Expired)?;
        // Latest UTC already includes uncertainty. Convert only the remaining
        // conservative validity interval to a monotonic bound.
        let remaining = validity
            .expires
            .checked_sub(health.latest_utc())
            .ok_or(Error::Expired)?;
        let validity_end = now.checked_add(remaining).ok_or(Error::Expired)?;
        let deadline = challenge_end
            .min(admission_end)
            .min(validity_end)
            .min(acquisition.outer_deadline);
        if now >= deadline {
            return Err(Error::Expired);
        }
        Ok(Self {
            sample: current,
            deadline,
            validity,
            outer_deadline: acquisition.outer_deadline,
            limits,
            observed_use_deadline: None,
        })
    }

    /// Limited-profile local authorization horizon, not remote key issuance/age.
    pub fn evaluate_observed_use(
        acquisition: AcquisitionTiming,
        current: ClockSample,
        mut validity: ValidityWindow,
        limits: TimingLimits,
        horizon: Duration,
    ) -> Result<Self, Error> {
        if horizon.is_zero() || horizon > Duration::from_secs(3600) {
            return Err(Error::Invalid);
        }
        let utc_cutoff = health(&acquisition.sample, None, limits.uncertainty)?
            .earliest_utc()
            .checked_add(horizon)
            .ok_or(Error::Expired)?;
        let monotonic_cutoff = acquisition
            .started
            .checked_add(horizon)
            .ok_or(Error::Expired)?;
        validity.expires = validity.expires.min(utc_cutoff);
        let mut result = Self::evaluate(acquisition, current, validity, limits)?;
        result.deadline = result.deadline.min(monotonic_cutoff);
        result.observed_use_deadline = Some(monotonic_cutoff);
        Ok(result)
    }

    /// Consume on success or failure, using a fresh actual-dispatch observation.
    /// Queue/acquisition time consumes the outer budget. Expiring artifacts may
    /// not silently shorten the requested execution allowance.
    pub fn start(
        self,
        current: ClockSample,
        requested_execution: Duration,
    ) -> Result<ExecutionTiming, Error> {
        self.observe_start(current, requested_execution)
    }

    pub(crate) fn observe_start(
        &self,
        current: ClockSample,
        requested_execution: Duration,
    ) -> Result<ExecutionTiming, Error> {
        let health = health(&current, Some(&self.sample), self.limits.uncertainty)?;
        let now = current.elapsed.monotonic_after;
        if now >= self.deadline
            || requested_execution.is_zero()
            || requested_execution > self.limits.execution
        {
            return Err(Error::Expired);
        }
        let allowance =
            requested_execution.min(self.outer_deadline.checked_sub(now).ok_or(Error::Expired)?);
        let release_latest = health
            .latest_utc()
            .checked_add(allowance)
            .ok_or(Error::Expired)?;
        if allowance.is_zero()
            || health.earliest_utc() < self.validity.not_before
            || release_latest >= self.validity.expires
            || self.observed_use_deadline.is_some_and(|end| {
                now.checked_add(allowance)
                    .is_none_or(|release| release >= end)
            })
        {
            return Err(Error::Expired);
        }
        Ok(ExecutionTiming {
            sample: current,
            deadline: now.checked_add(allowance).ok_or(Error::Expired)?,
            validity: self.validity,
            uncertainty: self.limits.uncertainty,
        })
    }
}

impl ExecutionTiming {
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Consume the temporal state at release. This does not reapply the initial
    /// challenge/dispatch TTL and cannot authorize partial or complete output.
    pub fn finish(self, current: ClockSample) -> Result<(), Error> {
        self.check(current)
    }

    pub fn check(&self, current: ClockSample) -> Result<(), Error> {
        let health = health(&current, Some(&self.sample), self.uncertainty)?;
        if current.elapsed.monotonic_after >= self.deadline
            || !health.fits_validity(self.validity.not_before, self.validity.expires)
        {
            return Err(Error::Expired);
        }
        Ok(())
    }
}
