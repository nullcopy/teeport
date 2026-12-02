//! Read-only host clock input and pure, fail-closed snapshot assessment.
//!
//! A healthy snapshot is not admission and is not a reusable proof of current
//! time. Obtain a new sample at each admission, dispatch and release boundary.
//! A continuity failure invalidates existing time-dependent state; restoring
//! health requires fresh sampling and reappraisal by the caller.

use std::time::Duration;

use thiserror::Error;

pub const MAX_UNCERTAINTY: Duration = Duration::from_secs(30);
pub const MAX_WALL_DIVERGENCE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum ClockError {
    #[error("clock_platform_unsupported")]
    UnsupportedPlatform,
    #[error("clock_query_failed")]
    QueryFailed,
    #[error("clock_read_failed")]
    ReadFailed,
    #[error("clock_state_untrusted")]
    StateUntrusted,
    #[error("clock_status_untrusted")]
    StatusUntrusted,
    #[error("clock_maxerror_invalid")]
    MaxerrorInvalid,
    #[error("clock_arithmetic_overflow")]
    Overflow,
    #[error("clock_uncertainty_exceeded")]
    UncertaintyExceeded,
    #[error("clock_elapsed_invalid")]
    ElapsedInvalid,
    #[error("clock_suspend_detected")]
    SuspendDetected,
    #[error("clock_wall_rollback")]
    WallRollback,
    #[error("clock_wall_divergence")]
    WallDivergence,
}

/// Raw kernel observations; they are not health claims. `maxerror` is always
/// microseconds, independently of the STA_NANO time-output flag.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct KernelClockStatus {
    pub state: i64,
    pub flags: i32,
    pub maxerror_micros: i64,
}

/// The monotonic interval encloses the boot-time interval and UTC/kernel query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ElapsedWindow {
    pub monotonic_before: Duration,
    pub boottime_before: Duration,
    pub boottime_after: Duration,
    pub monotonic_after: Duration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockSample {
    /// CLOCK_REALTIME before the kernel query, since the Unix epoch.
    pub utc_before: Duration,
    /// CLOCK_REALTIME after the kernel query, sampled within `elapsed`.
    pub utc: Duration,
    pub elapsed: ElapsedWindow,
    pub kernel: KernelClockStatus,
}

/// The uncertainty interval at this snapshot only. No future clock health,
/// policy validity, evidence authenticity or authorization is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClockHealth {
    utc: Duration,
    uncertainty: Duration,
    earliest_utc: Duration,
    latest_utc: Duration,
}

impl ClockHealth {
    pub fn utc(&self) -> Duration {
        self.utc
    }

    pub fn uncertainty(&self) -> Duration {
        self.uncertainty
    }

    pub fn earliest_utc(&self) -> Duration {
        self.earliest_utc
    }

    pub fn latest_utc(&self) -> Duration {
        self.latest_utc
    }

    /// Uses the half-open validity interval with no positive expiry grace.
    pub fn fits_validity(&self, not_before: Duration, not_after: Duration) -> bool {
        not_before < not_after && self.earliest_utc >= not_before && self.latest_utc < not_after
    }
}

impl ElapsedWindow {
    fn duration(&self) -> Result<Duration, ClockError> {
        let monotonic = self
            .monotonic_after
            .checked_sub(self.monotonic_before)
            .ok_or(ClockError::ElapsedInvalid)?;
        let boot = self
            .boottime_after
            .checked_sub(self.boottime_before)
            .ok_or(ClockError::ElapsedInvalid)?;
        if boot > monotonic {
            return Err(ClockError::SuspendDetected);
        }
        Ok(monotonic)
    }

    /// The offset interval accounts for non-simultaneous elapsed-clock reads.
    /// Disjoint intervals detect suspend without a permissive fixed tolerance.
    fn boot_offset_interval(&self) -> (i128, i128) {
        // Even Duration::MAX expressed in nanoseconds fits in a signed i128.
        (
            self.boottime_after.as_nanos() as i128 - self.monotonic_after.as_nanos() as i128,
            self.boottime_before.as_nanos() as i128 - self.monotonic_before.as_nanos() as i128,
        )
    }

    fn check_continuity(&self, previous: &Self) -> Result<(), ClockError> {
        self.duration()?;
        previous.duration()?;
        if self.monotonic_before < previous.monotonic_after
            || self.boottime_before < previous.boottime_after
        {
            return Err(ClockError::ElapsedInvalid);
        }
        let (lower, upper) = self.boot_offset_interval();
        let (previous_lower, previous_upper) = previous.boot_offset_interval();
        if lower > previous_upper {
            return Err(ClockError::SuspendDetected);
        }
        if upper < previous_lower {
            return Err(ClockError::ElapsedInvalid);
        }
        Ok(())
    }
}

impl ClockSample {
    fn snapshot_health(&self) -> Result<ClockHealth, ClockError> {
        // Linux TIME_OK through TIME_WAIT are the supported non-error states.
        // Unknown states, including negative results, are never synchronization.
        if !(0..=4).contains(&self.kernel.state) {
            return Err(ClockError::StateUntrusted);
        }
        const STA_UNSYNC: i32 = 0x0040;
        const STA_CLOCKERR: i32 = 0x1000;
        const KNOWN_STATUS_FLAGS: i32 = 0xffff;
        if self.kernel.flags & (STA_UNSYNC | STA_CLOCKERR) != 0
            || self.kernel.flags & !KNOWN_STATUS_FLAGS != 0
        {
            return Err(ClockError::StatusUntrusted);
        }
        let maxerror = u64::try_from(self.kernel.maxerror_micros)
            .map_err(|_| ClockError::MaxerrorInvalid)?
            .checked_mul(1000)
            .ok_or(ClockError::Overflow)?;
        let sampling_interval = self.elapsed.duration()?;
        let uncertainty = Duration::from_nanos(maxerror)
            .checked_add(sampling_interval)
            .ok_or(ClockError::Overflow)?;
        if uncertainty > MAX_UNCERTAINTY {
            return Err(ClockError::UncertaintyExceeded);
        }
        let wall_interval = self
            .utc
            .checked_sub(self.utc_before)
            .ok_or(ClockError::WallRollback)?;
        if wall_interval
            > sampling_interval
                .checked_add(MAX_WALL_DIVERGENCE)
                .ok_or(ClockError::Overflow)?
        {
            return Err(ClockError::WallDivergence);
        }
        Ok(ClockHealth {
            utc: self.utc,
            uncertainty,
            earliest_utc: self
                .utc
                .checked_sub(uncertainty)
                .ok_or(ClockError::Overflow)?,
            latest_utc: self
                .utc
                .checked_add(uncertainty)
                .ok_or(ClockError::Overflow)?,
        })
    }

    /// Assesses a freshly acquired sample, optionally against the last sample.
    /// Reusing a stored sample cannot establish current health.
    pub fn assess(&self, previous: Option<&Self>) -> Result<ClockHealth, ClockError> {
        let health = self.snapshot_health()?;
        if let Some(previous) = previous {
            previous.snapshot_health()?;
            self.elapsed.check_continuity(&previous.elapsed)?;
            let utc_elapsed = self
                .utc
                .checked_sub(previous.utc)
                .ok_or(ClockError::WallRollback)?;
            let minimum_elapsed = self
                .elapsed
                .monotonic_before
                .checked_sub(previous.elapsed.monotonic_after)
                .ok_or(ClockError::ElapsedInvalid)?;
            let maximum_elapsed = self
                .elapsed
                .monotonic_after
                .checked_sub(previous.elapsed.monotonic_before)
                .ok_or(ClockError::ElapsedInvalid)?;
            if utc_elapsed
                > maximum_elapsed
                    .checked_add(MAX_WALL_DIVERGENCE)
                    .ok_or(ClockError::Overflow)?
                || utc_elapsed
                    .checked_add(MAX_WALL_DIVERGENCE)
                    .ok_or(ClockError::Overflow)?
                    < minimum_elapsed
            {
                return Err(ClockError::WallDivergence);
            }
        }
        Ok(health)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn query_kernel_with(
    query: impl FnOnce(&mut libc::timex) -> libc::c_long,
) -> Result<KernelClockStatus, ClockError> {
    // SAFETY: timex consists of integer fields; all-zero initialization is valid.
    // In particular, modes=0 requests only a read, never a clock adjustment.
    let mut timex: libc::timex = unsafe { std::mem::zeroed() };
    timex.modes = 0;
    let state = query(&mut timex);
    if state == -1 {
        return Err(ClockError::QueryFailed);
    }
    Ok(KernelClockStatus {
        state,
        flags: timex.status,
        maxerror_micros: timex.maxerror,
    })
}

/// Queries raw SYS_adjtimex with modes=0. It never calls glibc's adjtimex
/// wrapper, clock_adjtime, or any clock setter. Unhealthy kernel observations
/// remain observations; `ClockSample::assess` must reject them.
pub fn query_kernel_clock() -> Result<KernelClockStatus, ClockError> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        query_kernel_with(|timex| {
            // SAFETY: the initialized timex lives for this call and has the
            // target ABI expected by SYS_adjtimex. modes is always zero.
            unsafe { libc::syscall(libc::SYS_adjtimex, timex as *mut libc::timex) }
        })
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        Err(ClockError::UnsupportedPlatform)
    }
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn read_clock(id: libc::clockid_t) -> Result<Duration, ClockError> {
    // SAFETY: timespec contains only integer fields and the pointer is writable
    // for the complete clock_gettime invocation.
    let mut time: libc::timespec = unsafe { std::mem::zeroed() };
    if unsafe { libc::clock_gettime(id, &mut time) } != 0 {
        return Err(ClockError::ReadFailed);
    }
    duration_from_timespec(time.tv_sec, time.tv_nsec)
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn duration_from_timespec(seconds: i64, nanoseconds: i64) -> Result<Duration, ClockError> {
    let seconds = u64::try_from(seconds).map_err(|_| ClockError::ReadFailed)?;
    if !(0..1_000_000_000).contains(&nanoseconds) {
        return Err(ClockError::ReadFailed);
    }
    Ok(Duration::new(seconds, nanoseconds as u32))
}

/// Captures UTC and both elapsed clocks around the raw read-only kernel query.
/// Failure never falls back to SystemTime or unchecked wall time.
pub fn sample_clock() -> Result<ClockSample, ClockError> {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        let monotonic_before = read_clock(libc::CLOCK_MONOTONIC)?;
        let boottime_before = read_clock(libc::CLOCK_BOOTTIME)?;
        let utc_before = read_clock(libc::CLOCK_REALTIME)?;
        let kernel = query_kernel_clock()?;
        let utc = read_clock(libc::CLOCK_REALTIME)?;
        let boottime_after = read_clock(libc::CLOCK_BOOTTIME)?;
        let monotonic_after = read_clock(libc::CLOCK_MONOTONIC)?;
        Ok(ClockSample {
            utc_before,
            utc,
            elapsed: ElapsedWindow {
                monotonic_before,
                boottime_before,
                boottime_after,
                monotonic_after,
            },
            kernel,
        })
    }
    #[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
    {
        Err(ClockError::UnsupportedPlatform)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn raw_query_is_initialized_and_read_only() {
        let status = query_kernel_with(|timex| {
            assert_eq!(timex.modes, 0);
            assert_eq!(timex.status, 0);
            assert_eq!(timex.maxerror, 0);
            timex.status = libc::STA_UNSYNC;
            timex.maxerror = 123;
            libc::TIME_ERROR.into()
        })
        .unwrap();
        assert_eq!(status.state, i64::from(libc::TIME_ERROR));
        assert_eq!(status.flags, libc::STA_UNSYNC);
        assert_eq!(status.maxerror_micros, 123);
        assert_eq!(
            query_kernel_with(|timex| {
                assert_eq!(timex.modes, 0);
                -1
            }),
            Err(ClockError::QueryFailed)
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    fn timespec_fields_are_checked() {
        assert_eq!(duration_from_timespec(1, 2), Ok(Duration::new(1, 2)));
        for (seconds, nanos) in [(-1, 0), (0, -1), (0, 1_000_000_000)] {
            assert_eq!(
                duration_from_timespec(seconds, nanos),
                Err(ClockError::ReadFailed)
            );
        }
        assert!(duration_from_timespec(i64::MAX, 999_999_999).is_ok());
    }
}
