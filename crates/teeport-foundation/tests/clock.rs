use std::time::Duration;

use teeport_foundation::clock::{
    sample_clock, ClockError, ClockSample, ElapsedWindow, KernelClockStatus, MAX_UNCERTAINTY,
};

fn snapshot(utc_seconds: u64, elapsed_seconds: u64, suspended_seconds: u64) -> ClockSample {
    let mono = Duration::from_secs(elapsed_seconds);
    let boot = mono + Duration::from_secs(suspended_seconds);
    ClockSample {
        utc_before: Duration::from_secs(utc_seconds),
        utc: Duration::from_secs(utc_seconds),
        elapsed: ElapsedWindow {
            monotonic_before: mono,
            boottime_before: boot + Duration::from_micros(1),
            boottime_after: boot + Duration::from_micros(2),
            monotonic_after: mono + Duration::from_micros(3),
        },
        kernel: KernelClockStatus {
            state: 0,
            flags: 0,
            maxerror_micros: 100,
        },
    }
}

#[test]
fn health_includes_the_entire_sampling_interval_and_microsecond_maxerror() {
    let sample = snapshot(1_800_000_000, 100, 0);
    let health = sample.assess(None).unwrap();
    assert_eq!(health.utc(), sample.utc);
    assert_eq!(health.uncertainty(), Duration::from_micros(103));
    assert_eq!(health.earliest_utc(), sample.utc - health.uncertainty());
    assert_eq!(health.latest_utc(), sample.utc + health.uncertainty());
    let mut nanos_flag = sample;
    nanos_flag.kernel.flags = 0x2000;
    assert_eq!(nanos_flag.assess(None).unwrap(), health);
    let next = snapshot(1_800_000_010, 110, 0);
    assert!(next.assess(Some(&sample)).is_ok());
}

#[test]
fn failed_unknown_and_unhealthy_kernel_states_never_establish_health() {
    let sample = snapshot(1_800_000_000, 100, 0);
    for state in [-1, -2, 5, 6, i64::MAX] {
        let mut bad = sample;
        bad.kernel.state = state;
        assert_eq!(bad.assess(None), Err(ClockError::StateUntrusted));
    }
    for flags in [0x40, 0x1000, 0x1040, 0x10000, -1] {
        let mut bad = sample;
        bad.kernel.flags = flags;
        assert_eq!(bad.assess(None), Err(ClockError::StatusUntrusted));
    }
    for state in 0..=4 {
        let mut supported = sample;
        supported.kernel.state = state;
        assert!(supported.assess(None).is_ok());
    }
    let mut bad_baseline = sample;
    bad_baseline.kernel.flags = 0x40;
    let next = snapshot(1_800_000_010, 110, 0);
    assert_eq!(
        next.assess(Some(&bad_baseline)),
        Err(ClockError::StatusUntrusted)
    );
}

#[test]
fn uncertainty_bounds_negative_values_and_overflow_are_checked() {
    let mut sample = snapshot(1_800_000_000, 100, 0);
    sample.kernel.maxerror_micros = -1;
    assert_eq!(sample.assess(None), Err(ClockError::MaxerrorInvalid));
    sample.kernel.maxerror_micros = i64::MAX;
    assert_eq!(sample.assess(None), Err(ClockError::Overflow));
    sample.kernel.maxerror_micros = 30_000_000;
    assert_eq!(sample.assess(None), Err(ClockError::UncertaintyExceeded));
    sample.elapsed.boottime_before = sample.elapsed.monotonic_before;
    sample.elapsed.boottime_after = sample.elapsed.monotonic_before;
    sample.elapsed.monotonic_after = sample.elapsed.monotonic_before;
    assert_eq!(sample.assess(None).unwrap().uncertainty(), MAX_UNCERTAINTY);
    sample.elapsed.monotonic_after += Duration::from_nanos(1);
    assert_eq!(sample.assess(None), Err(ClockError::UncertaintyExceeded));
    sample.kernel.maxerror_micros = 0;
    sample.elapsed.monotonic_after += Duration::from_secs(31);
    assert_eq!(sample.assess(None), Err(ClockError::UncertaintyExceeded));

    let mut sample = snapshot(1_800_000_000, 100, 0);
    sample.utc = Duration::MAX;
    sample.utc_before = sample.utc;
    assert_eq!(sample.assess(None), Err(ClockError::Overflow));
    sample.utc = Duration::ZERO;
    sample.utc_before = sample.utc;
    assert_eq!(sample.assess(None), Err(ClockError::Overflow));
}

#[test]
fn validity_requires_the_entire_uncertainty_interval_without_expiry_grace() {
    let sample = snapshot(1_800_000_000, 100, 0);
    let health = sample.assess(None).unwrap();
    let lower = health.earliest_utc();
    let upper = health.latest_utc();
    assert!(health.fits_validity(lower, upper + Duration::from_nanos(1)));
    assert!(!health.fits_validity(lower, upper));
    assert!(!health.fits_validity(lower + Duration::from_nanos(1), upper));
    assert!(!health.fits_validity(sample.utc, sample.utc));
    assert!(!health.fits_validity(upper, lower));
}

#[test]
fn suspend_between_or_during_samples_invalidates_continuity() {
    let sample = snapshot(1_800_000_000, 100, 0);
    let after_suspend = snapshot(1_800_000_011, 110, 1);
    assert_eq!(
        after_suspend.assess(Some(&sample)),
        Err(ClockError::SuspendDetected)
    );
    let mut tiny_suspend = snapshot(1_800_000_010, 110, 0);
    tiny_suspend.elapsed.boottime_before += Duration::from_micros(10);
    tiny_suspend.elapsed.boottime_after += Duration::from_micros(10);
    assert_eq!(
        tiny_suspend.assess(Some(&sample)),
        Err(ClockError::SuspendDetected)
    );
    let mut within_query = sample;
    within_query.elapsed.boottime_after += Duration::from_millis(1);
    assert_eq!(within_query.assess(None), Err(ClockError::SuspendDetected));
    // An established boot offset is not itself a new suspend event.
    let baseline = snapshot(1_800_000_000, 100, 1000);
    let next = snapshot(1_800_000_010, 110, 1000);
    assert!(next.assess(Some(&baseline)).is_ok());
    let reset_boot = snapshot(1_800_000_010, 110, 0);
    assert_eq!(
        reset_boot.assess(Some(&baseline)),
        Err(ClockError::ElapsedInvalid)
    );
}

#[test]
fn wall_rollback_divergence_and_elapsed_rollback_fail_closed() {
    let sample = snapshot(1_800_000_000, 100, 0);
    let rollback = snapshot(1_799_999_999, 110, 0);
    assert_eq!(
        rollback.assess(Some(&sample)),
        Err(ClockError::WallRollback)
    );
    let forward_jump = snapshot(1_800_000_041, 110, 0);
    assert_eq!(
        forward_jump.assess(Some(&sample)),
        Err(ClockError::WallDivergence)
    );
    let stalled_wall = snapshot(1_800_000_009, 140, 0);
    assert_eq!(
        stalled_wall.assess(Some(&sample)),
        Err(ClockError::WallDivergence)
    );
    let elapsed_rollback = snapshot(1_800_000_001, 99, 0);
    assert_eq!(
        elapsed_rollback.assess(Some(&sample)),
        Err(ClockError::ElapsedInvalid)
    );
    let mut broken = sample;
    broken.elapsed.monotonic_after = Duration::ZERO;
    assert_eq!(broken.assess(None), Err(ClockError::ElapsedInvalid));
    let mut broken = sample;
    broken.elapsed.boottime_after = Duration::ZERO;
    assert_eq!(broken.assess(None), Err(ClockError::ElapsedInvalid));
}

#[test]
fn wall_divergence_threshold_is_strictly_greater_than_thirty_seconds() {
    let mut first = snapshot(1_800_000_000, 100, 0);
    first.elapsed.boottime_before = first.elapsed.monotonic_before;
    first.elapsed.boottime_after = first.elapsed.monotonic_before;
    first.elapsed.monotonic_after = first.elapsed.monotonic_before;
    let mut second = first;
    second.elapsed = ElapsedWindow {
        monotonic_before: Duration::from_secs(110),
        boottime_before: Duration::from_secs(110),
        boottime_after: Duration::from_secs(110),
        monotonic_after: Duration::from_secs(110),
    };
    second.utc += Duration::from_secs(40);
    second.utc_before = second.utc;
    assert!(second.assess(Some(&first)).is_ok());
    second.utc += Duration::from_nanos(1);
    second.utc_before = second.utc;
    assert_eq!(second.assess(Some(&first)), Err(ClockError::WallDivergence));
}

#[test]
fn wall_jumps_during_the_kernel_query_are_also_detected() {
    let mut sample = snapshot(1_800_000_000, 100, 0);
    sample.utc -= Duration::from_nanos(1);
    assert_eq!(sample.assess(None), Err(ClockError::WallRollback));
    let mut sample = snapshot(1_800_000_000, 100, 0);
    sample.utc += Duration::from_secs(31);
    assert_eq!(sample.assess(None), Err(ClockError::WallDivergence));
}

#[test]
fn real_host_query_reports_health_or_fails_closed_without_clock_changes() {
    match sample_clock() {
        Ok(sample) => {
            let result = sample.assess(None);
            if sample.kernel.state == 5 {
                assert_eq!(result, Err(ClockError::StateUntrusted));
            } else if sample.kernel.flags & 0x1040 != 0 {
                assert_eq!(result, Err(ClockError::StatusUntrusted));
            } else if sample.kernel.maxerror_micros < 0 {
                assert_eq!(result, Err(ClockError::MaxerrorInvalid));
            } else if sample.kernel.maxerror_micros > 30_000_000 {
                assert!(result.is_err());
            }
            // Healthy or not, never force synchronization or adjust the host.
            if let Ok(health) = result {
                assert!(health.uncertainty() <= MAX_UNCERTAINTY);
            }
        }
        Err(error) => assert!(matches!(
            error,
            ClockError::QueryFailed | ClockError::ReadFailed | ClockError::UnsupportedPlatform
        )),
    }
}
