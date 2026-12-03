//! Synthetic clock arithmetic only; no evidence, credentials or authorization.
use std::time::Duration;
use teeport_foundation::clock::{ClockSample, ElapsedWindow, KernelClockStatus};
use teeport_policy::{
    timing::{AcquisitionTiming, DispatchTiming, TimingLimits, ValidityWindow},
    Error,
};

fn seconds(n: u64) -> Duration {
    Duration::from_secs(n)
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
fn limits() -> TimingLimits {
    TimingLimits {
        challenge: seconds(60),
        dispatch: seconds(60),
        acquisition: seconds(30),
        execution: seconds(180),
        uncertainty: seconds(30),
    }
}
fn acquisition(outer: u64) -> AcquisitionTiming {
    AcquisitionTiming {
        started: seconds(0),
        sample: sample(0),
        outer_deadline: seconds(outer),
    }
}
fn validity(expiry: u64) -> ValidityWindow {
    ValidityWindow {
        not_before: seconds(900),
        expires: seconds(expiry),
    }
}
fn timing(expiry: u64, outer: u64) -> DispatchTiming {
    DispatchTiming::evaluate(acquisition(outer), sample(10), validity(expiry), limits()).unwrap()
}

#[test]
fn fixed_lease_outlives_dispatch_ttl_but_not_outer_deadline() {
    let lease = timing(1400, 180).start(sample(20), seconds(180)).unwrap();
    assert_eq!(lease.deadline(), seconds(180));
    assert_eq!(lease.finish(sample(179)), Ok(()));
    assert_eq!(
        timing(1400, 180)
            .start(sample(20), seconds(180))
            .unwrap()
            .finish(sample(180)),
        Err(Error::Expired)
    );
}

#[test]
fn all_profile_limits_are_positive_and_finite() {
    for index in 0..5 {
        for value in [Duration::ZERO, seconds([61, 61, 31, 181, 31][index])] {
            let mut l = limits();
            match index {
                0 => l.challenge = value,
                1 => l.dispatch = value,
                2 => l.acquisition = value,
                3 => l.execution = value,
                _ => l.uncertainty = value,
            }
            assert!(matches!(
                DispatchTiming::evaluate(acquisition(180), sample(10), validity(1400), l),
                Err(Error::Invalid)
            ));
        }
    }
}

#[test]
fn acquisition_budget_and_initial_sample_order_are_enforced() {
    for (at, allowed) in [(30, true), (31, false)] {
        assert_eq!(
            DispatchTiming::evaluate(acquisition(180), sample(at), validity(1400), limits())
                .is_ok(),
            allowed
        );
    }
    let mut a = acquisition(180);
    a.started = seconds(1);
    assert!(matches!(
        DispatchTiming::evaluate(a, sample(10), validity(1400), limits()),
        Err(Error::TimeUntrusted)
    ));
}

#[test]
fn elapsed_dispatch_and_invalid_validity_windows_fail_before_start() {
    let mut short = limits();
    short.challenge = seconds(10);
    for (a, window, l) in [
        (acquisition(10), validity(1400), limits()),
        (acquisition(180), validity(1010), limits()),
        (acquisition(180), validity(1400), short),
        (
            acquisition(180),
            ValidityWindow {
                not_before: seconds(1011),
                expires: seconds(1400),
            },
            limits(),
        ),
        (
            acquisition(180),
            ValidityWindow {
                not_before: seconds(1400),
                expires: seconds(1400),
            },
            limits(),
        ),
    ] {
        assert!(matches!(
            DispatchTiming::evaluate(a, sample(10), window, l),
            Err(Error::Expired)
        ));
    }
}

#[test]
fn dispatch_deadline_execution_bound_and_full_lease_are_strict() {
    assert!(timing(1400, 180).start(sample(59), seconds(100)).is_ok());
    for (at, execution, expiry) in [
        (60, 100, 1400),
        (20, 0, 1400),
        (20, 181, 1400),
        (20, 180, 1180),
    ] {
        assert!(matches!(
            timing(expiry, 180).start(sample(at), seconds(execution)),
            Err(Error::Expired)
        ));
    }
    // Evidence cannot shorten the allowance; the immutable outer deadline can.
    assert!(timing(1180, 180).start(sample(20), seconds(180)).is_err());
    assert_eq!(
        timing(1180, 179)
            .start(sample(20), seconds(180))
            .unwrap()
            .deadline(),
        seconds(179)
    );
}

#[test]
fn uncertainty_is_included_in_full_lease_and_release_validity() {
    let mut uncertain = sample(20);
    uncertain.kernel.maxerror_micros = 1_000_000;
    assert!(matches!(
        timing(1181, 180).start(uncertain, seconds(180)),
        Err(Error::Expired)
    ));
    let lease = timing(1181, 180).start(sample(20), seconds(180)).unwrap();
    let mut release = sample(179);
    release.kernel.maxerror_micros = 2_000_000;
    assert_eq!(lease.finish(release), Err(Error::Expired));
}

#[test]
fn unhealthy_clock_or_discontinuity_fails_at_each_boundary() {
    for change in 0..5 {
        let bad = |at| {
            let mut s = sample(at);
            match change {
                0 => s.kernel.flags = 0x40,
                1 => s.kernel.maxerror_micros = 30_000_001,
                2 => {
                    s.utc_before = seconds(900);
                    s.utc = seconds(900);
                }
                3 => {
                    s.elapsed.boottime_before += seconds(1);
                    s.elapsed.boottime_after += seconds(1);
                }
                _ => {
                    s.utc_before += seconds(31);
                    s.utc += seconds(31);
                }
            }
            s
        };
        assert!(matches!(
            DispatchTiming::evaluate(acquisition(180), bad(10), validity(1400), limits()),
            Err(Error::TimeUntrusted)
        ));
        assert!(matches!(
            timing(1400, 180).start(bad(20), seconds(180)),
            Err(Error::TimeUntrusted)
        ));
        assert_eq!(
            timing(1400, 180)
                .start(sample(20), seconds(180))
                .unwrap()
                .finish(bad(80)),
            Err(Error::TimeUntrusted)
        );
    }
}

#[test]
fn reduced_uncertainty_applies_to_initial_and_boundary_samples() {
    let mut l = limits();
    l.uncertainty = seconds(1);
    let mut a = acquisition(180);
    a.sample.kernel.maxerror_micros = 1_000_001;
    assert!(matches!(
        DispatchTiming::evaluate(a, sample(10), validity(1400), l),
        Err(Error::TimeUntrusted)
    ));
    let mut current = sample(10);
    current.kernel.maxerror_micros = 1_000_001;
    assert!(matches!(
        DispatchTiming::evaluate(acquisition(180), current, validity(1400), l),
        Err(Error::TimeUntrusted)
    ));
}

#[test]
fn overflowing_monotonic_deadlines_fail_closed() {
    let mut initial = sample(0);
    let at = Duration::MAX - seconds(1);
    initial.elapsed = ElapsedWindow {
        monotonic_before: at,
        monotonic_after: at,
        boottime_before: at,
        boottime_after: at,
    };
    assert!(matches!(
        DispatchTiming::evaluate(
            AcquisitionTiming {
                started: at,
                sample: initial,
                outer_deadline: Duration::MAX,
            },
            initial,
            validity(1400),
            limits()
        ),
        Err(Error::Expired)
    ));
}

#[test]
fn observed_use_is_anchored_at_acquisition_and_never_shortens_requested_execution() {
    let observed = |horizon, expiry| {
        DispatchTiming::evaluate_observed_use(
            acquisition(400),
            sample(10),
            validity(expiry),
            limits(),
            seconds(horizon),
        )
    };
    for horizon in [0, 3601, u64::MAX] {
        assert!(observed(horizon, 2000).is_err());
    }
    assert!(observed(200, 2000)
        .unwrap()
        .start(sample(20), seconds(180))
        .is_err());
    let lease = observed(201, 2000)
        .unwrap()
        .start(sample(20), seconds(180))
        .unwrap();
    assert_eq!(lease.deadline(), seconds(200));
    assert!(lease.check(sample(199)).is_ok());
    assert_eq!(lease.check(sample(200)), Err(Error::Expired));
    assert!(observed(3600, 1200)
        .unwrap()
        .start(sample(20), seconds(180))
        .is_err());
    let mut uncertain = sample(20);
    uncertain.kernel.maxerror_micros = 1_000_000;
    assert!(observed(201, 2000)
        .unwrap()
        .start(uncertain, seconds(180))
        .is_err());
    let mut rollback = sample(20);
    rollback.utc = seconds(900);
    rollback.utc_before = seconds(900);
    assert!(observed(300, 2000)
        .unwrap()
        .start(rollback, seconds(180))
        .is_err());
    let mut a = acquisition(400);
    a.started = Duration::MAX - seconds(1);
    assert!(DispatchTiming::evaluate_observed_use(
        a,
        sample(10),
        validity(2000),
        limits(),
        seconds(300)
    )
    .is_err());
}
