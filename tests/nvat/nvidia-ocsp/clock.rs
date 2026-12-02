//! Read-only qualification sampling through the existing foundation assessment.
use std::time::Duration;
use teeport_foundation::clock::{sample_clock, ClockSample, ElapsedWindow, KernelClockStatus};

fn main() {
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        let args: Vec<_> = std::env::args().skip(1).collect();
        let previous = if args.len() == 1 {
            let v: Vec<_> = args[0].split(',').collect();
            if v.len() != 9 { return Err("sample_shape".into()); }
            let d = |i: usize| -> Result<Duration, Box<dyn std::error::Error>> {
                Ok(Duration::from_nanos(v[i].parse()?))
            };
            Some(ClockSample {
                utc_before: d(0)?, utc: d(1)?,
                elapsed: ElapsedWindow { monotonic_before: d(2)?, boottime_before: d(3)?,
                    boottime_after: d(4)?, monotonic_after: d(5)? },
                kernel: KernelClockStatus { state: v[6].parse()?, flags: v[7].parse()?,
                    maxerror_micros: v[8].parse()? },
            })
        } else {
            if !args.is_empty() { return Err("sample_shape".into()); }
            None
        };
        let sample = sample_clock()?;
        let health = sample.assess(previous.as_ref())?;
        println!(
            "{{\"healthy\":true,\"lower\":{},\"upper\":{},\"sample\":\"{},{},{},{},{},{},{},{},{}\"}}",
            health.earliest_utc().as_secs(), health.latest_utc().as_secs() + 1,
            sample.utc_before.as_nanos(), sample.utc.as_nanos(),
            sample.elapsed.monotonic_before.as_nanos(), sample.elapsed.boottime_before.as_nanos(),
            sample.elapsed.boottime_after.as_nanos(), sample.elapsed.monotonic_after.as_nanos(),
            sample.kernel.state, sample.kernel.flags, sample.kernel.maxerror_micros,
        );
        Ok(())
    })();
    if result.is_err() {
        println!("{{\"healthy\":false,\"code\":\"clock_untrusted\"}}");
        std::process::exit(1);
    }
}
