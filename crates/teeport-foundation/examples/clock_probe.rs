//! Test-only probe for the real clock interface inside the NixOS sandbox.

use teeport_foundation::clock::{query_kernel_clock, sample_clock, ClockError};

fn main() {
    let arguments: Vec<_> = std::env::args().skip(1).collect();
    if arguments == ["--expect-denied"] {
        assert_eq!(query_kernel_clock(), Err(ClockError::QueryFailed));
        assert_eq!(sample_clock(), Err(ClockError::QueryFailed));
        println!("Rust raw query denied without fallback");
        return;
    }
    assert!(arguments.is_empty());
    assert!(query_kernel_clock().is_ok());
    let sample = sample_clock().expect("read-only clock sampling failed");
    println!("Rust raw query and elapsed clocks available");
    match sample.assess(None) {
        Ok(_) => println!("clock health assessed"),
        Err(_) => println!("untrusted clock rejected"),
    }
}
