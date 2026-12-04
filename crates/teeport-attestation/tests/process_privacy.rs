#![cfg(all(feature = "measured-boot", target_os = "linux", target_arch = "x86_64"))]

#[path = "../../teeport-helper/tests/support/process_privacy.rs"]
mod support;

#[test]
fn both_actual_attestation_executables_harden_after_exec_before_input() {
    for worker in [
        env!("CARGO_BIN_EXE_teeport-attestation-worker"),
        env!("CARGO_BIN_EXE_teeport-admission-worker"),
    ] {
        support::assert_hardening_failures(worker, &["public-synthetic-unread-argument"], b"");
    }
}
