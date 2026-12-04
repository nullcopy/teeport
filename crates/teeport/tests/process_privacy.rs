#![cfg(all(target_os = "linux", target_arch = "x86_64"))]

#[path = "../../teeport-helper/tests/support/process_privacy.rs"]
mod support;

#[test]
fn actual_daemon_hardens_after_exec_and_fails_closed_before_help_or_config() {
    support::assert_hardening_failures(
        env!("CARGO_BIN_EXE_teeport"),
        &["--help"],
        b"process_hardening_unavailable\n",
    );
    support::assert_hardening_failures(
        env!("CARGO_BIN_EXE_teeport"),
        &[
            "check-config",
            "--config",
            "/public-synthetic-unread-config",
        ],
        b"process_hardening_unavailable\n",
    );
}

#[test]
fn hardened_help_and_version_require_no_policy_or_runtime() {
    for option in ["--help", "--version"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_teeport"))
            .env_clear()
            .arg(option)
            .output()
            .unwrap();
        assert!(output.status.success());
        assert!(output.stderr.is_empty());
        assert!(output.stdout.starts_with(b"teeport"));
    }
}
