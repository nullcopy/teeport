use std::process::Command;

fn command() -> Command {
    Command::new(env!("CARGO_BIN_EXE_teeport-policy-floor"))
}

#[test]
fn help_and_argument_failures_are_side_effect_free_fixed_output() {
    let help = command().arg("--help").output().unwrap();
    assert!(help.status.success());
    assert_eq!(
        help.stdout,
        b"teeport-policy-floor initialize|advance --config PATH\n"
    );
    assert!(help.stderr.is_empty());
    let failure = command()
        .args([
            "initialize",
            "--unrecognized",
            "/synthetic-untrusted-path-canary",
        ])
        .output()
        .unwrap();
    assert_eq!(failure.status.code(), Some(2));
    assert_eq!(failure.stderr, b"policy_floor_arguments_invalid\n");
    assert!(failure.stdout.is_empty());
}

#[test]
fn unprivileged_cli_denies_before_opening_operator_config() {
    // Privileged filesystem qualification uses the separately ignored VM suite.
    if unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 {
        for mode in ["initialize", "advance"] {
            let result = command()
                .args([mode, "--config", "/synthetic-untrusted-path-canary"])
                .output()
                .unwrap();
            assert_eq!(result.status.code(), Some(2));
            assert_eq!(result.stderr, b"policy_floor_root_required\n");
            assert!(result.stdout.is_empty());
        }
    }
}
