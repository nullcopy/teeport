use std::process::{Command, Output};

fn invoke(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_teeport"))
        .env_clear()
        .env("LANG", "C")
        .env("TZ", "UTC")
        .args(arguments)
        .output()
        .unwrap()
}

#[test]
fn actual_binary_help_version_and_invalid_commands_are_side_effect_free() {
    let help = invoke(&["--help"]);
    assert!(help.status.success());
    assert!(std::str::from_utf8(&help.stdout)
        .unwrap()
        .contains("teeport serve --config PATH"));
    assert!(help.stderr.is_empty());
    let version = invoke(&["--version"]);
    assert!(version.status.success());
    assert_eq!(
        version.stdout,
        format!("teeport {}\n", env!("CARGO_PKG_VERSION")).as_bytes()
    );
    for arguments in [
        vec![
            "serve",
            "--config",
            "/synthetic_config_canary",
            "--key",
            "credential_canary",
        ],
        vec![
            "serve",
            "--config",
            "/synthetic_config_canary",
            "--insecure-tls",
        ],
        vec![
            "serve",
            "--config",
            "/synthetic_config_canary",
            "--test-authorization",
        ],
        vec![
            "check-config",
            "--config",
            "/synthetic_config_canary",
            "--network",
        ],
        vec![
            "diagnose",
            "--config",
            "/synthetic_config_canary",
            "--format",
            "raw-evidence",
        ],
    ] {
        let output = invoke(&arguments);
        assert_eq!(output.status.code(), Some(2));
        assert_eq!(output.stderr, b"cli_invalid\n");
        assert!(output.stdout.is_empty());
    }
    use std::os::unix::ffi::OsStringExt;
    let output = Command::new(env!("CARGO_BIN_EXE_teeport"))
        .env_clear()
        .arg(std::ffi::OsString::from_vec(vec![0xff]))
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert_eq!(output.stderr, b"cli_invalid\n");
}

#[test]
fn actual_binary_rejects_missing_public_configuration_without_path_or_environment_leakage() {
    for command in ["check-config", "diagnose", "serve", "advance-policy-floor"] {
        let output = Command::new(env!("CARGO_BIN_EXE_teeport"))
            .env_clear()
            .env("VENICE_API_KEY", "environment_credential_canary")
            .args([
                command,
                "--config",
                "/synthetic_missing_configuration_canary/config.toml",
            ])
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        let error = std::str::from_utf8(&output.stderr).unwrap();
        assert!(!error.contains("canary"));
        assert!([
            "config_untrusted\n",
            "policy_floor_root_required\n",
            "policy_floor_update_failed\n"
        ]
        .contains(&error));
    }
}
