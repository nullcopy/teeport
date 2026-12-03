use std::{ffi::OsString, path::PathBuf};
use teeport_policy::floor::{update_policy_floor, UpdateMode, UpdateOutcome};

#[derive(Clone, Copy, Debug, thiserror::Error)]
pub enum Failure {
    #[error("config_invalid")]
    Config,
    #[error("runtime_memory_budget")]
    RuntimeMemory,
    #[error("policy_unavailable")]
    Policy,
    #[error("runtime_failed")]
    Runtime,
}
const HELP: &str = "teeport --version
teeport serve --config PATH
teeport check-config --config PATH
teeport diagnose --config PATH [--model ALIAS] [--network] [--format json|text]
teeport advance-policy-floor --config PATH";

struct Arguments {
    command: Command,
    config: PathBuf,
    model: Option<String>,
    network: bool,
    json: bool,
}
#[derive(Clone, Copy, PartialEq)]
enum Command {
    Serve,
    Check,
    Diagnose,
    Floor,
}
fn parse(args: Vec<OsString>) -> Result<Arguments, ()> {
    let mut values = args.into_iter();
    let command = match values.next().as_deref().and_then(|s| s.to_str()) {
        Some("serve") => Command::Serve,
        Some("check-config") => Command::Check,
        Some("diagnose") => Command::Diagnose,
        Some("advance-policy-floor") => Command::Floor,
        _ => return Err(()),
    };
    let (mut config, mut model, mut network, mut format) = (None, None, false, None);
    while let Some(flag) = values.next() {
        match flag.to_str() {
            Some("--config") if config.is_none() => {
                config = Some(PathBuf::from(values.next().ok_or(())?))
            }
            Some("--model") if command == Command::Diagnose && model.is_none() => {
                model = Some(values.next().ok_or(())?.into_string().map_err(|_| ())?)
            }
            Some("--network") if command == Command::Diagnose && !network => network = true,
            Some("--format") if command == Command::Diagnose && format.is_none() => {
                format = Some(match values.next().as_deref().and_then(|s| s.to_str()) {
                    Some("json") => true,
                    Some("text") => false,
                    _ => return Err(()),
                });
            }
            _ => return Err(()),
        }
    }
    let config = config.filter(|p| p.is_absolute()).ok_or(())?;
    Ok(Arguments {
        command,
        config,
        model,
        network,
        json: format.unwrap_or(false),
    })
}
pub fn run(args: Vec<OsString>) -> i32 {
    if args.len() == 1 && args[0] == "--help" {
        println!("{HELP}");
        return 0;
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("teeport {}", env!("CARGO_PKG_VERSION"));
        return 0;
    }
    let args = match parse(args) {
        Ok(a) => a,
        Err(()) => {
            eprintln!("arguments_invalid");
            return 2;
        }
    };
    let config = match crate::config::read_config(&args.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if args.command == Command::Floor {
        let mode = match std::fs::symlink_metadata(&config.policy_epoch_floor_file) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => UpdateMode::Initialize,
            _ => UpdateMode::Advance,
        };
        return match update_policy_floor(&args.config, mode) {
            Ok(result) => {
                println!(
                    "{}",
                    match result {
                        UpdateOutcome::Initialized => "policy_floor_initialized",
                        UpdateOutcome::Advanced => "policy_floor_advanced",
                        UpdateOutcome::Unchanged => "policy_floor_unchanged",
                    }
                );
                0
            }
            Err(e) => {
                eprintln!("{e}");
                2
            }
        };
    }
    let policy = match crate::config::check(&config) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return 2;
        }
    };
    if args.command == Command::Check {
        println!("config_valid");
        return 0;
    }
    if args.command == Command::Diagnose {
        if args
            .model
            .as_ref()
            .is_some_and(|alias| !config.routes.iter().any(|r| r.alias.as_str() == alias))
        {
            eprintln!("model_not_available");
            return 2;
        }
        let limited = policy.profile() == "legacy-operator-trusted-route-v1";
        let clock_healthy = teeport_foundation::clock::sample_clock()
            .and_then(|s| s.assess(None))
            .is_ok();
        let report = serde_json::json!({
            "schema_version":1, "inference_admission":"not_evaluated",
            "assurance_profile": policy.profile(),
            "operator_trust": limited,
            "unknown_properties": if limited { vec!["cpu_gpu_relationship", "confidential_serving_path"] } else { vec![] },
            "findings": [
                {"check":"configuration","status":"pass","code":"structurally_valid"},
                {"check":"clock","status": if clock_healthy {"pass"} else {"fail"},
                    "code": if clock_healthy {"healthy_sample"} else {"time_untrusted"}},
                {"check":"evidence","status":"not_checked","code": if args.network {"credential_required"} else {"network_not_requested"}}
            ]
        });
        if args.json {
            println!("{report}");
        } else {
            println!("inference_admission:not_evaluated\nassurance_profile:{}\nevidence:not_checked\nclock:{}",
            policy.profile(), if clock_healthy {"healthy_sample"} else {"time_untrusted"});
        }
        return if !clock_healthy { 3 } else { 4 };
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(_) => {
            eprintln!("runtime_failed");
            return 1;
        }
    };
    let outcome = runtime.block_on(crate::serve(config));
    // The service's bounded drain reports retained owners honestly. Do not let
    // libc resolver/blocking-thread teardown extend the process exit deadline.
    runtime.shutdown_timeout(std::time::Duration::ZERO);
    match outcome {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{e}");
            match e {
                Failure::Config | Failure::Policy | Failure::RuntimeMemory => 2,
                Failure::Runtime => 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cli_is_closed_and_credentials_have_no_input_channel() {
        let args = |s: &[&str]| s.iter().map(OsString::from).collect();
        assert!(parse(args(&["serve", "--config", "/etc/teeport.toml"])).is_ok());
        for a in [
            vec!["serve", "--config", "relative"],
            vec!["serve", "--config", "/c", "--key", "synthetic"],
            vec!["serve", "--config", "/c", "--network"],
            vec!["diagnose", "--config", "/c", "--format", "xml"],
            vec!["check-config", "--config", "/c", "--config", "/d"],
        ] {
            assert!(parse(args(&a)).is_err());
        }
    }
}
