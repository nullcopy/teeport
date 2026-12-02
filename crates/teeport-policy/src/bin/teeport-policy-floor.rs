//! Explicit privileged offline deployment helper; never a daemon operation.
use std::{ffi::OsString, path::PathBuf, process::ExitCode};
use teeport_policy::floor::{update_policy_floor, UpdateMode, UpdateOutcome};

const USAGE: &str = "teeport-policy-floor initialize|advance --config PATH";

struct Arguments {
    mode: UpdateMode,
    config: PathBuf,
}
fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Option<Arguments>, ()> {
    let args = args.into_iter().collect::<Vec<_>>();
    if args.len() == 1 && args[0] == "--help" {
        return Ok(None);
    }
    if args.len() != 3 || args[1] != "--config" {
        return Err(());
    }
    let mode = if args[0] == "initialize" {
        UpdateMode::Initialize
    } else if args[0] == "advance" {
        UpdateMode::Advance
    } else {
        return Err(());
    };
    let config = PathBuf::from(&args[2]);
    if !config.is_absolute() {
        return Err(());
    }
    Ok(Some(Arguments { mode, config }))
}
fn main() -> ExitCode {
    let arguments = match parse(std::env::args_os().skip(1)) {
        Ok(None) => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        Ok(Some(arguments)) => arguments,
        Err(()) => {
            eprintln!("policy_floor_arguments_invalid");
            return ExitCode::from(2);
        }
    };
    match update_policy_floor(&arguments.config, arguments.mode) {
        Ok(outcome) => {
            println!(
                "{}",
                match outcome {
                    UpdateOutcome::Initialized => "policy_floor_initialized",
                    UpdateOutcome::Advanced => "policy_floor_advanced",
                    UpdateOutcome::Unchanged => "policy_floor_unchanged",
                }
            );
            ExitCode::SUCCESS
        }
        Err(error) => {
            // UpdateError contains only fixed categories, never underlying I/O
            // errors, policy/config bytes, paths or upstream response bodies.
            eprintln!("{error}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn args(s: &[&str]) -> Vec<OsString> {
        s.iter().map(OsString::from).collect()
    }
    #[test]
    fn initialize_and_advance_are_explicit_and_closed() {
        assert!(matches!(
            parse(args(&["initialize", "--config", "/etc/teeport.toml"])),
            Ok(Some(Arguments {
                mode: UpdateMode::Initialize,
                ..
            }))
        ));
        assert!(matches!(
            parse(args(&["advance", "--config", "/etc/teeport.toml"])),
            Ok(Some(Arguments {
                mode: UpdateMode::Advance,
                ..
            }))
        ));
        for a in [
            vec![],
            vec!["advance"],
            vec!["advance", "--config", "relative"],
            vec!["advance", "--config", "/config", "--initialize"],
            vec!["advance", "--config", "/config", "--config", "/other"],
            vec!["serve", "--config", "/config"],
            vec!["--help", "--config", "/config"],
        ] {
            assert!(parse(args(&a)).is_err());
        }
        assert!(matches!(parse(args(&["--help"])), Ok(None)));
    }
}
