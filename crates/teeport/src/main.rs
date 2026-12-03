use std::{path::PathBuf, process::ExitCode, time::Duration};
use teeport::inventory::Inventory;
use teeport_foundation::config::{Config, MAX_CONFIG_BYTES};
use teeport_policy::{
    floor::{update_policy_floor, UpdateError, UpdateMode},
    read_public,
};

const HELP: &str = "\
teeport --version
teeport serve --config PATH
teeport check-config --config PATH
teeport diagnose --config PATH [--model ALIAS] [--network] [--format json|text]
teeport advance-policy-floor --config PATH

Configuration contains public policy/artifact references, never credentials.
Legacy encryption assumes an honest Venice intermediary.
";

struct Arguments {
    command: String,
    config: PathBuf,
    model: Option<String>,
    network: bool,
    json: bool,
}
fn parse(values: Vec<String>) -> Result<Arguments, &'static str> {
    let mut values = values.into_iter();
    let command = values.next().ok_or("cli_invalid")?;
    if !["serve", "check-config", "diagnose", "advance-policy-floor"].contains(&command.as_str()) {
        return Err("cli_invalid");
    }
    let (mut config, mut model, mut network, mut format) = (None, None, false, None);
    while let Some(flag) = values.next() {
        match flag.as_str() {
            "--config" if config.is_none() => config = Some(values.next().ok_or("cli_invalid")?),
            "--model" if command == "diagnose" && model.is_none() => {
                model = Some(values.next().ok_or("cli_invalid")?)
            }
            "--network" if command == "diagnose" && !network => network = true,
            "--format" if command == "diagnose" && format.is_none() => {
                format = Some(values.next().ok_or("cli_invalid")?)
            }
            _ => return Err("cli_invalid"),
        }
    }
    if format
        .as_ref()
        .is_some_and(|value| value != "json" && value != "text")
    {
        return Err("cli_invalid");
    }
    let config = PathBuf::from(config.ok_or("cli_invalid")?);
    if !config.is_absolute() {
        return Err("cli_invalid");
    }
    Ok(Arguments {
        command,
        config,
        model,
        network,
        json: format.as_deref() == Some("json"),
    })
}

struct Failure {
    code: &'static str,
    exit: u8,
}
impl From<&'static str> for Failure {
    fn from(code: &'static str) -> Self {
        Self { code, exit: 2 }
    }
}

async fn run(args: Arguments) -> Result<u8, Failure> {
    if args.command == "advance-policy-floor" {
        let result = update_policy_floor(&args.config, UpdateMode::Advance);
        let result = match result {
            Err(UpdateError::NotInitialized) => {
                update_policy_floor(&args.config, UpdateMode::Initialize)
            }
            result => result,
        };
        result.map_err(|error| match error {
            UpdateError::RootRequired => "policy_floor_root_required",
            UpdateError::DurabilityUncertain => "policy_floor_durability_uncertain",
            _ => "policy_floor_update_failed",
        })?;
        println!("policy_floor_current");
        return Ok(0);
    }
    let bytes = read_public(&args.config, MAX_CONFIG_BYTES).map_err(|_| "config_untrusted")?;
    let config = Config::parse(&bytes).map_err(|_| "config_invalid")?;
    match args.command.as_str() {
        "check-config" => {
            let inventory = Inventory::load(&config)?;
            inventory.check(&config)?;
            println!("config_valid");
            Ok(0)
        }
        "diagnose" => {
            let inventory = Inventory::load(&config)?;
            let policy = inventory.check(&config)?;
            let model_denied = args.model.is_some_and(|model| {
                !config
                    .routes
                    .iter()
                    .any(|route| route.alias.as_str() == model)
            });
            let mut findings = vec![
                serde_json::json!({"check":"configuration","status":"pass","code":"config_valid"}),
                serde_json::json!({"check":"policy_structure","status":"pass","code":"policy_valid"}),
                serde_json::json!({"check":"evidence","status":"not_checked","code":"credential_required"}),
            ];
            if model_denied {
                findings.push(serde_json::json!({
                    "check":"model_selection","status":"fail","code":"route_unapproved"
                }));
            }
            if policy.profile() == "legacy-route-assumed-v1" {
                for property in [
                    "gpu_state",
                    "cpu_gpu_relationship",
                    "confidential_serving_path",
                    "container_image_enforcement",
                    "key_custody",
                    "kms_root_authentication",
                ] {
                    findings.push(serde_json::json!({
                        "check":property,"status":"not_checked","code":"permitted_unknown"
                    }));
                }
            }
            if args.network {
                findings.push(serde_json::json!({
                    "check":"network","status":"not_checked","code":"credential_required"
                }));
            }
            if args.json {
                println!(
                    "{}",
                    serde_json::json!({
                        "schema_version":1,"inference_admission":"not_evaluated","findings":findings
                    })
                );
            } else {
                println!("configuration:pass\npolicy_structure:pass\ninference_admission:not_evaluated\nevidence:not_checked:credential_required");
                if model_denied {
                    println!("model_selection:fail:route_unapproved");
                }
                if policy.profile() == "legacy-route-assumed-v1" {
                    println!("gpu_state:unknown\ncpu_gpu_relationship:unknown\nconfidential_serving_path:unknown\ncontainer_image_enforcement:unknown\nkey_custody:unknown\nkms_root_authentication:unknown");
                }
            }
            Ok(if model_denied { 3 } else { 4 })
        }
        "serve" => {
            let service = teeport::Service::load(config)?;
            teeport::serve(service)
                .await
                .map_err(|code| Failure { code, exit: 1 })?;
            Ok(0)
        }
        _ => Err("cli_invalid".into()),
    }
}

fn main() -> ExitCode {
    // A panic can contain dependency-controlled excerpts. The service never
    // installs a payload/backtrace logger, including for blocking workers.
    std::panic::set_hook(Box::new(|_| {}));
    let values: Vec<String> = match std::env::args_os()
        .skip(1)
        .map(|value| value.into_string())
        .collect::<Result<_, _>>()
    {
        Ok(values) => values,
        Err(_) => {
            eprintln!("cli_invalid");
            return ExitCode::from(2);
        }
    };
    if values == ["--help"] || values == ["-h"] {
        print!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if values == ["--version"] {
        println!("teeport {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let args = match parse(values) {
        Ok(args) => args,
        Err(code) => {
            eprintln!("{code}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(5)
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("runtime_failed");
            return ExitCode::FAILURE;
        }
    };
    let result = runtime.block_on(run(args));
    // Serve owns the single cleanup deadline and waits for helper kill/reap.
    // Cancelled libc/NSS resolver closures cannot extend process exit.
    runtime.shutdown_timeout(Duration::ZERO);
    match result {
        Ok(code) => ExitCode::from(code),
        Err(failure) => {
            eprintln!("{}", failure.code);
            ExitCode::from(failure.exit)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strict_cli_never_accepts_credentials_or_unknown_flags() {
        for input in [
            vec!["serve", "--config", "/public", "--key", "canary"],
            vec!["serve", "--config", "/public", "--network"],
            vec!["diagnose", "--config", "/public", "--format", "debug"],
            vec!["serve", "--config", "relative"],
            vec!["serve", "--config", "/public", "--config", "/other"],
        ] {
            assert!(parse(input.into_iter().map(str::to_owned).collect()).is_err());
        }
        assert!(parse(vec![
            "check-config".into(),
            "--config".into(),
            "/public".into()
        ])
        .is_ok());
    }
}
