use teeport_foundation::{
    config::{
        parse_listener, Config, ConfigError, Identifier, Protocol, ReviewedRouteLimits,
        DEFAULT_MEMORY_BUDGET_BYTES, DEFAULT_MEMORY_HEADROOM_BYTES, MAX_CONFIG_BYTES,
    },
    limits::{LimitError, Limits},
};

const BASE: &str = r#"
schema_version = 1
policy_file = "/etc/teeport/policy.json"
policy_sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
"#;

const ROUTE: &str = r#"
[[routes]]
alias = "synthetic-model"
protocol = "venice-legacy"
policy_route = "synthetic-route"
context_tokens = 32768
input_tokens = 24576
output_tokens = 8192
token_estimator = "synthetic-estimator"
"#;

fn parse_suffix(suffix: &str) -> Result<Config, ConfigError> {
    Config::parse(format!("{BASE}{suffix}").as_bytes())
}

#[test]
fn minimal_configuration_has_finite_defaults_and_no_routes() {
    let config = Config::parse(BASE.as_bytes()).unwrap();
    assert_eq!(config.listen[0].to_string(), "127.0.0.1:8787");
    assert_eq!(config.listen.len(), 1);
    assert_eq!(
        config.policy_epoch_floor_file.to_str(),
        Some("/var/lib/teeport-policy/floor.json")
    );
    assert_eq!(config.memory_budget_bytes, DEFAULT_MEMORY_BUDGET_BYTES);
    assert_eq!(config.memory_headroom_bytes, DEFAULT_MEMORY_HEADROOM_BYTES);
    assert_eq!(config.limits, Limits::default());
    assert!(config.routes.is_empty());
    assert!(config.validate_route_references(&[], &[]).is_ok());
    assert_eq!(format!("{config:?}"), "Config");
}

#[test]
fn gpu_package_records_are_closed_public_inputs_without_credentials_or_request_overrides() {
    let path = "/nix/store/00000000000000000000000000000000-fixture/artifact";
    let artifact = format!("{{path=\"{path}\",sha256=\"{}\"}}", "1".repeat(64));
    let header=format!("[runtime]\nschema_version=1\nartifacts=[]\nschema_launcher={artifact}\nschema_worker={artifact}\n");
    let package=format!("[[runtime.gpu_helpers]]\nenrollment={artifact}\nlauncher={artifact}\nworker={artifact}\nconfiguration={artifact}\nworker_socket=\"/run/teeport-workers/nvidia.sock\"\n");
    assert!(parse_suffix(&header)
        .unwrap()
        .runtime
        .unwrap()
        .gpu_helpers
        .is_empty());
    assert_eq!(
        parse_suffix(&format!("{header}{package}"))
            .unwrap()
            .runtime
            .unwrap()
            .gpu_helpers
            .len(),
        1
    );
    for extra in [
        "credential=\"TEEPORT_SYNTHETIC_SECRET_SENTINEL\"",
        "evidence_url=\"https://untrusted.invalid/\"",
        "allow_missing_gpu_state=true",
        "request_bytes=999999999",
        "timeout_seconds=999999999",
    ] {
        let error = parse_suffix(&format!("{header}{package}{extra}")).unwrap_err();
        assert_eq!(error, ConfigError::Syntax);
        assert!(!error.to_string().contains("SENTINEL"));
    }
}

#[test]
fn every_documented_limit_matches_its_default_and_rejects_zero_except_queue() {
    let fixture = include_str!("fixtures/default-limits.toml");
    let limits: Limits = toml::from_str(fixture).unwrap();
    assert_eq!(limits, Limits::default());
    for line in fixture.lines() {
        let (name, _) = line.split_once(" = ").unwrap();
        let zero = parse_suffix(&format!("[limits]\n{name} = 0"));
        if name == "queue_requests" {
            assert_eq!(zero.unwrap().limits.queue_requests, 0);
        } else {
            assert_eq!(zero.unwrap_err(), ConfigError::Limits, "{name}");
        }
        for invalid in ["-1", "1.5", "inf", "nan", "\"1\"", "true", "[]", "{}"] {
            assert_eq!(
                parse_suffix(&format!("[limits]\n{name} = {invalid}")).unwrap_err(),
                ConfigError::Syntax,
                "{name}"
            );
        }
    }
}

#[test]
fn malformed_unknown_duplicate_and_redefined_keys_are_rejected() {
    for suffix in [
        "secret = \"SYNTHETIC_PRIVATE_SENTINEL\"",
        "include = \"/SYNTHETIC_PRIVATE_SENTINEL\"",
        "schema_version = 1",
        "\"schema_version\" = 1",
        "[limits]\nrequest_ms = 1\nrequest_ms = 2",
        "[limits]\nrequest_ms = 1\n[limits]\nbody_ms = 2",
        "[limits]\nunknown = 1",
        "[limits.unknown]\nvalue = 1",
        "routes = [{ unknown = 1 }]",
        "listen = [",
        "listen = [\"127.0.0.1:8787\", 1]",
        "clock_health = \"disabled\"",
        "clock_health = \"system-time\"",
        "memory_budget_bytes = 0",
        "memory_headroom_bytes = 0",
        "memory_budget_bytes = 9223372036854775808",
    ] {
        assert!(parse_suffix(suffix).is_err(), "{suffix}");
    }
    for suffix in ["unknown = 1", "skip_verification = true"] {
        assert!(parse_suffix(&format!("{ROUTE}{suffix}")).is_err());
    }
    for source in [
        "",
        "schema_version = 1",
        &BASE.replace("schema_version = 1", "schema_version = 2"),
        &BASE.replace("schema_version = 1", "schema_version = 1.0"),
        &BASE.replace("schema_version = 1", "schema_version = \"1\""),
    ] {
        assert!(Config::parse(source.as_bytes()).is_err());
    }
}

#[test]
fn encoding_size_and_parser_recursion_are_bounded() {
    assert_eq!(Config::parse(&[0xff]).unwrap_err(), ConfigError::Encoding);
    assert_eq!(
        Config::parse(&vec![b' '; MAX_CONFIG_BYTES + 1]).unwrap_err(),
        ConfigError::SizeExceeded
    );
    let nested = format!("unknown = {}0{}", "[".repeat(512), "]".repeat(512));
    assert!(parse_suffix(&nested).is_err());
    let within_bound = format!("{BASE}{}", " ".repeat(MAX_CONFIG_BYTES - BASE.len()));
    assert!(Config::parse(within_bound.as_bytes()).is_ok());
}

#[test]
fn errors_never_retain_source_or_paths() {
    for source in [
        format!("{BASE}secret = \"SYNTHETIC_PRIVATE_SENTINEL\""),
        BASE.replace("/etc/teeport/policy.json", "SYNTHETIC_PRIVATE_SENTINEL"),
        format!("{BASE}{ROUTE}unknown = \"SYNTHETIC_PRIVATE_SENTINEL\""),
        BASE.replace(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "SYNTHETIC_PRIVATE_SENTINEL",
        ),
    ] {
        let error = Config::parse(source.as_bytes()).unwrap_err();
        assert!(!format!("{error} {error:?}").contains("SYNTHETIC_PRIVATE_SENTINEL"));
        assert!(std::error::Error::source(&error).is_none());
    }
}

#[test]
fn paths_are_absolute_public_values_without_expansion() {
    for path in [
        "relative",
        "/",
        "/etc/../policy.json",
        "/etc/\\npolicy.json",
    ] {
        let source = BASE.replace("/etc/teeport/policy.json", path);
        assert!(Config::parse(source.as_bytes()).is_err());
    }
    assert!(parse_suffix("policy_epoch_floor_file = \"relative\"").is_err());
    let literal = BASE.replace("/etc/teeport/policy.json", "/${SYNTHETIC_ENV}/policy.json");
    assert_eq!(
        Config::parse(literal.as_bytes())
            .unwrap()
            .policy_file
            .to_str(),
        Some("/${SYNTHETIC_ENV}/policy.json")
    );
}

#[test]
fn listeners_are_numeric_unique_non_mapped_loopback() {
    for address in [
        "localhost:8787",
        "127.1:8787",
        "2130706433:8787",
        "0177.0.0.1:8787",
        "127.0.0.1",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "0.0.0.0:8787",
        "192.168.1.2:8787",
        "[::]:8787",
        "[::ffff:127.0.0.1]:8787",
        "[::ffff:7f00:1]:8787",
        "[::1%0]:8787",
        "[::1%lo]:8787",
        "[2001:db8::1]:8787",
        " 127.0.0.1:8787",
    ] {
        assert_eq!(
            parse_listener(address),
            Err(ConfigError::Listener),
            "{address}"
        );
    }
    for address in ["127.0.0.1:8787", "127.2.3.4:8787", "[::1]:8787"] {
        assert!(parse_listener(address).is_ok());
    }
    for suffix in [
        "listen = []",
        "listen = [\"127.0.0.1:8787\", \"127.0.0.1:8787\"]",
        "listen = [\"[::1]:8787\", \"[0:0:0:0:0:0:0:1]:8787\"]",
    ] {
        assert_eq!(parse_suffix(suffix).unwrap_err(), ConfigError::Listener);
    }
    let config = parse_suffix("listen = [\"127.0.0.1:8787\", \"[::1]:8787\"]").unwrap();
    assert_eq!(config.listeners().unwrap().len(), 2);
    let excess = vec!["\"127.0.0.1:8787\""; 33].join(",");
    assert!(parse_suffix(&format!("listen = [{excess}]")).is_err());
}

#[test]
fn identifiers_and_route_budgets_are_strict() {
    for invalid in ["", " ", "a/b", "a:b", "é", "a\n", &"a".repeat(129)] {
        assert_eq!(invalid.parse::<Identifier>(), Err(ConfigError::Identifier));
    }
    assert!("a._-0".parse::<Identifier>().is_ok());
    assert!("a".repeat(128).parse::<Identifier>().is_ok());
    for (from, to) in [
        ("venice-legacy", "unknown"),
        ("input_tokens = 24576", "input_tokens = 0"),
        ("input_tokens = 24576", "input_tokens = 32769"),
        ("output_tokens = 8192", "output_tokens = 8193"),
        ("context_tokens = 32768", "context_tokens = 65536"),
        ("context_tokens = 32768", "context_tokens = -1"),
        ("context_tokens = 32768", "context_tokens = 1.0"),
        ("context_tokens = 32768", "context_tokens = 0"),
        ("synthetic-estimator", "/some/script"),
    ] {
        assert!(parse_suffix(&ROUTE.replace(from, to)).is_err());
    }
    assert!(parse_suffix(&format!("{ROUTE}{ROUTE}")).is_err());
    assert!(parse_suffix(&format!(
        "{ROUTE}{}",
        ROUTE.replace("synthetic-model", "other-model")
    ))
    .is_err());
    assert!(parse_suffix(&format!(
        "{ROUTE}{}",
        ROUTE.replace("synthetic-route", "other-route")
    ))
    .is_err());
    let excessive = (0..257)
        .map(|id| {
            ROUTE
                .replace("synthetic-model", &format!("model-{id}"))
                .replace("synthetic-route", &format!("route-{id}"))
        })
        .collect::<String>();
    assert!(parse_suffix(&excessive).is_err());
}

#[test]
fn route_and_estimator_references_must_exist_and_not_widen_policy() {
    let config = parse_suffix(ROUTE).unwrap();
    let reviewed = ReviewedRouteLimits {
        policy_route: "synthetic-route".parse().unwrap(),
        protocol: Protocol::VeniceLegacy,
        context_tokens: 32768,
        input_tokens: 24576,
        output_tokens: 8192,
    };
    let estimator = "synthetic-estimator".parse().unwrap();
    assert_eq!(
        config.validate_route_references(&[], &[]),
        Err(ConfigError::RouteUnknown)
    );
    assert_eq!(
        config.validate_route_references(std::slice::from_ref(&reviewed), &[]),
        Err(ConfigError::EstimatorUnknown)
    );
    assert!(config
        .validate_route_references(
            std::slice::from_ref(&reviewed),
            std::slice::from_ref(&estimator)
        )
        .is_ok());
    let mut lower = reviewed.clone();
    lower.input_tokens -= 1;
    assert_eq!(
        config.validate_route_references(&[lower], std::slice::from_ref(&estimator)),
        Err(ConfigError::Route)
    );
    assert_eq!(
        config.validate_route_references(&[reviewed.clone(), reviewed], &[estimator]),
        Err(ConfigError::Route)
    );
}

#[test]
fn depth_byte_token_and_deadline_relationships_are_validated() {
    for invalid in [
        "credential_bytes = 16385",
        "message_bytes = 2097153",
        "tool_definitions_bytes = 2097153",
        "schema_bytes = 262145",
        "schema_string_bytes = 65537",
        "argument_string_bytes = 65537",
        "argument_bytes = 1048577",
        "transcript_bytes = 2097153",
        "plaintext_bytes = 16777217",
        "http_frame_bytes = 16777217",
        "sse_event_bytes = 16777217",
        "sse_line_bytes = 2097153",
        "replay_chunk_bytes = 33554433",
        "evidence_cache_bytes = 8388607",
        "collateral_cache_bytes = 8388607",
        "verification_bytes = 8388607",
        "json_depth = 31",
        "schema_depth = 65",
        "argument_depth = 65",
        "schema_nodes_per_tool = 16385",
        "schema_properties = 1025",
        "schema_collection_entries = 1025",
        "schema_reference_edges = 1025",
        "schema_reference_hops = 1025",
        "argument_container_entries = 4097",
        "number_mantissa_digits = 257",
        "default_output_tokens = 8193",
        "output_tokens = 32769",
        "concurrent_requests = 33",
        "safe_fetch_attempts = 17",
    ] {
        assert_eq!(
            parse_suffix(&format!("[limits]\n{invalid}")).unwrap_err(),
            ConfigError::Limits,
            "{invalid}"
        );
    }
    for phase in [
        "header_ms",
        "body_ms",
        "queue_ms",
        "connect_ms",
        "upstream_header_ms",
        "upstream_idle_ms",
        "verification_ms",
        "release_ms",
    ] {
        assert_eq!(
            parse_suffix(&format!("[limits]\n{phase} = 180001")).unwrap_err(),
            ConfigError::Limits
        );
    }
}

#[test]
fn memory_reservations_and_overflows_fail_closed() {
    let limits = Limits::default();
    let reservation = limits.memory_reservation().unwrap();
    assert_eq!(
        reservation.total_bytes,
        reservation.requests_bytes
            + reservation.connections_bytes
            + reservation.caches_bytes
            + reservation.verifiers_bytes
            + reservation.schema_worker_bytes
    );
    let exact = reservation.total_bytes + DEFAULT_MEMORY_HEADROOM_BYTES;
    assert!(limits
        .validate_memory(exact, DEFAULT_MEMORY_HEADROOM_BYTES)
        .is_ok());
    assert_eq!(
        limits.validate_memory(exact - 1, DEFAULT_MEMORY_HEADROOM_BYTES),
        Err(LimitError::MemoryBudget)
    );
    assert!(limits
        .validate_memory(DEFAULT_MEMORY_BUDGET_BYTES, DEFAULT_MEMORY_HEADROOM_BYTES)
        .is_ok());
    assert_eq!(
        limits.validate_memory(u64::MAX, 1),
        Err(LimitError::OutOfRange)
    );
    assert_eq!(
        limits.validate_memory(DEFAULT_MEMORY_BUDGET_BYTES, u64::MAX),
        Err(LimitError::Overflow)
    );
    for key in [
        "queue_requests",
        "connections",
        "verification_fetch_concurrency",
        "evidence_cache_bytes",
    ] {
        let huge: Limits = toml::from_str(&format!("{key} = 9223372036854775807")).unwrap();
        assert!(matches!(
            huge.validate_memory(DEFAULT_MEMORY_BUDGET_BYTES, DEFAULT_MEMORY_HEADROOM_BYTES),
            Err(LimitError::Overflow | LimitError::MemoryBudget)
        ));
    }
    let mut impossible = limits;
    impossible.body_bytes = u64::MAX;
    assert_eq!(impossible.validate(), Err(LimitError::OutOfRange));
}

#[test]
fn serial_codec_resource_and_numeric_ceilings_cannot_be_widened() {
    let ceiling_names = [
        "json_depth",
        "messages",
        "tools",
        "message_bytes",
        "tool_definitions_bytes",
        "schema_bytes",
        "schema_nodes",
        "schema_nodes_per_tool",
        "schema_depth",
        "schema_validation_steps",
        "schema_properties",
        "schema_collection_entries",
        "schema_reference_edges",
        "schema_reference_hops",
        "argument_bytes",
        "argument_depth",
        "argument_nodes",
        "schema_string_bytes",
        "argument_string_bytes",
        "argument_container_entries",
        "number_token_bytes",
        "number_mantissa_digits",
        "number_exponent_abs",
        "transcript_bytes",
        "plaintext_bytes",
    ];
    for line in include_str!("fixtures/default-limits.toml").lines() {
        let (name, value) = line.split_once(" = ").unwrap();
        if ceiling_names.contains(&name) {
            let above = value.parse::<u64>().unwrap() + 1;
            let limits: Limits = toml::from_str(&format!("{name} = {above}")).unwrap();
            assert_eq!(limits.validate(), Err(LimitError::OutOfRange), "{name}");
        }
    }
    // Operational capacity and time settings are not codec profile ceilings.
    let larger: Limits =
        toml::from_str("request_ms = 240000\nconnections = 64\nconcurrent_requests = 5").unwrap();
    assert!(larger.validate().is_ok());
}

#[test]
fn programmatically_changed_listeners_are_validated_before_binding() {
    let mut config = Config::parse(BASE.as_bytes()).unwrap();
    config.listen = vec!["0.0.0.0:8787".parse().unwrap()];
    assert_eq!(config.validate(), Err(ConfigError::Listener));
    config.listen = vec![std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::LOCALHOST,
        8787,
        1,
        0,
    ))];
    assert_eq!(config.validate(), Err(ConfigError::Listener));
    config.listen = vec![std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
        std::net::Ipv6Addr::LOCALHOST,
        8787,
        0,
        1,
    ))];
    assert_eq!(config.validate(), Err(ConfigError::Listener));
}
